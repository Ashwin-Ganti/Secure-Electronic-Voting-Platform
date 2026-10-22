"""SEC-06 migration preflight only: coherent read snapshot, no writes or cutover.

No migration execution is exposed at checkpoint 1. Returned summaries contain
aggregate counts, never voter/ballot pairs, old IDs, payloads or credentials.
Use an isolated SQLite copy and the original integrity verification keys.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass
from types import SimpleNamespace

from sqlalchemy import inspect, select

from ..extensions import db
from ..models import (
    Ballot, BallotEvidence, BallotIntegrity, BallotPreference, BallotReview,
    Candidate, Election, User, Vote, VotePreference, VoterParticipation,
)
from .ballot_verification import StoredBallotIntegrityError, verify_stored_ballot


class SeparationMigrationConflict(ValueError):
    """Source/target inconsistencies require review, never automatic repair."""


@dataclass(frozen=True)
class ElectionSeparationSummary:
    election_id: int
    ballots: int
    first_choice_counts: tuple[tuple[int, int], ...]
    verified_ranked: int
    unsigned_ranked: int
    legacy_single_choice: int


@dataclass(frozen=True)
class SeparationPreflight:
    ballots: int
    participation_pairs: int
    outstanding_review_rows: int
    elections: tuple[ElectionSeparationSummary, ...]

    @property
    def verified_source(self):
        """Structural summary alone must never promote unsigned historical data."""
        return all(row.unsigned_ranked == row.legacy_single_choice == 0 for row in self.elections)


def inspect_legacy_separation(engine=None):
    """Read a stable SQLite snapshot; never acquire a write lock or modify data.

    Valid signed rankings are authenticated using the existing SEC08 verifier.
    Unsigned/first-choice-only rows are explicitly classified for maintainer
    review, not signed, repaired, discarded or silently declared trustworthy.
    This is not a permission to execute a migration on persistent stores.
    """
    engine = engine if engine is not None else db.engine
    if engine.dialect.name != 'sqlite':
        raise SeparationMigrationConflict('SEC-06 preflight supports SQLite only.')
    with engine.connect() as connection:
        # Python SQLite legacy transaction mode does not BEGIN on SELECT. An
        # explicit read transaction keeps all counts and integrity reads coherent.
        connection.exec_driver_sql('BEGIN')
        tables = set(inspect(connection).get_table_names())
        for model in (VoterParticipation, Ballot, BallotPreference, BallotEvidence):
            if model.__tablename__ in tables and connection.execute(
                    select(model.__table__).limit(1)).first() is not None:
                raise SeparationMigrationConflict('Target separation tables are not empty; review cutover state.')
        if 'vote' not in tables:
            # A pristine database needs no historical transformation. Do not
            # silently overlook orphan historical evidence/preferences.
            for model in (VotePreference, BallotIntegrity, BallotReview):
                if model.__tablename__ in tables and connection.execute(
                        select(model.__table__).limit(1)).first() is not None:
                    raise SeparationMigrationConflict('Historical rows exist without a vote table.')
            return SeparationPreflight(0, 0, 0, ())
        required = (User, Election, Candidate, Vote, VotePreference, BallotIntegrity, BallotReview)
        for model in required:
            if model.__tablename__ not in tables or not set(model.__table__.columns.keys()) <= {
                    column['name'] for column in inspect(connection).get_columns(model.__tablename__)}:
                raise SeparationMigrationConflict('Legacy schema is incomplete; review prior upgrades first.')
        votes = connection.execute(select(Vote.__table__)).mappings().all()
        preferences = connection.execute(select(VotePreference.__table__)).mappings().all()
        evidence = connection.execute(select(BallotIntegrity.__table__)).mappings().all()
        candidates = connection.execute(select(Candidate.__table__)).mappings().all()
        users = dict(connection.execute(select(User.id, User.role)).all())
        elections = set(connection.scalars(select(Election.id)))
        reviews = connection.execute(select(db.func.count()).select_from(BallotReview)).scalar_one()
        return _summarize(votes, preferences, evidence, candidates, users, elections, reviews)


def _summarize(votes, preferences, evidence, candidates, users, elections, reviews):
    vote_ids = {row['id'] for row in votes}
    if len(vote_ids) != len(votes) or len({row['vote_id'] for row in evidence}) != len(evidence):
        raise SeparationMigrationConflict('Duplicate historical row identifiers require review.')
    if (any(row['vote_id'] not in vote_ids for row in preferences)
            or any(row['vote_id'] not in vote_ids for row in evidence)):
        raise SeparationMigrationConflict('Orphan preference or integrity rows require review.')
    pairs = [(row['user_id'], row['election_id']) for row in votes]
    if len(set(pairs)) != len(pairs):
        raise SeparationMigrationConflict('Duplicate voter/election participation requires review.')
    candidate_by_id = {row['id']: row for row in candidates}
    candidates_by_election = defaultdict(list)
    for row in sorted(candidates, key=lambda item: (item['display_order'], item['id'])):
        candidates_by_election[row['election_id']].append(dict(row))
    preferences_by_vote = defaultdict(list)
    for row in sorted(preferences, key=lambda item: item['rank']):
        preferences_by_vote[row['vote_id']].append(SimpleNamespace(**row))
    evidence_by_vote = {row['vote_id']: SimpleNamespace(**row) for row in evidence}
    counts, kinds = defaultdict(Counter), defaultdict(Counter)
    for row in votes:
        election_id = row['election_id']
        candidate = candidate_by_id.get(row['candidate_id'])
        if (users.get(row['user_id']) != 'voter' or election_id not in elections
                or candidate is None or candidate['election_id'] != election_id):
            raise SeparationMigrationConflict('Invalid voter, election or candidate reference requires review.')
        ranking = preferences_by_vote[row['id']]
        proof = evidence_by_vote.get(row['id'])
        snapshot = candidates_by_election[election_id]
        if ranking:
            ids = [item.candidate_id for item in ranking]
            if ([item.rank for item in ranking] != list(range(1, len(snapshot) + 1))
                    or len(ids) != len(set(ids)) or set(ids) != {item['id'] for item in snapshot}
                    or ids[0] != row['candidate_id']):
                raise SeparationMigrationConflict('Incomplete or inconsistent historical ranking requires review.')
            kind = 'unsigned_ranked'
            if proof is not None:
                try:
                    verify_stored_ballot(SimpleNamespace(**row, preferences=ranking), proof, snapshot)
                except StoredBallotIntegrityError:
                    raise SeparationMigrationConflict('Historical ballot integrity verification failed.') from None
                kind = 'verified_ranked'
        elif proof is not None:
            raise SeparationMigrationConflict('Historical integrity evidence has no complete ranking.')
        else:
            kind = 'legacy_single_choice'
        counts[election_id][row['candidate_id']] += 1
        kinds[election_id][kind] += 1
    summaries = tuple(ElectionSeparationSummary(
        election_id=identifier, ballots=sum(counts[identifier].values()),
        first_choice_counts=tuple(sorted(counts[identifier].items())),
        verified_ranked=kinds[identifier]['verified_ranked'],
        unsigned_ranked=kinds[identifier]['unsigned_ranked'],
        legacy_single_choice=kinds[identifier]['legacy_single_choice'],
    ) for identifier in sorted(counts))
    return SeparationPreflight(len(votes), len(pairs), reviews, summaries)
