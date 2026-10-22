"""SEC-06 explicit SQLite migration and read-only preflight.

Execution requires an explicit engine and reviewed, offline maintenance. Never
called at startup. Reports contain aggregates, not identity-to-ballot mappings.
Test on isolated copies first; logical retirement does not erase backups/WAL.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass
from types import SimpleNamespace
from random import SystemRandom
import secrets

from sqlalchemy import inspect, select

from ..extensions import db
from ..models import (
    Ballot, BallotEvidence, BallotIntegrity, BallotPreference, BallotReview, BallotStorageVersion,
    Candidate, Election, ElectionTieDraw, User, Vote, VotePreference, VoterParticipation,
)
from .ballot_verification import (
    StoredBallotIntegrityError, verify_stored_ballot, verify_identity_separated_ballot,
    identity_separation_version,
)
from . import ballot_integrity as integrity
from .voting import count_preferences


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
        return _inspect_connection(connection)


def _inspect_connection(connection):
    if identity_separation_version(connection) is not None:
        raise SeparationMigrationConflict('SEC-06 cutover is already recorded; no repeat migration is allowed.')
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


_TARGETS = (VoterParticipation, Ballot, BallotPreference, BallotEvidence)


def migrate_verified_legacy_ballots(engine):
    """Explicit offline cutover; NEVER invoke automatically or against live data.

    The caller must stop writers and obtain approval for the selected persistent
    store. An explicit engine avoids an accidental default-store migration.
    Only fully verified SEC08 rankings can be transformed. All DDL, inserts,
    comparisons, retirement and the version marker share BEGIN IMMEDIATE and
    one commit. Exceptions roll back the whole change, including created tables.
    Logical deletion cannot erase old WAL, free pages or retained backups.
    """
    if engine.dialect.name != 'sqlite':
        raise SeparationMigrationConflict('SEC-06 migration supports SQLite only.')
    with engine.connect() as connection:
        connection.exec_driver_sql('BEGIN IMMEDIATE')
        try:
            report = _inspect_connection(connection)
            tables = set(inspect(connection).get_table_names())
            required = {model.__tablename__ for model in (
                User, Election, Candidate, Vote, VotePreference, BallotIntegrity, BallotReview,
            )}
            if not required <= tables:
                raise SeparationMigrationConflict('Initialize the complete legacy schema before migration.')
            present = {model.__tablename__ for model in _TARGETS} & tables
            if present and len(present) != len(_TARGETS):
                raise SeparationMigrationConflict('Partial target schema requires review.')
            if not report.verified_source:
                raise SeparationMigrationConflict('Unsigned or incomplete history cannot be certified by migration.')
            for model in (*_TARGETS, BallotStorageVersion):
                model.__table__.create(connection, checkfirst=True)
                _check_target_schema(connection, model.__table__)
            votes = connection.execute(select(Vote.__table__)).mappings().all()
            preferences = connection.execute(select(VotePreference.__table__)).mappings().all()
            candidates = connection.execute(select(Candidate.__table__).order_by(
                Candidate.display_order, Candidate.id)).mappings().all()
            snapshots = defaultdict(list)
            for row in candidates:
                snapshots[row['election_id']].append(dict(row))
            rankings = defaultdict(list)
            for row in sorted(preferences, key=lambda item: item['rank']):
                rankings[row['vote_id']].append(row['candidate_id'])
            pairs = {(row['user_id'], row['election_id']) for row in votes}
            # Strip source identifiers before handing content to the writer.
            content = [(row['election_id'], tuple(rankings[row['id']])) for row in votes]
            expected = Counter(content)
            del preferences, rankings, votes
            if pairs:
                connection.execute(db.insert(VoterParticipation), [
                    {'user_id': user, 'election_id': election} for user, election in sorted(pairs)])
            SystemRandom().shuffle(content)  # Independent of identity-domain insertion order.
            for election_id, ranking in content:
                _write_migrated_content(connection, election_id, ranking, snapshots[election_id])
            _verify_migrated_content(connection, pairs, expected, snapshots)
            # Retire the identity-bearing history and every outstanding review.
            # Keep empty legacy table shells for old relationships/schema upgrades;
            # SQL barriers and the global version prevent a legacy writer returning.
            for model in (BallotReview, BallotIntegrity, VotePreference, Vote):
                connection.execute(db.delete(model))
                if connection.execute(select(model.__table__).limit(1)).first() is not None:
                    raise SeparationMigrationConflict('Historical retirement failed; migration rolled back.')
            _retire_legacy_writes(connection)
            connection.execute(db.insert(BallotStorageVersion).values(id=1, version=1))
            if identity_separation_version(connection) != 1:
                raise SeparationMigrationConflict('Cutover version was not recorded.')
            if connection.exec_driver_sql('PRAGMA foreign_key_check').first() is not None:
                raise SeparationMigrationConflict('Foreign key inconsistency requires review.')
            if connection.exec_driver_sql('PRAGMA integrity_check').scalar_one() != 'ok':
                raise SeparationMigrationConflict('SQLite consistency check failed.')
            connection.commit()
            return report  # Source aggregates only; no old/new ID translation.
        except Exception:
            connection.rollback()
            raise


def _check_target_schema(connection, table):
    """Do not certify a pre-existing target that lost its duplicate/FK guards."""
    from sqlalchemy import CheckConstraint, UniqueConstraint
    inspector = inspect(connection)
    columns = inspector.get_columns(table.name)
    if ({row['name'] for row in columns} != set(table.columns.keys())
            or inspector.get_pk_constraint(table.name)['constrained_columns'] != [
                column.name for column in table.primary_key.columns]
            or any(not column.nullable and next(row for row in columns if row['name'] == column.name)['nullable']
                   for column in table.columns)):
        raise SeparationMigrationConflict('Unexpected target columns or primary key require review.')
    actual_fks = {(tuple(row['constrained_columns']), row['referred_table'], tuple(row['referred_columns']))
                  for row in inspector.get_foreign_keys(table.name)}
    expected_fks = {(tuple(element.parent.name for element in fk.elements),
                     fk.referred_table.name, tuple(element.column.name for element in fk.elements))
                    for fk in table.foreign_key_constraints}
    uniques = {tuple(row['column_names']) for row in inspector.get_unique_constraints(table.name)}
    checks = {' '.join(row['sqltext'].split()) for row in inspector.get_check_constraints(table.name)}
    if (actual_fks != expected_fks or any(tuple(column.name for column in constraint.columns) not in uniques
            for constraint in table.constraints if isinstance(constraint, UniqueConstraint))
            or any(' '.join(str(constraint.sqltext).split()) not in checks
                   for constraint in table.constraints if isinstance(constraint, CheckConstraint))):
        raise SeparationMigrationConflict('Target constraints require review.')


def _write_migrated_content(connection, election_id, ranking, candidates):
    """Ballot-side operation deliberately accepts no voter/source/review ID."""
    identifier = secrets.token_hex(32)
    digest = integrity.candidate_set_digest(election_id, candidates)
    connection.execute(db.insert(Ballot).values(
        id=identifier, election_id=election_id, candidate_id=ranking[0]))
    connection.execute(db.insert(BallotPreference), [dict(
        ballot_id=identifier, rank=rank, candidate_id=candidate)
        for rank, candidate in enumerate(ranking, 1)])
    proof = integrity.seal_identity_separated_storage(dict(
        ballot_id=identifier, election_id=election_id, first_choice_id=ranking[0],
        ranking=list(ranking), candidate_set_digest=digest))
    connection.execute(db.insert(BallotEvidence).values(
        ballot_id=identifier, election_id=election_id, candidate_set_digest=digest, **proof))


def _verify_migrated_content(connection, pairs, expected, snapshots):
    actual_pairs = set(connection.execute(select(
        VoterParticipation.user_id, VoterParticipation.election_id)).all())
    ballots = connection.execute(select(Ballot.__table__)).mappings().all()
    preferences = connection.execute(select(BallotPreference.__table__)).mappings().all()
    evidence = connection.execute(select(BallotEvidence.__table__)).mappings().all()
    by_ballot = defaultdict(list)
    for row in sorted(preferences, key=lambda item: item['rank']):
        by_ballot[row['ballot_id']].append(SimpleNamespace(**row))
    proofs = {row['ballot_id']: SimpleNamespace(**row) for row in evidence}
    identifiers = {row['id'] for row in ballots}
    if (actual_pairs != pairs or len(ballots) != len(pairs) or set(proofs) != identifiers
            or set(by_ballot) != identifiers):
        raise SeparationMigrationConflict('Migrated domain counts or participation do not match.')
    actual = Counter()
    for row in ballots:
        try:
            ranking = verify_identity_separated_ballot(
                SimpleNamespace(**row, preferences=by_ballot[row['id']]),
                proofs[row['id']], snapshots[row['election_id']])
        except (StoredBallotIntegrityError, KeyError):
            raise SeparationMigrationConflict('Migrated ballot integrity verification failed.') from None
        actual[row['election_id'], tuple(ranking)] += 1
    if actual != expected:
        raise SeparationMigrationConflict('Migrated rankings or first choices do not match history.')
    draws = dict(connection.execute(select(ElectionTieDraw.election_id, ElectionTieDraw.candidate_order)).all())
    for election_id, candidates in snapshots.items():
        ids = [row['id'] for row in candidates]
        old = [list(ranking) for (election, ranking), count in expected.items()
               if election == election_id for _ in range(count)]
        new = [list(ranking) for (election, ranking), count in actual.items()
               if election == election_id for _ in range(count)]
        if count_preferences(ids, old, draws.get(election_id)) != count_preferences(ids, new, draws.get(election_id)):
            raise SeparationMigrationConflict('Preferential counts differ after migration.')


def _retire_legacy_writes(connection):
    # Fixed identifiers only. These prevent old binaries/internal SQL from
    # rebuilding identity-to-choice records after an approved cutover.
    for table in ('vote', 'vote_preference', 'ballot_integrity'):
        for operation in ('INSERT', 'UPDATE'):
            connection.exec_driver_sql(
                f'CREATE TRIGGER sec06_retired_{table}_{operation.lower()} BEFORE {operation} ON {table} '
                "BEGIN SELECT RAISE(ABORT, 'Legacy ballot storage retired by SEC-06'); END")
