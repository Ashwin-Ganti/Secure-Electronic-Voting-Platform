"""SEC08 mandatory verification of actual stored rows before any tally output."""
import hmac
import json

from sqlalchemy.orm import selectinload
from sqlalchemy import inspect

from ..extensions import db
from ..models import Ballot, BallotEvidence, BallotIntegrity, BallotStorageVersion, Candidate, Election, Vote
from . import ballot_integrity as integrity


class StoredBallotIntegrityError(ValueError):
    def __init__(self):
        super().__init__('Results are unavailable because ballot verification failed.')


def identity_separation_version(connection=None):
    """Absent/empty means pre-cutover; only the reviewed version is supported."""
    connection = connection if connection is not None else db.session.connection()
    if not inspect(connection).has_table(BallotStorageVersion.__tablename__):
        return None
    rows = connection.execute(db.select(BallotStorageVersion.__table__)).all()
    if not rows:
        return None
    if len(rows) != 1 or tuple(rows[0]) != (1, 1):
        raise StoredBallotIntegrityError()
    return 1


def identity_separated_schema_exists():
    """Allow unchanged legacy stores; a partially installed target fails closed."""
    expected = {'ballot', 'ballot_preference', 'ballot_evidence', 'voter_participation'}
    present = expected & set(inspect(db.session.connection()).get_table_names())
    if present and present != expected:
        raise StoredBallotIntegrityError()
    return bool(present)


def verify_stored_ballot(vote, evidence, candidates):
    """Reconstruct from current rows; never authenticate a stored payload against itself."""
    try:
        if (evidence is None or evidence.vote_id != vote.id
                or evidence.user_id != vote.user_id or evidence.election_id != vote.election_id):
            raise integrity.BallotIntegrityError()
        candidate_ids = [candidate['id'] for candidate in candidates]
        preferences = vote.preferences
        ranking = [preference.candidate_id for preference in preferences]
        if ([preference.rank for preference in preferences] != list(range(1, len(candidate_ids) + 1))
                or len(ranking) != len(candidate_ids) or set(ranking) != set(candidate_ids)):
            raise integrity.BallotIntegrityError()
        digest = integrity.candidate_set_digest(vote.election_id, candidates)
        if not hmac.compare_digest(digest, evidence.candidate_set_digest):
            raise integrity.BallotIntegrityError()
        fields = dict(vote_id=vote.id, voter_id=vote.user_id, election_id=vote.election_id,
            first_choice_id=vote.candidate_id, ranking=ranking,
            nonce_digest=evidence.nonce_digest, accepted_at=evidence.accepted_at,
            candidate_set_digest=digest)
        verified = integrity.verify_storage(evidence.payload, evidence.tag, expected_fields=fields)
        authenticated = json.loads(evidence.payload)  # Already bounded, parsed and authenticated.
        if evidence.version != authenticated['version'] or evidence.key_id != authenticated['key_id']:
            raise integrity.BallotIntegrityError()
        return list(verified)
    except (integrity.BallotIntegrityError, TypeError, ValueError, KeyError):
        raise StoredBallotIntegrityError() from None


def load_verified_legacy_ballots(election_id):
    """Lock a coherent SQLite snapshot and refresh ORM state before verification.

    The caller commits/rolls back; this same transaction protects creation of a
    saved draw. No totals/partial ballot collection are returned on failure.
    """
    db.session.execute(db.update(Election).where(Election.id == election_id)
                       .values(status=Election.status).execution_options(synchronize_session=False))
    # SEC-06 transitional boundary: legacy readers must never report an empty or
    # partial tally while the separated store contains accepted ballot content.
    if identity_separated_schema_exists() and (
            db.session.scalar(db.select(Ballot.id).where(Ballot.election_id == election_id).limit(1))
            is not None or db.session.scalar(db.select(BallotEvidence.ballot_id).where(
                BallotEvidence.election_id == election_id).limit(1)) is not None):
        raise StoredBallotIntegrityError()
    candidates = db.session.scalars(db.select(Candidate).where(
        Candidate.election_id == election_id).order_by(Candidate.display_order, Candidate.id)
        .execution_options(populate_existing=True)).all()
    snapshot = [candidate.integrity_data() for candidate in candidates]
    # Include evidence-claimed membership so moving a Vote to another election
    # cannot make it disappear from this election while its evidence remains.
    votes = db.session.scalars(db.select(Vote).outerjoin(
        BallotIntegrity, BallotIntegrity.vote_id == Vote.id).where(db.or_(
            Vote.election_id == election_id, BallotIntegrity.election_id == election_id))
        .options(selectinload(Vote.preferences)).order_by(Vote.id)
        .execution_options(populate_existing=True)).all()
    evidence = db.session.scalars(db.select(BallotIntegrity).outerjoin(
        Vote, Vote.id == BallotIntegrity.vote_id).where(db.or_(
        BallotIntegrity.election_id == election_id,
        Vote.election_id == election_id))
        .execution_options(populate_existing=True)).all()
    by_vote = {entry.vote_id: entry for entry in evidence}
    if set(by_vote) != {vote.id for vote in votes}:
        raise StoredBallotIntegrityError()
    ballots = []
    for vote in votes:
        if vote.election_id != election_id:
            raise StoredBallotIntegrityError()
        ballots.append(verify_stored_ballot(vote, by_vote.get(vote.id), snapshot))
    return candidates, ballots


def has_identity_linked_ballots(election_id):
    """Legacy presence only; never expose a voter/ballot/choice mapping."""
    return any(db.session.scalar(db.select(db.exists().where(model.election_id == election_id)))
               for model in (Vote, BallotIntegrity))


def load_verified_election_ballots(election_id):
    """SEC-06 shared read gate: verify one domain, never omit or mix history.

    Historical verification remains available until an approved migration. All
    new HTTP writes use separated storage; neither branch is a raw-count fallback.
    """
    db.session.execute(db.update(Election).where(Election.id == election_id)
                       .values(status=Election.status).execution_options(synchronize_session=False))
    separated = identity_separated_schema_exists()
    old_content = has_identity_linked_ballots(election_id)
    if identity_separation_version() is not None and (not separated or old_content):
        raise StoredBallotIntegrityError()
    new_content = separated and (
        db.session.scalar(db.select(Ballot.id).where(Ballot.election_id == election_id).limit(1)) is not None
        or db.session.scalar(db.select(BallotEvidence.ballot_id).where(
            BallotEvidence.election_id == election_id).limit(1)) is not None)
    if old_content and new_content:
        raise StoredBallotIntegrityError()
    if old_content or not separated:
        return load_verified_legacy_ballots(election_id)
    return load_verified_identity_separated_ballots(election_id)


def verify_identity_separated_ballot(ballot, evidence, candidates):
    """SEC-06 reconstruct content only; no participation/account query is needed."""
    try:
        if (evidence is None or evidence.ballot_id != ballot.id
                or evidence.election_id != ballot.election_id):
            raise integrity.BallotIntegrityError()
        expected = [candidate['id'] for candidate in candidates]
        preferences = ballot.preferences
        ranking = [preference.candidate_id for preference in preferences]
        if ([preference.rank for preference in preferences] != list(range(1, len(expected) + 1))
                or len(ranking) != len(expected) or len(set(ranking)) != len(ranking)
                or set(ranking) != set(expected)):
            raise integrity.BallotIntegrityError()
        digest = integrity.candidate_set_digest(ballot.election_id, candidates)
        if not isinstance(evidence.candidate_set_digest, str) or not hmac.compare_digest(
                digest, evidence.candidate_set_digest):
            raise integrity.BallotIntegrityError()
        fields = dict(ballot_id=ballot.id, election_id=ballot.election_id,
                      first_choice_id=ballot.candidate_id, ranking=ranking, candidate_set_digest=digest)
        return list(integrity.verify_identity_separated_storage(
            fields, version=evidence.version, key_id=evidence.key_id, tag=evidence.tag))
    except (integrity.BallotIntegrityError, TypeError, ValueError, KeyError):
        raise StoredBallotIntegrityError() from None


def load_verified_identity_separated_ballots(election_id):
    """Read one locked snapshot of ballot-domain rows; callers release transaction.

    Orphan/moved evidence is included, so a changed election ID cannot make a
    ballot silently disappear. Results contain rankings, never identity mappings.
    """
    db.session.execute(db.update(Election).where(Election.id == election_id)
                       .values(status=Election.status).execution_options(synchronize_session=False))
    candidates = db.session.scalars(db.select(Candidate).where(
        Candidate.election_id == election_id).order_by(Candidate.display_order, Candidate.id)
        .execution_options(populate_existing=True)).all()
    ballots = db.session.scalars(db.select(Ballot).outerjoin(
        BallotEvidence, BallotEvidence.ballot_id == Ballot.id).where(db.or_(
            Ballot.election_id == election_id, BallotEvidence.election_id == election_id))
        .options(selectinload(Ballot.preferences)).order_by(Ballot.id)
        .execution_options(populate_existing=True)).all()
    evidence = db.session.scalars(db.select(BallotEvidence).outerjoin(
        Ballot, Ballot.id == BallotEvidence.ballot_id).where(db.or_(
            BallotEvidence.election_id == election_id, Ballot.election_id == election_id))
        .execution_options(populate_existing=True)).all()
    by_ballot = {row.ballot_id: row for row in evidence}
    if set(by_ballot) != {ballot.id for ballot in ballots}:
        raise StoredBallotIntegrityError()
    snapshot = [candidate.integrity_data() for candidate in candidates]
    rankings = []
    for ballot in ballots:
        if ballot.election_id != election_id:
            raise StoredBallotIntegrityError()
        rankings.append(verify_identity_separated_ballot(ballot, by_ballot.get(ballot.id), snapshot))
    return candidates, rankings
