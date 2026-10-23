"""SEC08 mandatory verification of actual stored rows before any tally output."""
import hmac
import json

from sqlalchemy.orm import selectinload

from ..extensions import db
from ..models import BallotIntegrity, Candidate, Election, Vote, VoterParticipation
from . import ballot_integrity as integrity


class StoredBallotIntegrityError(ValueError):
    def __init__(self):
        super().__init__('Results are unavailable because ballot verification failed.')


def verify_stored_ballot(vote, evidence, candidates):
    """Reconstruct from current rows; never authenticate a stored payload against itself."""
    try:
        if (evidence is None or evidence.vote_id != vote.id
                or evidence.election_id != vote.election_id):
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
        fields = dict(vote_id=vote.id, election_id=vote.election_id,
            first_choice_id=vote.candidate_id, ranking=ranking,
            candidate_set_digest=digest)
        verified = integrity.verify_storage(evidence.payload, evidence.tag, expected_fields=fields)
        authenticated = json.loads(evidence.payload)  # Already bounded, parsed and authenticated.
        if evidence.version != authenticated['version'] or evidence.key_id != authenticated['key_id']:
            raise integrity.BallotIntegrityError()
        return list(verified)
    except (integrity.BallotIntegrityError, TypeError, ValueError, KeyError):
        raise StoredBallotIntegrityError() from None


def load_verified_election_ballots(election_id):
    """Lock a coherent SQLite snapshot and refresh ORM state before verification.

    The caller commits/rolls back; this same transaction protects creation of a
    saved draw. No totals/partial ballot collection are returned on failure.
    """
    db.session.execute(db.update(Election).where(Election.id == election_id)
                       .values(status=Election.status).execution_options(synchronize_session=False))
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
    # SEC07 + SEC08 — Compare election-level cardinality, never join identities
    # to ballot IDs. Missing ballots/participation cannot yield a partial tally.
    participation_count = db.session.scalar(db.select(db.func.count()).select_from(
        VoterParticipation).where(VoterParticipation.election_id == election_id))
    if participation_count != len(votes):
        raise StoredBallotIntegrityError()
    ballots = []
    for vote in votes:
        if vote.election_id != election_id:
            raise StoredBallotIntegrityError()
        ballots.append(verify_stored_ballot(vote, by_vote.get(vote.id), snapshot))
    return candidates, ballots
