"""SEC07 participation lookups expose no ballot, ranking or ballot identifier.

The legacy projection remains until the explicit SEC07 storage upgrade. It does
not anonymize historical rows or silently create/re-sign participation evidence.
"""
from ..extensions import db
from ..models import Vote, VoterParticipation


def has_participated(user_id, election_id):
    """Read participation first; historical ballots need only an existence check."""
    if db.session.scalar(db.select(db.exists().where(
            VoterParticipation.user_id == user_id,
            VoterParticipation.election_id == election_id))):
        return True
    # Transitional compatibility: never return an identifiable Vote object.
    return bool(db.session.scalar(db.select(db.exists().where(
        Vote.user_id == user_id, Vote.election_id == election_id))))


def participated_election_ids(user_id):
    """Return election IDs only, including pre-participation historical votes."""
    current = db.select(VoterParticipation.election_id).where(
        VoterParticipation.user_id == user_id)
    historical = db.select(Vote.election_id).where(Vote.user_id == user_id)
    return set(db.session.scalars(current.union(historical)))
