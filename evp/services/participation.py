"""SEC07 identity-side participation; no ballot lookup or cross-store join key."""
from ..extensions import db
from ..models import VoterParticipation


def has_participated(user_id, election_id):
    return bool(db.session.scalar(db.select(db.exists().where(
        VoterParticipation.user_id == user_id,
        VoterParticipation.election_id == election_id))))


def participated_election_ids(user_id):
    return set(db.session.scalars(db.select(VoterParticipation.election_id).where(
        VoterParticipation.user_id == user_id)))
