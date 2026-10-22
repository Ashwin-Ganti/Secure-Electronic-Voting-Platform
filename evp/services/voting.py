import secrets
from ..extensions import db
from ..models import Candidate, Vote

def existing_vote(user_id, election_id):
    return db.session.scalar(db.select(Vote).where(
        Vote.user_id == user_id, Vote.election_id == election_id
    ))

def cast_vote(user, election, candidate_id):
    """Baseline business logic; the duplicate check is not concurrency protection."""
    if user.role != "voter":
        raise ValueError("Only voters can cast a vote.")
    if election.status != "open":
        raise ValueError("This election is not open.")
    candidate = db.session.get(Candidate, candidate_id)
    if candidate is None or candidate.election_id != election.id:
        raise ValueError("Select a candidate belonging to this election.")
    if existing_vote(user.id, election.id) is not None:
        raise ValueError("You have already voted in this election.")
    
    # SEC18: Generate a unique, anonymous cryptographic receipt (AC1, AC2, AC4).
    secure_receipt = secrets.token_hex(16)
    
    vote = Vote(user=user, election=election, candidate=candidate, receipt_id=secure_receipt)
    db.session.add(vote)
    db.session.commit()
    return vote