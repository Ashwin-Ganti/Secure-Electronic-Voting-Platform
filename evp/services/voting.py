from ..extensions import db
from ..models import Candidate, Vote, utc_now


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
    vote = Vote(user=user, election=election, candidate=candidate)
    db.session.add(vote)
    db.session.commit()
    return vote


#SEC17: helper to check if election results are publicly accessible.
def are_results_public(election):
    """Results are only public when the election is closed AND explicitly released."""
    return election.status == "closed" and bool(election.results_released)


#SEC17: authorised action to release results after an election has closed.
def release_election_results(user, election):
    """Enforces AC1-AC4 for controlled result release."""
    if user is None or user.role != "admin":
        raise PermissionError("Only authorised administrators can release election results.")
    if election.status != "closed":
        raise ValueError("Election must be closed before results can be released.")
    if election.results_released:
        raise ValueError("Election results have already been released.")
    election.results_released = True
    election.results_released_at = utc_now()
    election.results_released_by = user.id
    return election


def get_election_tally(election):
    """Returns candidate vote count rows and total votes for an election."""
    rows = db.session.execute(
        db.select(Candidate, db.func.count(Vote.id))
        .outerjoin(Vote, Vote.candidate_id == Candidate.id)
        .where(Candidate.election_id == election.id)
        .group_by(Candidate.id)
        .order_by(Candidate.display_order, Candidate.id)
    ).all()
    total = sum(count for _, count in rows)
    return rows, total