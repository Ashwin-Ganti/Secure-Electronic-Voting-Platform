from ..extensions import db
from ..models import Candidate, Vote, VotePreference

LEGACY_MESSAGE = (
    "This election contains legacy single-choice votes. Create a new election "
    "for full preferential voting; existing votes cannot supply missing preferences."
)


def existing_vote(user_id, election_id):
    return db.session.scalar(
        db.select(Vote).where(Vote.user_id == user_id, Vote.election_id == election_id)
    )


def has_legacy_votes(election_id):
    """
    Check if an election has any legacy single-choice votes.
    @param election_id: The ID of the election to check.
    @return: True if there are legacy votes, False otherwise.
    """
    return (
        db.session.scalar(
            db.select(Vote.id)
            .where(Vote.election_id == election_id, ~Vote.preferences.any())
            .limit(1)
        )
        is not None
    )


def cast_vote(user, election, candidate_ids):
    """Save a complete ranking, highest preference first, in one transaction.

    The sequential duplicate check remains baseline business logic, not
    concurrency protection. Ballot choices must never be passed to audit logging.
    """
    if user.role != "voter":
        raise ValueError("Only voters can cast a vote.")
    if election.status != "open":
        raise ValueError("This election is not open.")
    if existing_vote(user.id, election.id) is not None:
        raise ValueError("You have already voted in this election.")
    if has_legacy_votes(election.id):
        raise ValueError(LEGACY_MESSAGE)
    candidates = db.session.scalars(
        db.select(Candidate).where(Candidate.election_id == election.id)
    ).all()
    expected = {candidate.id for candidate in candidates}
    if (
        not expected
        or not isinstance(candidate_ids, (list, tuple))
        or any(type(value) is not int for value in candidate_ids)
        or len(candidate_ids) != len(expected)
        or set(candidate_ids) != expected
    ):
        raise ValueError(
            "Rank every candidate exactly once, using candidates from this election."
        )
    vote = Vote(user=user, election=election, candidate_id=candidate_ids[0])
    vote.preferences = [
        VotePreference(candidate_id=candidate_id, rank=rank)
        for rank, candidate_id in enumerate(candidate_ids, 1)
    ]
    db.session.add(vote)
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    return vote


def count_preferences(candidate_ids, ballots):
    """Pure single-winner instant-runoff count for complete rankings.
    @param candidate_ids: A list of unique candidate IDs.
    @param ballots: A list of lists, each containing a complete ranking of candidate IDs.
    @return: A dictionary containing the count results, including rounds, winner, tied candidates, and total ballots.
    @raises ValueError: If candidate IDs are not unique or if ballots are incomplete or invalid.
    An elimination tie is resolved by arbitrary ordering of candidates.
    An elimination tie is unresolved: no arbitrary ordering chooses the winner.
    Full rankings cannot exhaust while at least one candidate remains.
    """
    candidates = list(candidate_ids)
    expected = set(candidates)
    if len(expected) != len(candidates):
        raise ValueError("Candidate IDs must be unique.")
    ballots = [list(ballot) for ballot in ballots]
    if any(
        len(ballot) != len(candidates) or set(ballot) != expected for ballot in ballots
    ):
        raise ValueError("Cannot count incomplete or invalid preferential ballots.")
    result = {"rounds": [], "winner": None, "tied": [], "total": len(ballots)}
    if not ballots or not candidates:
        return result
    remaining = set(candidates)
    while remaining:
        counts = {candidate: 0 for candidate in candidates if candidate in remaining}
        for ballot in ballots:
            choice = next(candidate for candidate in ballot if candidate in remaining)
            counts[choice] += 1
        round_result = {"counts": counts, "eliminated": None}
        result["rounds"].append(round_result)
        winner = next(
            (
                candidate
                for candidate, count in counts.items()
                if count * 2 > len(ballots)
            ),
            None,
        )
        if winner is not None:
            result["winner"] = winner
            return result
        lowest = min(counts.values())
        tied = [candidate for candidate, count in counts.items() if count == lowest]
        if len(tied) > 1:
            result["tied"] = tied
            return result
        round_result["eliminated"] = tied[0]
        remaining.remove(tied[0])
    return result


def election_result(election):
    """Validate persisted rankings before counting; never infer legacy preferences."""
    candidates = [candidate.id for candidate in election.candidates]
    ballots = []
    for vote in election.votes:
        preferences = vote.preferences
        if (
            [preference.rank for preference in preferences]
            != list(range(1, len(candidates) + 1))
            or not preferences
            or preferences[0].candidate_id != vote.candidate_id
        ):
            raise ValueError(
                "Stored ballots are incomplete or invalid. Preferential counting is unavailable."
            )
        ballots.append([preference.candidate_id for preference in preferences])
    return count_preferences(candidates, ballots)
