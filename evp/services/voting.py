from random import SystemRandom

from sqlalchemy.dialects.sqlite import insert

from ..extensions import db
from ..models import Candidate, ElectionTieDraw, Vote, VotePreference, utc_now
from .eligibility import EligibilityDenied, check_eligibility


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
    # SEC-01 — Recheck authority at submission time, even if a ballot was shown
    # earlier. Calling this service directly must not bypass election eligibility.
    decision = check_eligibility(user, election)
    if not decision.allowed:
        raise EligibilityDenied(decision)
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


def count_preferences(candidate_ids, ballots, draw_order=None):
    """Pure single-winner instant-runoff count for complete rankings.
    @param candidate_ids: A list of unique candidate IDs.
    @param ballots: A list of lists, each containing a complete ranking of candidate IDs.
    @return: A dictionary containing the count results, including rounds, winner, tied candidates, and total ballots.
    @raises ValueError: If candidate IDs are not unique or if ballots are incomplete or invalid.
    Elimination ties compare original rank-2 totals across all ballots; the
    candidate with the fewest second preferences is eliminated. If still tied,
    use a supplied saved draw order, or return an unresolved provisional result.
    Full rankings cannot exhaust while at least one candidate remains.
    """
    candidates = list(candidate_ids)
    expected = set(candidates)
    if len(expected) != len(candidates):
        raise ValueError("Candidate IDs must be unique.")
    if draw_order is not None:
        draw_order = list(draw_order)
        if len(draw_order) != len(candidates) or set(draw_order) != expected:
            raise ValueError("Saved tie draw does not match the election candidates.")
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
            second_counts = {candidate: 0 for candidate in tied}
            for ballot in ballots:
                if len(ballot) > 1 and ballot[1] in second_counts:
                    second_counts[ballot[1]] += 1
            fewest_seconds = min(second_counts.values())
            finalists = [candidate for candidate in tied
                         if second_counts[candidate] == fewest_seconds]
            resolution = {"candidates": tied, "second_preferences": second_counts,
                          "remaining_tied": finalists, "method": "second_preferences"}
            round_result["tie_break"] = resolution
            if len(finalists) == 1:
                tied = finalists
            elif draw_order is not None:
                tied = [next(candidate for candidate in draw_order if candidate in finalists)]
                resolution["method"] = "saved_draw"
            else:
                resolution["method"] = "unresolved"
                result["tied"] = finalists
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
    # Validate/count first: no draw is created for invalid ballots, an outright
    # majority, or a tie resolved by second-preference totals.
    result = count_preferences(candidates, ballots)
    if not result["tied"] or election.status != "closed":
        return result
    draw = db.session.get(ElectionTieDraw, election.id)
    if draw is None:
        order = list(candidates)
        SystemRandom().shuffle(order)
        # Concurrent result views reuse the first stored draw instead of
        # overwriting it. The caller commits with the results-view audit entry.
        db.session.execute(insert(ElectionTieDraw).values(
            election_id=election.id, candidate_order=order
        ).on_conflict_do_nothing(index_elements=["election_id"]))
        draw = db.session.get(ElectionTieDraw, election.id)
    return count_preferences(candidates, ballots, draw_order=draw.candidate_order)
# SEC17 — Closing an election alone must not expose its results.
def are_results_public(election):
    return election.status == "closed" and bool(election.results_released)


# SEC17 — Only an administrator can explicitly publish closed results.
# The route commits this change together with its audit record.
def release_election_results(user, election):
    if user is None or user.role != "admin":
        raise PermissionError(
            "Only authorised administrators can release election results."
        )
    if election.status != "closed":
        raise ValueError(
            "Election must be closed before results can be released."
        )
    if election.results_released:
        raise ValueError("Election results have already been released.")

    election.results_released = True
    election.results_released_at = utc_now()
    election.results_released_by = user.id
    return election


# SEC17 — First-choice totals used by the existing public results page.
# Preferential counting remains in election_result().
def get_election_tally(election):
    rows = db.session.execute(
        db.select(Candidate, db.func.count(Vote.id))
        .outerjoin(Vote, Vote.candidate_id == Candidate.id)
        .where(Candidate.election_id == election.id)
        .group_by(Candidate.id)
        .order_by(Candidate.display_order, Candidate.id)
    ).all()
    return rows, sum(count for _, count in rows)
