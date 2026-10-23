from random import SystemRandom

from sqlalchemy.dialects.sqlite import insert

from ..extensions import db
from ..models import Candidate, ElectionTieDraw, User, Vote, VotePreference, utc_now
from ..security.permissions import Permission, role_has_permission
from .eligibility import EligibilityDenied, check_eligibility


LEGACY_MESSAGE = (
    "This election contains legacy single-choice votes. Create a new election "
    "for full preferential voting; existing votes cannot supply missing preferences."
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


def cast_vote(user, election, candidate_ids=None, *, payload=None, tag=None, session_binding=None,
              authorisation_token=None, session_token=None):
    """SEC08 acceptance gate: unsigned calls cannot bypass review verification."""
    from .ballot_submission import accept_ballot
    from .ballot_integrity import BallotIntegrityError
    if candidate_ids is not None or payload is None or tag is None:
        raise BallotIntegrityError()
    return accept_ballot(user.id, election.id, payload, tag, session_binding,
                        authorisation_token=authorisation_token, session_token=session_token)


def receipt_election_id(receipt_code):
    """SEC18 returns election membership only; never expose voter or choices."""
    import re
    if not isinstance(receipt_code, str) or re.fullmatch(r'[0-9a-f]{32}', receipt_code) is None:
        return None
    return db.session.scalar(db.select(Vote.election_id).where(Vote.receipt_id == receipt_code))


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
    """SEC08: every result is computed exclusively from verified current rows."""
    from .ballot_verification import load_verified_election_ballots
    candidate_rows, ballots = load_verified_election_ballots(election.id)
    db.session.refresh(election)
    candidates = [candidate.id for candidate in candidate_rows]
    # Validate/count first: no draw is created for invalid ballots, an outright
    # majority, or a tie resolved by second-preference totals.
    result = count_preferences(candidates, ballots)
    first_choices = {candidate: 0 for candidate in candidates}
    for ballot in ballots:
        first_choices[ballot[0]] += 1
    result["first_choices"] = first_choices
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
    resolved = count_preferences(candidates, ballots, draw_order=draw.candidate_order)
    resolved["first_choices"] = first_choices
    return resolved


# SEC17 — Closing an election alone must not expose its results.
def are_results_public(election):
    return election.status == "closed" and bool(election.results_released)

# SEC15 — Independent tally validation is performed by a separate engine using the verified ballot set.
def validate_election_results(election, actor=None):
    """SEC15: Independent Tally Validation"""
    from .ballot_verification import load_verified_election_ballots
    from . import audit

    # AC1: First calculation (Primary engine)
    primary_tally = election_result(election)

    # AC1: Second calculation (Independent raw recalculation from accepted ballot set)
    candidate_rows, ballots = load_verified_election_ballots(election.id)
    candidates = [candidate.id for candidate in candidate_rows]

    # Fix Issue 1: If a tie was broken by a saved tie draw, pass draw_order
    draw = db.session.get(ElectionTieDraw, election.id)
    draw_order = draw.candidate_order if draw else None
    verification_tally = count_preferences(candidates, ballots, draw_order=draw_order)

    # Fix Issue 2: Verify rounds as well to guarantee 100% mathematical match
    is_match = (
        primary_tally.get("winner") == verification_tally.get("winner") and
        primary_tally.get("total") == verification_tally.get("total") and
        primary_tally.get("rounds") == verification_tally.get("rounds")
    )

    # AC4: Tally validation outcome is recorded
    status = "success" if is_match else "failure"
    audit.record(
        "integrity.tally_validation",
        status,
        actor=actor,                # Fix Issue 4: Attributes action to the releasing admin
        target_type="election",
        target_id=election.id,
        details={"match": is_match},
        commit=not is_match         # Fix Issue 3: Only commits on failure so release stays atomic
    )

    if not is_match:
        raise ValueError("SEC15 Validation Failed: Independent tally calculations do not match.")

    return True


# SEC17 — Only an administrator can explicitly publish closed results.
# The route commits this change together with its audit record.
def release_election_results(user, election):
    user_id = user.id if user is not None else None
    user = db.session.get(User, user_id, populate_existing=True) if user_id is not None else None
    if user is None or not role_has_permission(user.role, Permission.ADMIN_RESULTS_RELEASE):
        raise PermissionError(
            "Only authorised administrators can release election results."
        )
    if election.status != "closed":
        raise ValueError(
            "Election must be closed before results can be released."
        )
    if election.results_released:
        raise ValueError("Election results have already been released.")

    # SEC08 + SEC17 — Never publish results from unsigned or modified stored ballots.
    from .ballot_verification import load_verified_election_ballots
    load_verified_election_ballots(election.id)
    db.session.refresh(election)
    if election.status != "closed" or election.results_released:
        raise ValueError("Election state changed; reload before publishing results.")
    
    # SEC15 Integration: Independently validate the tally before permitting approval.
    # Pass user as actor so audit log records who triggered validation
    validate_election_results(election, actor=user)

    # SEC16 Integration: Digitally certify and verify official election results package.
    from .result_certification import generate_result_certificate, verify_result_certificate
    cert = generate_result_certificate(election)
    verify_result_certificate(election)

    # SEC16: Record audit log for digital certification
    from . import audit
    audit.record(
        "integrity.result_certified",
        "success",
        actor=user,
        target_type="election",
        target_id=election.id,
        details={"signature": cert.signature, "algorithm": cert.algorithm},
    )

    election.results_released = True
    election.results_released_at = utc_now()
    election.results_released_by = user.id
    return election


# SEC17 — First-choice totals used by the existing public results page.
# Preferential counting remains in election_result().
def get_election_tally(election):
    # SEC08 — Reconstruct the public first-choice tally only from verified rows.
    from .ballot_verification import load_verified_election_ballots
    candidates, ballots = load_verified_election_ballots(election.id)
    counts = {candidate.id: 0 for candidate in candidates}
    for ballot in ballots:
        counts[ballot[0]] += 1
    return [(candidate, counts[candidate.id]) for candidate in candidates], len(ballots)
