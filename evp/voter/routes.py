from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from ..auth.routes import role_required
from ..extensions import db
from ..models import Election, Vote, VoterRegistryLink
from ..services.eligibility import EligibilityDenied, EligibilityStatus, check_eligibility
from ..services.forms import protected_form
from ..services.registry import RegistryValidationError, link_voter_card
from ..services.voting import (
    LEGACY_MESSAGE,
    are_results_public,
    cast_vote,
    existing_vote,
    get_election_tally,
    has_legacy_votes,
)

bp = Blueprint("voter", __name__, url_prefix="/voter")


def _deny_ballot(election, decision):
    # SEC-01 — A denial page exposes no candidates or ballot form. A registry
    # outage is unavailable service (503), never an implicit eligibility grant.
    status = 503 if decision.status is EligibilityStatus.REGISTRY_UNAVAILABLE else 403
    return render_template("voter/eligibility_denied.html", election=election,
                           message=decision.message), status


@bp.get("/")
@role_required("voter")
def dashboard():
    elections = db.session.scalars(db.select(Election).where(Election.status == "open").order_by(Election.id.desc())).all()
    # SEC17: Also fetch explicitly released elections so voters can view past results
    released_elections = db.session.scalars(db.select(Election).where(Election.results_released == True).order_by(Election.id.desc())).all()
    voted_ids = set(db.session.scalars(db.select(Vote.election_id).where(Vote.user_id == g.user.id)).all())
    return render_template("voter/dashboard.html", elections=elections, released_elections=released_elections, voted_ids=voted_ids)


@bp.route("/card", methods=["GET", "POST"])
@role_required("voter")
@protected_form
def card():
    if request.method == "POST":
        try:
            # SEC-01 — Ownership comes from the authenticated session. Submitted
            # user IDs, roles and eligibility claims cannot target another voter.
            link_voter_card(g.user, g.user, request.form.get("elector_reference", ""),
                            request.form.get("verification_code", ""))
            db.session.commit()
        except RegistryValidationError as error:
            db.session.rollback()
            flash(str(error), "danger")
        except IntegrityError:
            db.session.rollback()
            flash("Card details could not be verified or the card is already linked.", "danger")
        except SQLAlchemyError:
            db.session.rollback()
            abort(503, description="Card verification is unavailable. Please try again later.")
        else:
            flash("Card linked. Ask an administrator to approve you for each election.", "success")
            return redirect(url_for("voter.card"))
    link = db.session.get(VoterRegistryLink, g.user.id)
    elections = db.session.scalars(db.select(Election).order_by(Election.id.desc())).all()
    decisions = [(election, check_eligibility(g.user, election)) for election in elections]
    return render_template("voter/card.html", link=link, decisions=decisions)


@bp.route("/elections/<int:election_id>", methods=["GET", "POST"])
@role_required("voter")
def election_detail(election_id):
    election = db.get_or_404(Election, election_id)
    # SEC-01 — Gate BOTH GET and POST before rendering candidates or processing
    # submitted choices. Login alone, direct URLs, and form fields grant no access.
    decision = check_eligibility(g.user, election)
    if not decision.allowed:
        return _deny_ballot(election, decision)

    legacy = has_legacy_votes(election.id)
    ranks = {}
    if request.method == "POST":
        ranks = {candidate.id: request.form.get(f"rank_{candidate.id}", "")
                 for candidate in election.candidates}
        try:
            fields = {f"rank_{candidate.id}" for candidate in election.candidates}
            submitted = {key for key in request.form if key.startswith("rank_")}
            if submitted != fields or any(len(request.form.getlist(key)) != 1 for key in fields):
                raise ValueError("Rank every candidate exactly once, from 1 to the number of candidates.")
            try:
                ranked = [(int(rank), candidate_id) for candidate_id, rank in ranks.items()]
            except ValueError:
                raise ValueError("Enter a whole-number rank for every candidate.") from None
            if sorted(rank for rank, _ in ranked) != list(range(1, len(fields) + 1)):
                raise ValueError("Use each rank from 1 to the number of candidates exactly once.")
            cast_vote(g.user, election, [candidate_id for _, candidate_id in sorted(ranked)])
        except EligibilityDenied as error:
            # SEC-01 — A revoked grant must not fall back to rendering a ballot.
            return _deny_ballot(election, error.decision)
        except ValueError as error:
            flash(str(error), "danger")
        else:
            return redirect(url_for("voter.confirmation", election_id=election.id))
    return render_template("voter/election.html", election=election,
                           vote=existing_vote(g.user.id, election.id), ranks=ranks,
                           legacy=legacy, legacy_message=LEGACY_MESSAGE)


@bp.get("/elections/<int:election_id>/confirmation")
@role_required("voter")
def confirmation(election_id):
    election = db.get_or_404(Election, election_id)
    vote = existing_vote(g.user.id, election.id)
    if vote is None:
        abort(404)
    return render_template("voter/confirmation.html", election=election)


#SEC17: Public/Voter endpoint to view officially released results
@bp.get("/elections/<int:election_id>/results")
@role_required("voter")
def results(election_id):
    election = db.get_or_404(Election, election_id)

    #AC1 & AC2: Block access if the election is not explicitly released
    if not are_results_public(election):
        flash("Results for this election are not yet available to the public.", "warning")
        return redirect(url_for("voter.dashboard"))

    #AC3: Allow access because results_released is True
    rows, total = get_election_tally(election)
    return render_template("voter/results.html", election=election, rows=rows, total=total)
