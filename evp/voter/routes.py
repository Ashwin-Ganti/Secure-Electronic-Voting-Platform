from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from ..auth.routes import role_required
from ..extensions import db
from ..models import Election, Vote
from ..services.eligibility import EligibilityDenied, EligibilityStatus, check_eligibility
from ..services.voting import cast_vote, existing_vote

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
    voted_ids = set(db.session.scalars(db.select(Vote.election_id).where(Vote.user_id == g.user.id)).all())
    return render_template("voter/dashboard.html", elections=elections, voted_ids=voted_ids)


@bp.route("/elections/<int:election_id>", methods=["GET", "POST"])
@role_required("voter")
def election_detail(election_id):
    election = db.get_or_404(Election, election_id)
    # SEC-01 — Gate BOTH GET and POST before rendering candidates or processing
    # submitted choices. Login alone, direct URLs, and form fields grant no access.
    decision = check_eligibility(g.user, election)
    if not decision.allowed:
        return _deny_ballot(election, decision)
    if request.method == "POST":
        try:
            candidate_id = int(request.form.get("candidate_id", ""))
        except ValueError:
            flash("Select a candidate.", "danger")
        else:
            try:
                cast_vote(g.user, election, candidate_id)
            except EligibilityDenied as error:
                # SEC-01 — If authority changes after the route check, do not
                # render the ballot via the ordinary form-validation error path.
                return _deny_ballot(election, error.decision)
            except ValueError as error:
                flash(str(error), "danger")
            else:
                return redirect(url_for("voter.confirmation", election_id=election.id))
    return render_template("voter/election.html", election=election,
                           vote=existing_vote(g.user.id, election.id))


@bp.get("/elections/<int:election_id>/confirmation")
@role_required("voter")
def confirmation(election_id):
    election = db.get_or_404(Election, election_id)
    vote = existing_vote(g.user.id, election.id)
    if vote is None:
        abort(404)
    return render_template("voter/confirmation.html", election=election)
