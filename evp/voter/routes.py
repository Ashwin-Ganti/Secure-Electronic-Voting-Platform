from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from ..auth.routes import role_required
from ..extensions import db
from ..models import Election, Vote
from ..services.voting import cast_vote, existing_vote, are_results_public, get_election_tally

bp = Blueprint("voter", __name__, url_prefix="/voter")

@bp.get("/")
@role_required("voter")
def dashboard():
    elections = db.session.scalars(db.select(Election).where(Election.status == "open").order_by(Election.id.desc())).all()
    # SEC17: Also fetch explicitly released elections so voters can view past results
    released_elections = db.session.scalars(db.select(Election).where(Election.results_released == True).order_by(Election.id.desc())).all()
    voted_ids = set(db.session.scalars(db.select(Vote.election_id).where(Vote.user_id == g.user.id)).all())
    return render_template("voter/dashboard.html", elections=elections, released_elections=released_elections, voted_ids=voted_ids)


@bp.route("/elections/<int:election_id>", methods=["GET", "POST"])
@role_required("voter")
def election_detail(election_id):
    election = db.get_or_404(Election, election_id)
    if request.method == "POST":
        try:
            candidate_id = int(request.form.get("candidate_id", ""))
        except ValueError:
            flash("Select a candidate.", "danger")
        else:
            try:
                cast_vote(g.user, election, candidate_id)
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
