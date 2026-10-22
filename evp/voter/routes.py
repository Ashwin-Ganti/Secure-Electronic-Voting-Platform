from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from ..auth.routes import role_required
from ..extensions import db
from ..models import Election, Vote
from ..services.voting import cast_vote, existing_vote

bp = Blueprint("voter", __name__, url_prefix="/voter")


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
    # SEC18: Pass the vote object to display the receipt
    return render_template("voter/confirmation.html", election=election, vote=vote)

#SEC18: Public verification engine for cryptographic receipts
@bp.route("/verify", methods=["GET", "POST"])
def verify_receipt():
    receipt_code = request.form.get("receipt_code", "").strip() if request.method == "POST" else None
    vote = None
    searched = False
    
    if receipt_code:
        searched = True
        # Look up the vote strictly by the provided receipt hex
        vote = db.session.scalar(db.select(Vote).where(Vote.receipt_id == receipt_code))
        
    return render_template("voter/verify.html", vote=vote, searched=searched, receipt_code=receipt_code)
