from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from ..auth.routes import role_required
from ..extensions import db
from ..models import Election, Vote
from ..services.voting import LEGACY_MESSAGE, cast_vote, existing_vote, has_legacy_votes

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
