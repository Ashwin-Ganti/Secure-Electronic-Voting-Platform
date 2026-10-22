from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.exceptions import RequestEntityTooLarge

from ..auth.routes import role_required
from ..extensions import db
from ..models import Election, Vote
from ..services import audit, ballot_integrity
from ..services.ballot_submission import BallotConflict, prepare_ballot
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
            if submitted != fields or set(request.form) != fields or any(len(request.form.getlist(key)) != 1 for key in fields):
                raise ValueError("Rank every candidate exactly once, from 1 to the number of candidates.")
            try:
                ranked = [(int(rank), candidate_id) for candidate_id, rank in ranks.items()]
            except ValueError:
                raise ValueError("Enter a whole-number rank for every candidate.") from None
            if sorted(rank for rank, _ in ranked) != list(range(1, len(fields) + 1)):
                raise ValueError("Use each rank from 1 to the number of candidates exactly once.")
            binding = session.get("ballot_binding")
            if not binding:
                binding = ballot_integrity.new_nonce()
                session["ballot_binding"] = binding
            envelope, verified = prepare_ballot(g.user.id, election.id,
                [candidate_id for _, candidate_id in sorted(ranked)], binding)
        except ballot_integrity.BallotIntegrityConfigurationError:
            return _failure_page("Ballot verification is temporarily unavailable.", 503)
        except ballot_integrity.BallotIntegrityError:
            return _rejected(election.id)
        except SQLAlchemyError:
            db.session.rollback()
            return _failure_page("Your ballot was not accepted. Please try again later.", 503)
        except ValueError as error:
            flash(str(error), "danger")
        else:
            names = {candidate.id: candidate.name for candidate in election.candidates}
            response = render_template("voter/review.html", election=election, envelope=envelope,
                choices=[names[candidate_id] for candidate_id in verified.ranking])
            return response, 200, {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
    return render_template("voter/election.html", election=election,
                           vote=existing_vote(g.user.id, election.id), ranks=ranks,
                           legacy=legacy, legacy_message=LEGACY_MESSAGE)


def _failure_page(message, status):
    if status == 503:
        # Rollback expires g.user. Do not query the unavailable database again
        # through the shared navigation template when reporting an outage.
        return message, status, {"Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8"}
    return render_template("voter/verification_error.html", message=message), status, {"Cache-Control": "no-store"}


def _rejected(election_id):
    db.session.rollback()
    try:
        audit.record("integrity.submission_rejected", "failure", actor=None,
            target_type="election", target_id=election_id,
            details={"reason": "verification_failed"}, include_source_ip=False, commit=True)
    except (audit.AuditLogError, SQLAlchemyError):
        db.session.rollback()
        return _failure_page("Ballot verification is temporarily unavailable.", 503)
    return _failure_page("Your ballot could not be verified. Review your choices and try again.", 400)


@bp.before_request
def bound_ballot_request():
    if request.method == "POST":
        # Bound transport before form parsing, including URL-encoding overhead.
        request.max_content_length = 262144


@bp.errorhandler(RequestEntityTooLarge)
def ballot_too_large(error):
    return _failure_page("The ballot request is too large. Please review your choices again.", 413)


@bp.post("/elections/<int:election_id>/confirm")
@role_required("voter")
def confirm_ballot(election_id):
    election = db.get_or_404(Election, election_id)
    if set(request.form) != {"payload", "tag"} or any(
            len(request.form.getlist(key)) != 1 for key in request.form):
        return _rejected(election_id)
    try:
        cast_vote(g.user, election, payload=request.form["payload"], tag=request.form["tag"],
                  session_binding=session.get("ballot_binding"))
    except ballot_integrity.BallotIntegrityConfigurationError:
        return _failure_page("Ballot verification is temporarily unavailable.", 503)
    except ballot_integrity.BallotIntegrityError:
        return _rejected(election_id)
    except (BallotConflict, IntegrityError) as error:
        db.session.rollback()
        message = str(error) if isinstance(error, BallotConflict) else "This ballot cannot be accepted again."
        return _failure_page(message, 409)
    except SQLAlchemyError:
        db.session.rollback()
        return _failure_page("Your ballot was not accepted. Please try again later.", 503)
    return redirect(url_for("voter.confirmation", election_id=election_id))


@bp.get("/elections/<int:election_id>/confirmation")
@role_required("voter")
def confirmation(election_id):
    election = db.get_or_404(Election, election_id)
    vote = existing_vote(g.user.id, election.id)
    if vote is None:
        abort(404)
    return render_template("voter/confirmation.html", election=election)
