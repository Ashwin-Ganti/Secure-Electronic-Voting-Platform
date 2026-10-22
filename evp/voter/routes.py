from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for
from types import SimpleNamespace

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.exceptions import RequestEntityTooLarge

from ..auth.routes import role_required
from ..extensions import db
from ..models import Election, Vote
from ..services import audit, ballot_integrity
from ..services.ballot_submission import BallotConflict, ElectionIntegrityConflict, prepare_ballot
from ..services.ballot_verification import StoredBallotIntegrityError, load_verified_election_ballots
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
    if existing_vote(g.user.id, election.id) is not None:
        return _recorded_ballot_page(election)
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
        except ElectionIntegrityConflict:
            return _rejected(election.id, election_blocked=True)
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
            response = render_template("voter/review.html", election=election, envelope=envelope,
                choices=verified.choices)
            return response, 200, {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
    if existing_vote(g.user.id, election.id) is not None:
        return _recorded_ballot_page(election)
    return render_template("voter/election.html", election=election,
                           vote=None, ranks=ranks,
                           legacy=legacy, legacy_message=LEGACY_MESSAGE)


def _recorded_ballot_page(election, *, confirmation=False):
    display = SimpleNamespace(id=election.id, title=election.title, status=election.status)
    try:
        candidates, _ = load_verified_election_ballots(election.id)
        if existing_vote(g.user.id, election.id) is None:
            db.session.rollback()
            abort(404)
        # Copy verified informational fields before releasing the snapshot lock.
        cards = [SimpleNamespace(name=candidate.name, description=candidate.description)
                 for candidate in candidates]
    except StoredBallotIntegrityError:
        db.session.rollback()
        return render_template("voter/submitted.html", election=display, integrity_failed=True), 409, {"Cache-Control": "no-store"}
    except (ballot_integrity.BallotIntegrityConfigurationError, SQLAlchemyError):
        db.session.rollback()
        return _failure_page("Ballot verification is temporarily unavailable.", 503)
    db.session.rollback()  # Read-only verification: release the lock without an acceptance/audit write.
    if confirmation:
        return render_template("voter/confirmation.html", election=display), 200, {"Cache-Control": "no-store"}
    return render_template("voter/submitted.html", election=display, candidates=cards,
                           integrity_failed=False), 200, {"Cache-Control": "no-store"}


def _failure_page(message, status):
    if status == 503:
        # Rollback expires g.user. Do not query the unavailable database again
        # through the shared navigation template when reporting an outage.
        return message, status, {"Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8"}
    return render_template("voter/verification_error.html", message=message), status, {"Cache-Control": "no-store"}


def _rejected(election_id, *, election_blocked=False):
    db.session.rollback()
    try:
        audit.record("integrity.submission_rejected", "failure", actor=None,
            target_type="election", target_id=election_id,
            details={"reason": "election_integrity_failed" if election_blocked else "verification_failed"},
            include_source_ip=False, commit=True)
    except (audit.AuditLogError, SQLAlchemyError):
        db.session.rollback()
        return _failure_page("Ballot verification is temporarily unavailable.", 503)
    if election_blocked:
        return _failure_page(str(ElectionIntegrityConflict()), 409)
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
    except ElectionIntegrityConflict:
        return _rejected(election_id, election_blocked=True)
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
    return _recorded_ballot_page(election, confirmation=True)
