import json
from types import SimpleNamespace

from flask import Blueprint, flash, g, redirect, render_template, request, url_for
from sqlalchemy.exc import SQLAlchemyError

from ..auth.routes import role_required
from ..extensions import db
from ..models import AuditLog, Candidate, Election
from ..services import audit
from ..services.voting import election_result
from ..services.ballot_integrity import BallotIntegrityConfigurationError
from ..services.ballot_verification import StoredBallotIntegrityError

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.get("/")
@role_required("admin")
def dashboard():
    elections = db.session.scalars(db.select(Election).order_by(Election.id.desc())).all()
    return render_template("admin/dashboard.html", elections=elections)


@bp.route("/elections/new", methods=["GET", "POST"])
@role_required("admin")
def create_election():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        if not title or len(title) > 200:
            flash("Enter an election title of 1–200 characters.", "danger")
        else:
            election = Election(title=title, description=request.form.get("description", "").strip(), creator=g.user)
            db.session.add(election)
            db.session.flush()
            # SEC12: the audit entry is committed together with the election.
            audit.record("election.create", target_type="election", target_id=election.id,
                         details={"title": title})
            db.session.commit()
            flash("Election created.", "success")
            return redirect(url_for("admin.manage_election", election_id=election.id))
    return render_template("admin/create_election.html")


@bp.get("/elections/<int:election_id>")
@role_required("admin")
def manage_election(election_id):
    return render_template("admin/manage_election.html", election=db.get_or_404(Election, election_id))


@bp.route("/elections/<int:election_id>/candidates/new", methods=["GET", "POST"])
@role_required("admin")
def create_candidate(election_id):
    election = db.get_or_404(Election, election_id)
    if request.method == "POST":
        # SEC08: serialize the candidate-freeze check with reviewed acceptance.
        # A check made before acquiring the write lock could miss a concurrent vote.
        db.session.execute(db.update(Election).where(Election.id == election_id)
                           .values(status=Election.status)
                           .execution_options(synchronize_session=False))
        db.session.refresh(election)
    if election.votes:
        flash("Candidates cannot be added after voting has begun.", "danger")
        return redirect(url_for("admin.manage_election", election_id=election.id))
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name or len(name) > 200:
            flash("Enter a candidate name of 1–200 characters.", "danger")
        else:
            candidate = Candidate(election=election, name=name,
                                  description=request.form.get("description", "").strip(),
                                  display_order=len(election.candidates) + 1)
            db.session.add(candidate)
            db.session.flush()
            audit.record("candidate.create", target_type="candidate", target_id=candidate.id,
                         details={"election_id": election.id, "name": name})
            db.session.commit()
            flash("Candidate added.", "success")
            return redirect(url_for("admin.manage_election", election_id=election.id))
    return render_template("admin/create_candidate.html", election=election)


@bp.post("/elections/<int:election_id>/status")
@role_required("admin")
def change_status(election_id):
    election = db.get_or_404(Election, election_id)
    status = request.form.get("status", "")
    old_status = election.status
    if status not in ("draft", "open", "closed"):
        audit.record("election.status_change", "failure", target_type="election", target_id=election.id,
                     details={"from": old_status, "to": status[:20], "reason": "invalid status"}, commit=True)
        flash("Choose a valid election status.", "danger")
    elif status == "open" and not election.candidates:
        audit.record("election.status_change", "failure", target_type="election", target_id=election.id,
                     details={"from": old_status, "to": status, "reason": "no candidates"}, commit=True)
        flash("Add at least one candidate before opening the election.", "danger")
    else:
        election.status = status
        audit.record("election.status_change", target_type="election", target_id=election.id,
                     details={"from": old_status, "to": status})
        db.session.commit()
        flash(f"Election status changed to {status}.", "success")
    return redirect(url_for("admin.manage_election", election_id=election.id))


@bp.get("/elections/<int:election_id>/results")
@role_required("admin")
def results(election_id):
    election = db.get_or_404(Election, election_id)
    try:
        result = election_result(election)
    except StoredBallotIntegrityError:
        db.session.rollback()
        try:
            audit.record("integrity.tally_blocked", "failure", actor=None,
                target_type="election", target_id=election_id,
                details={"reason": "verification_failed"}, include_source_ip=False, commit=True)
        except (audit.AuditLogError, SQLAlchemyError):
            db.session.rollback()
            return _results_unavailable(election, "Results verification is temporarily unavailable.", 503)
        return _results_unavailable(election,
            "Results are unavailable because ballot verification failed. Legacy or unsigned ballots cannot be certified.", 409)
    except (BallotIntegrityConfigurationError, SQLAlchemyError):
        db.session.rollback()
        return _results_unavailable(election, "Results verification is temporarily unavailable.", 503)
    except ValueError:
        db.session.rollback()
        return _results_unavailable(election, "Results are unavailable because counting data is invalid.", 409)
    # Freeze the verified labels while the snapshot lock is still held. Commit
    # expires ORM objects; rendering them afterward could publish changed names.
    rows = [(SimpleNamespace(id=candidate.id, name=candidate.name), result["first_choices"][candidate.id])
            for candidate in election.candidates]
    names = {candidate.id: candidate.name for candidate, _ in rows}
    display_election = SimpleNamespace(id=election.id, title=election.title, status=election.status)
    try:
        audit.record("election.results_view", target_type="election", target_id=election.id,
                     details={"status": election.status}, commit=True)
    except (audit.AuditLogError, SQLAlchemyError):
        db.session.rollback()
        return _results_unavailable(election, "Results verification is temporarily unavailable.", 503)
    return render_template("admin/results.html", election=display_election, rows=rows,
                           total=result["total"], result=result, counting_error=None,
                           candidate_names=names), 200, {"Cache-Control": "no-store"}


def _results_unavailable(election, message, status):
    if status == 503:
        # Rollback expires ORM objects. Do not render the database-backed layout
        # on an operational failure: it could query the unavailable DB again.
        return message, status, {"Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8"}
    return render_template("admin/results.html", election=election, result=None,
                           counting_error=message), status, {"Cache-Control": "no-store"}


AUDIT_PAGE_SIZE = 100


@bp.get("/audit")
@role_required("admin")
def audit_log():
    # SEC12: check the whole chain every time the page is opened.
    result = audit.verify_chain()
    entries = db.session.scalars(
        db.select(AuditLog).order_by(AuditLog.sequence.desc()).limit(AUDIT_PAGE_SIZE)
    ).all()
    audit.record("audit.view", details={"chain_ok": result.ok, "entries_checked": result.checked},
                 commit=True)
    rows = [(entry, json.loads(entry.details)) for entry in entries]
    return render_template("admin/audit.html", result=result, rows=rows, page_size=AUDIT_PAGE_SIZE)
