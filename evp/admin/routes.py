import json
from types import SimpleNamespace

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from ..auth.routes import role_required
from ..extensions import db
from ..models import (
    ApprovalRequest, AuditLog, Candidate, Election, SecurityAlert, User, Vote, VoterRegistryLink, utc_now,
)
from ..services import approvals, audit
from ..services.eligibility import check_eligibility
from ..services.forms import protected_form
from ..services.registry import RegistryValidationError, link_voter_card, review_voter_eligibility
from ..services.voting import (
    LEGACY_MESSAGE,
    election_result,
    has_legacy_votes,
    has_recorded_ballots,
    release_election_results,
)
from types import SimpleNamespace
from ..services.ballot_integrity import BallotIntegrityConfigurationError
from ..services.ballot_verification import StoredBallotIntegrityError

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.get("/voters")
@role_required("admin")
def voters():
    accounts = db.session.scalars(db.select(User).where(User.role == "voter").order_by(User.username)).all()
    return render_template("admin/voters.html", voters=accounts)


def _voter(user_id):
    voter = db.get_or_404(User, user_id)
    if voter.role != "voter":
        abort(404)
    return voter


@bp.get("/voters/<int:user_id>")
@role_required("admin")
def voter_detail(user_id):
    voter = _voter(user_id)
    link = db.session.get(VoterRegistryLink, voter.id)
    elections = db.session.scalars(db.select(Election).order_by(Election.id.desc())).all()
    decisions = [(election, check_eligibility(voter, election)) for election in elections]
    return render_template("admin/voter_detail.html", voter=voter, link=link, decisions=decisions)


@bp.post("/voters/<int:user_id>/card")
@role_required("admin")
@protected_form
def link_card(user_id):
    voter = _voter(user_id)
    try:
        # SEC-01 — The existing admin decorator requires role AND completed MFA;
        # assisting an account still requires the same card verification proof.
        link_voter_card(g.user, voter, request.form.get("elector_reference", ""),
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
        flash("Card linked. Review eligibility separately for each election.", "success")
    return redirect(url_for("admin.voter_detail", user_id=user_id))


@bp.post("/voters/<int:user_id>/eligibility")
@role_required("admin")
@protected_form
def review_eligibility(user_id):
    voter = _voter(user_id)
    election_id = request.form.get("election_id", type=int)
    action = request.form.get("action", "")
    try:
        if action not in ("approve", "revoke"):
            raise RegistryValidationError("Choose approve or revoke.")
        election = db.session.get(Election, election_id) if election_id is not None else None
        # SEC-01 — Only these explicit admin actions become a boolean decision;
        # hidden fields such as is_eligible cannot grant or broaden permission.
        review_voter_eligibility(g.user, voter, election, approved=action == "approve")
        db.session.commit()
    except RegistryValidationError as error:
        db.session.rollback()
        flash(str(error), "danger")
    except IntegrityError:
        db.session.rollback()
        flash("The review conflicted with another change. Reload and try again.", "danger")
    except SQLAlchemyError:
        db.session.rollback()
        abort(503, description="Eligibility review is unavailable. Please try again later.")
    else:
        flash("Eligibility approved." if action == "approve" else "Eligibility revoked.", "success")
    return redirect(url_for("admin.voter_detail", user_id=user_id))


@bp.get("/")
@role_required("admin")
def dashboard():
    elections = db.session.scalars(db.select(Election).order_by(Election.id.desc())).all()
    pending_count = db.session.scalar(
        db.select(db.func.count(ApprovalRequest.id)).where(ApprovalRequest.state == "pending"))
    open_alert_count = db.session.scalar(
        db.select(db.func.count(SecurityAlert.id)).where(SecurityAlert.acknowledged_at.is_(None)))
    return render_template("admin/dashboard.html", elections=elections, pending_count=pending_count,
                           open_alert_count=open_alert_count)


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
    election = db.get_or_404(Election, election_id)
    return render_template("admin/manage_election.html", election=election,
                           pending=approvals.pending_request(election))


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
    if has_recorded_ballots(election_id):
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
        # SEC13: the status is not changed here. A second admin has to approve it.
        # SEC17's "revoke released results when reopened" rule now runs in approvals.approve().
        try:
            approvals.request_status_change(election, status, g.user)
        except approvals.ApprovalError as error:
            flash(str(error), "danger")
        else:
            flash(f"Status change to {status} requested. Another administrator must approve it.", "info")
    return redirect(url_for("admin.manage_election", election_id=election.id))


# SEC17: Admin route to explicitly release closed election results
@bp.post("/elections/<int:election_id>/release")
@role_required("admin")
def release_results(election_id):
    election = db.get_or_404(Election, election_id)
    try:
        release_election_results(g.user, election)
    except StoredBallotIntegrityError:
        if not audit.security_failure("integrity.tally_blocked", "verification_failed",
                                      election_id=election_id, status=409):
            return _results_unavailable(election, "Results verification is temporarily unavailable.", 503)
        return _results_unavailable(election, "Results are unavailable because ballot verification failed.", 409)
    except (BallotIntegrityConfigurationError, SQLAlchemyError) as error:
        audit.security_failure("integrity.verification_unavailable", "configuration_or_storage_unavailable",
                               election_id=election_id, status=503, persist=not isinstance(error, SQLAlchemyError))
        return _results_unavailable(election, "Results verification is temporarily unavailable.", 503)
    except (ValueError, PermissionError) as error:
        audit.record("election.release_results", "failure", target_type="election", target_id=election.id,
                     details={"reason": str(error)}, commit=True)
        flash(str(error), "danger")
    else:
        audit.record("election.release_results", "success", target_type="election", target_id=election.id,
                     details={"released_by": g.user.username}, commit=True)
        db.session.commit()
        flash("Election results have been successfully released to the public.", "success")
    return redirect(url_for("admin.manage_election", election_id=election.id))


@bp.get("/elections/<int:election_id>/results")
@role_required("admin")
def results(election_id):
    election = db.get_or_404(Election, election_id)
    try:
        result = election_result(election)
    except StoredBallotIntegrityError:
        if not audit.security_failure("integrity.tally_blocked", "verification_failed",
                                      election_id=election_id, status=409):
            return _results_unavailable(election, "Results verification is temporarily unavailable.", 503)
        return _results_unavailable(election,
            "Results are unavailable because ballot verification failed. Legacy or unsigned ballots cannot be certified.", 409)
    except (BallotIntegrityConfigurationError, SQLAlchemyError) as error:
        audit.security_failure("integrity.verification_unavailable", "configuration_or_storage_unavailable",
                               election_id=election_id, status=503, persist=not isinstance(error, SQLAlchemyError))
        return _results_unavailable(election, "Results verification is temporarily unavailable.", 503)
    except ValueError:
        db.session.rollback()
        return _results_unavailable(election, "Results are unavailable because counting data is invalid.", 409)
    # Freeze the verified labels while the snapshot lock is still held. Commit
    # expires ORM objects; rendering them afterward could publish changed names.
    rows = [(SimpleNamespace(id=candidate.id, name=candidate.name), result["first_choices"][candidate.id])
            for candidate in election.candidates]
    names = {candidate.id: candidate.name for candidate, _ in rows}
    display_election = SimpleNamespace(id=election.id, title=election.title, status=election.status,
                                       results_released=election.results_released)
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
    outcome_filter = request.args.get("outcome", "")
    if outcome_filter and outcome_filter not in audit.OUTCOMES:
        abort(400)
    result = audit.verify_chain()
    if not result.ok:
        from ..security.events import emit
        emit("audit.chain_verification_failed", "chain_verification_failed", 409)
    query = db.select(AuditLog)
    if outcome_filter:
        query = query.where(AuditLog.outcome == outcome_filter)
    entries = db.session.scalars(query.order_by(AuditLog.sequence.desc()).limit(AUDIT_PAGE_SIZE)).all()
    audit.record("audit.view", details={"chain_ok": result.ok, "entries_checked": result.checked},
                 commit=True)
    rows = [(entry, json.loads(entry.details)) for entry in entries]
    return render_template("admin/audit.html", result=result, rows=rows, page_size=AUDIT_PAGE_SIZE,
                           outcome_filter=outcome_filter)


@bp.get("/approvals")
@role_required("admin")
def approval_list():
    pending = db.session.scalars(db.select(ApprovalRequest).where(ApprovalRequest.state == "pending")
                                 .order_by(ApprovalRequest.id)).all()
    decided = db.session.scalars(db.select(ApprovalRequest).where(ApprovalRequest.state != "pending")
                                 .order_by(ApprovalRequest.id.desc()).limit(20)).all()
    return render_template("admin/approvals.html", pending=pending, decided=decided)


@bp.post("/approvals/<int:request_id>/<action>")
@role_required("admin")
def decide_approval(request_id, action):
    approval = db.get_or_404(ApprovalRequest, request_id)
    actions = {"approve": approvals.approve, "reject": approvals.reject, "cancel": approvals.cancel}
    if action not in actions:
        abort(404)
    try:
        actions[action](approval, g.user)
    except approvals.ApprovalError as error:
        db.session.rollback()
        flash(str(error), "danger")
    else:
        messages = {"approve": f"Election status changed to {approval.to_status}.",
                    "reject": "Request rejected. The election was not changed.",
                    "cancel": "Request cancelled."}
        flash(messages[action], "success")
    return redirect(url_for("admin.approval_list"))


@bp.get("/alerts")
@role_required("admin")
def alert_list():
    # SEC14: open alerts first, then the most recent acknowledged ones.
    open_alerts = db.session.scalars(db.select(SecurityAlert).where(SecurityAlert.acknowledged_at.is_(None))
                                     .order_by(SecurityAlert.id.desc())).all()
    reviewed = db.session.scalars(db.select(SecurityAlert).where(SecurityAlert.acknowledged_at.is_not(None))
                                  .order_by(SecurityAlert.acknowledged_at.desc()).limit(20)).all()
    return render_template("admin/alerts.html", open_alerts=open_alerts, reviewed=reviewed)


@bp.post("/alerts/<int:alert_id>/acknowledge")
@role_required("admin")
def acknowledge_alert(alert_id):
    alert = db.get_or_404(SecurityAlert, alert_id)
    if alert.acknowledged_at is not None:
        flash("This alert was already acknowledged.", "info")
    else:
        alert.acknowledged_by = g.user.id
        alert.acknowledged_at = utc_now()
        audit.record("alert.acknowledge", target_type="security_alert", target_id=alert.id,
                     details={"rule": alert.rule})
        db.session.commit()
        flash("Alert acknowledged.", "success")
    return redirect(url_for("admin.alert_list"))
