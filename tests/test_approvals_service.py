"""SEC13 unit tests for the dual authorisation rules (evp/services/approvals.py)."""
import pytest
from sqlalchemy.exc import IntegrityError

from evp.extensions import db
from evp.models import ApprovalRequest, AuditLog, Election, User
from evp.services import approvals


@pytest.fixture
def admins(app):
    """demo-admin plus a second administrator account."""
    with app.app_context():
        second = User(username="demo-admin2", role="admin")
        second.set_password("TEST-ONLY-long-admin2-pass")
        db.session.add(second)
        db.session.commit()
    return "demo-admin", "demo-admin2"


def _user(name):
    return db.session.scalar(db.select(User).where(User.username == name))


def _election():
    return db.session.get(Election, 1)


def test_request_alone_does_not_change_status(app, admins):
    """AC1: one approval alone cannot make the change."""
    with app.app_context():
        request = approvals.request_status_change(_election(), "closed", _user("demo-admin"))
        assert _election().status == "open"
        assert request.state == "pending" and request.from_status == "open" and request.to_status == "closed"


def test_requester_cannot_approve_own_request(app, admins):
    """AC2: the same account cannot be both requester and approver."""
    with app.app_context():
        request = approvals.request_status_change(_election(), "closed", _user("demo-admin"))
        with pytest.raises(approvals.ApprovalError, match="cannot approve your own"):
            approvals.approve(request, _user("demo-admin"))
        assert _election().status == "open" and request.state == "pending"
        denied = db.session.scalar(db.select(AuditLog).where(AuditLog.action == "approval.approve"))
        assert denied.outcome == "denied"


def test_database_refuses_self_decided_request(app, admins):
    """The check constraint blocks self-approval even if the app code is bypassed."""
    with app.app_context():
        admin = _user("demo-admin")
        db.session.add(ApprovalRequest(election_id=1, from_status="open", to_status="closed",
                                       state="approved", requested_by=admin.id, decided_by=admin.id))
        with pytest.raises(IntegrityError):
            db.session.commit()


def test_second_admin_approval_applies_change(app, admins):
    """AC3 and AC4: two different admins make the change happen and both are recorded."""
    with app.app_context():
        request = approvals.request_status_change(_election(), "closed", _user("demo-admin"))
        approvals.approve(request, _user("demo-admin2"))
        assert _election().status == "closed"
        assert request.state == "approved"
        assert request.requester.username == "demo-admin" and request.decider.username == "demo-admin2"
        assert request.requested_at is not None and request.decided_at is not None
        change = db.session.scalar(db.select(AuditLog).where(AuditLog.action == "election.status_change"))
        assert change.actor_username == "demo-admin2"
        assert '"requested_by": "demo-admin"' in change.details and '"approved_by": "demo-admin2"' in change.details


def test_second_admin_can_reject(app, admins):
    with app.app_context():
        request = approvals.request_status_change(_election(), "closed", _user("demo-admin"))
        approvals.reject(request, _user("demo-admin2"))
        assert _election().status == "open" and request.state == "rejected"
        assert request.decider.username == "demo-admin2"


def test_requester_can_cancel_but_others_cannot(app, admins):
    with app.app_context():
        request = approvals.request_status_change(_election(), "closed", _user("demo-admin"))
        with pytest.raises(approvals.ApprovalError, match="Only the administrator who made"):
            approvals.cancel(request, _user("demo-admin2"))
        with pytest.raises(approvals.ApprovalError, match="Use cancel"):
            approvals.reject(request, _user("demo-admin"))
        approvals.cancel(request, _user("demo-admin"))
        assert request.state == "cancelled" and _election().status == "open"


def test_decided_request_cannot_be_used_again(app, admins):
    with app.app_context():
        request = approvals.request_status_change(_election(), "closed", _user("demo-admin"))
        approvals.approve(request, _user("demo-admin2"))
        for action in (approvals.approve, approvals.reject):
            with pytest.raises(approvals.ApprovalError, match="already approved"):
                action(request, _user("demo-admin2"))


def test_only_one_pending_request_per_election(app, admins):
    with app.app_context():
        approvals.request_status_change(_election(), "closed", _user("demo-admin"))
        with pytest.raises(approvals.ApprovalError, match="already has a pending request"):
            approvals.request_status_change(_election(), "draft", _user("demo-admin2"))


def test_request_to_current_status_is_refused(app, admins):
    with app.app_context():
        with pytest.raises(approvals.ApprovalError, match="already open"):
            approvals.request_status_change(_election(), "open", _user("demo-admin"))


def test_every_step_is_audited(app, admins):
    """AC4: approval identities and outcomes are recorded in the audit log."""
    with app.app_context():
        first = approvals.request_status_change(_election(), "closed", _user("demo-admin"))
        approvals.reject(first, _user("demo-admin2"))
        second = approvals.request_status_change(_election(), "closed", _user("demo-admin2"))
        approvals.cancel(second, _user("demo-admin2"))
        third = approvals.request_status_change(_election(), "closed", _user("demo-admin"))
        approvals.approve(third, _user("demo-admin2"))
        entries = db.session.scalars(db.select(AuditLog).order_by(AuditLog.sequence)).all()
        assert [(e.action, e.actor_username) for e in entries] == [
            ("approval.request", "demo-admin"), ("approval.reject", "demo-admin2"),
            ("approval.request", "demo-admin2"), ("approval.cancel", "demo-admin2"),
            ("approval.request", "demo-admin"), ("election.status_change", "demo-admin2"),
        ]


def test_reopening_by_approval_hides_released_results(app, admins):
    """SEC17 rule still applies when the status change goes through SEC13 approval."""
    with app.app_context():
        election = _election()
        election.status = "closed"
        election.results_released = True
        election.results_released_by = _user("demo-admin").id
        db.session.commit()
        request = approvals.request_status_change(election, "open", _user("demo-admin"))
        assert _election().results_released  # still released while only requested
        approvals.approve(request, _user("demo-admin2"))
        election = _election()
        assert election.status == "open"
        assert not election.results_released
        assert election.results_released_at is None and election.results_released_by is None
