"""SEC13 Dual Authorisation for Sensitive Election Changes.

Changing an election's status (open, close or back to draft) is a high-impact
action, so it is split into two steps done by two different administrators:
1. One admin creates a request. Nothing changes yet.
2. A different admin approves it, and only then the status changes.
The requester can cancel their own request, and another admin can reject it.
Every step is written to the SEC12 audit log.
"""
from datetime import datetime, timezone

from ..extensions import db
from ..models import ApprovalRequest, User
from ..security.permissions import Permission, role_has_permission
from . import audit


class ApprovalError(ValueError):
    pass


def _require_permission(user, permission):
    # Internal callers supply an actor, but only its stored identity grants rights.
    user_id = user.id if user is not None else None
    user = db.session.get(User, user_id, populate_existing=True) if user_id is not None else None
    if user is None or not role_has_permission(user.role, permission):
        raise ApprovalError("Only an authorised administrator can manage status approvals.")
    return user


def pending_request(election):
    return db.session.scalar(db.select(ApprovalRequest).where(
        ApprovalRequest.election_id == election.id, ApprovalRequest.state == "pending"))


def request_status_change(election, new_status, user):
    """Create a pending request. The election itself is not changed."""
    user = _require_permission(user, Permission.ADMIN_STATUS_REQUEST)
    if new_status == election.status:
        raise ApprovalError(f"The election is already {new_status}.")
    if pending_request(election) is not None:
        raise ApprovalError("This election already has a pending request. Approve, reject or cancel it first.")
    request = ApprovalRequest(election_id=election.id, from_status=election.status, to_status=new_status,
                              requested_by=user.id)
    db.session.add(request)
    db.session.flush()
    audit.record("approval.request", actor=user, target_type="election", target_id=election.id,
                 details={"request_id": request.id, "from": request.from_status, "to": new_status})
    db.session.commit()
    return request


def _check_pending(request):
    if request.state != "pending":
        raise ApprovalError(f"This request was already {request.state}.")


def _decide(request, user, state):
    request.state = state
    request.decided_by = user.id
    request.decided_at = datetime.now(timezone.utc)


def approve(request, user):
    """Apply the change. Only a different administrator may approve."""
    user = _require_permission(user, Permission.ADMIN_APPROVAL_DECIDE)
    _check_pending(request)
    if request.requested_by == user.id:
        audit.record("approval.approve", "denied", actor=user, target_type="election",
                     target_id=request.election_id, details={"request_id": request.id,
                                                             "reason": "own request"}, commit=True)
        raise ApprovalError("You cannot approve your own request. Another administrator must approve it.")
    election = request.election
    if election.status != request.from_status:
        raise ApprovalError("The election status has changed since this request was made.")
    if request.to_status == "open" and not election.candidates:
        raise ApprovalError("Add at least one candidate before opening the election.")
    election.status = request.to_status
    # SEC17: if an election is reopened or moved to draft, its released results are hidden again.
    if request.to_status != "closed" and election.results_released:
        election.results_released = False
        election.results_released_at = None
        election.results_released_by = None
    _decide(request, user, "approved")
    audit.record("election.status_change", actor=user, target_type="election", target_id=election.id,
                 details={"from": request.from_status, "to": request.to_status, "request_id": request.id,
                          "requested_by": request.requester.username, "approved_by": user.username})
    db.session.commit()


def reject(request, user):
    """Another administrator turns the request down. The election is not changed."""
    user = _require_permission(user, Permission.ADMIN_APPROVAL_DECIDE)
    _check_pending(request)
    if request.requested_by == user.id:
        raise ApprovalError("Use cancel for your own request.")
    _decide(request, user, "rejected")
    audit.record("approval.reject", actor=user, target_type="election", target_id=request.election_id,
                 details={"request_id": request.id, "requested_by": request.requester.username})
    db.session.commit()


def cancel(request, user):
    """The requester withdraws their own request."""
    user = _require_permission(user, Permission.ADMIN_APPROVAL_DECIDE)
    _check_pending(request)
    if request.requested_by != user.id:
        raise ApprovalError("Only the administrator who made the request can cancel it.")
    request.state = "cancelled"
    request.decided_at = datetime.now(timezone.utc)
    audit.record("approval.cancel", actor=user, target_type="election", target_id=request.election_id,
                 details={"request_id": request.id})
    db.session.commit()
