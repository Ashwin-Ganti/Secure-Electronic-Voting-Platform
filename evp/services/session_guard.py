"""SEC-05 — Central request boundary for role-aware inactivity expiration.

The factory calls enforcement after resolving the user and credential/MFA state,
but before password-update restrictions or protected views. Activity is recorded
only after an authorized protected request returns HTTP 2xx/3xx.
"""

from flask import flash, g, redirect, request, session, url_for
from sqlalchemy.exc import SQLAlchemyError

from ..extensions import db
from ..security.permissions import Access, route_policy
from . import audit, mfa, sessions

_ACCOUNT_ENDPOINTS = {"index", "auth.change_password", "auth.logout"}


def revoke_current_session():
    """SEC-05 — Stage retirement before clearing/replacing browser credentials.

    Login/logout/password callers commit this alongside their existing changes
    and audit entries. No submitted user ID or session token selects the record.
    """
    return sessions.revoke_session(session.get("auth_session_token"), session.get("user_id"))


def _protected():
    policy = route_policy(request.endpoint, request.method)
    if policy is not None and policy.access is Access.AUTOMATIC_OPTIONS:
        return False
    # SEC-04 — Missing declarations are protected too. Public authentication and
    # framework OPTIONS do not count as activity; account routing still does.
    return (request.endpoint in _ACCOUNT_ENDPOINTS or
            (request.url_rule is not None and
             (policy is None or policy.access is Access.PERMISSION)))


def _expiration_message(role, seconds):
    duration = (f"{seconds // 60} minutes" if seconds % 60 == 0
                else f"{seconds} seconds")
    label = "Your administrator session" if role == "admin" else "Your session"
    return f"{label} expired after {duration} of inactivity. Please sign in again."


def enforce_session():
    """Reject expired protected requests before execution; never bootstrap a row."""
    user_id, role = g.user.id, g.user.role
    token = session.get("auth_session_token")
    try:
        decision = sessions.evaluate_session(token, user_id)
        role = g.user.role  # Evaluation refreshes the trusted database account.
        if not decision.active:
            # SEC-05 — A signed old cookie cannot resurrect this server record.
            retired = sessions.revoke_session(token, user_id)
            if retired and decision.status is sessions.SessionStatus.EXPIRED:
                # SEC-05 — Reuse SEC12: expiry and revocation commit together.
                # Record policy/outcome only, never a token or attempted ballot.
                audit.record("auth.session_expired", actor=g.user,
                    target_type="user", target_id=user_id,
                    details={"reason": "inactivity", "role": role,
                             "timeout_seconds": decision.timeout_seconds,
                             "reauthentication_required": True,
                             "mfa_required": mfa.requires_mfa(g.user)})
            db.session.commit()
    except (SQLAlchemyError, audit.AuditLogError, sessions.SessionPolicyConfigurationError):
        db.session.rollback()
        session.clear()
        g.user = None
        return "Session verification is temporarily unavailable. Please sign in again.", 503

    if not decision.active:
        session.clear()  # Includes MFA, pending MFA, credential version and ballot binding.
        g.user = None
        message = (_expiration_message(role, decision.timeout_seconds)
                   if decision.status is sessions.SessionStatus.EXPIRED
                   else "Please sign in again to verify your session.")
        flash(message, "warning")
        # Login/registration stay public, including an expired user's new login POST.
        return redirect(url_for("auth.login")) if _protected() else None

    # SEC-04 clears this tentative marker on denial, before a view can execute.
    if _protected():
        g.session_activity = (token, user_id)
    return None


def refresh_activity(response):
    """Update only the current authorized session, after successful protected access."""
    activity = getattr(g, "session_activity", None)
    if not activity or not 200 <= response.status_code < 400:
        return response
    token, user_id = activity
    # SEC-05 — Logout/password changes/new login may have cleared or replaced the
    # cookie. Never refresh their previous session using a stale request marker.
    if session.get("auth_session_token") != token or session.get("user_id") != user_id:
        return response
    try:
        decision = sessions.refresh_session(token, user_id)
        if decision.active:
            db.session.commit()
        else:
            db.session.rollback()
            session.clear()
    except (SQLAlchemyError, sessions.SessionPolicyConfigurationError):
        db.session.rollback()
        # A view may already have committed a vote/admin change. Preserve its
        # response rather than falsely reporting that successful mutation failed.
        # No extension is granted: the existing server deadline still applies.
        # A subsequent verification failure is rejected before its view executes.
    return response
