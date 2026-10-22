"""SEC-04 central HTTP enforcement, after the factory's identity/session guard."""

from flask import abort, current_app, g, redirect, request, session, url_for
from sqlalchemy.exc import SQLAlchemyError

from ..extensions import db
from ..services import audit
from .permissions import can_access_route


def enforce_route_permissions():
    """Deny every matched operation without an explicit permission/public policy.

    Runs before blueprint handlers and CSRF decorators. Unmatched URLs/methods
    retain Flask's 404/405 handling and cannot dispatch an application view.
    """
    if request.url_rule is None:
        return None
    if can_access_route(g.user, request.endpoint, request.method,
                        mfa_verified=session.get("mfa_verified"),
                        automatic_options=request.url_rule.provide_automatic_options):
        return None

    # SEC-05 — A denied operation must not extend session activity even if the
    # existing role marker tentatively identified this as a protected request.
    g.session_activity = None
    if g.user is None:
        return redirect(url_for("auth.login"))

    try:
        # Preserve the established SEC12 event shape and SEC14 monitoring rule.
        # Use only the URL path, never query/form/header claims or submitted
        # credentials, session identifiers, verification codes or ballot choices.
        view = current_app.view_functions[request.endpoint]
        audit.record("access.denied", "denied", actor=g.user,
            details={"path": request.path,
                     "required_role": getattr(view, "required_session_role", None)},
            commit=True)
    except (audit.AuditLogError, SQLAlchemyError):
        db.session.rollback()
        # A rollback expires ORM objects. Avoid a database-backed error layout
        # during an outage, and never execute the protected view as a fallback.
        return "Access verification is temporarily unavailable. Please try again later.", 503, {
            "Cache-Control": "no-store", "Content-Type": "text/plain; charset=utf-8",
        }
    abort(403)
