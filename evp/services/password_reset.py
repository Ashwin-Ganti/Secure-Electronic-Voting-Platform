"""FEA-005 Forgot password.

A user who has forgotten their password proves who they are with the current
6-digit code from their authenticator app (set up in SEC03), then chooses a new
password. There is no email in this prototype, so the authenticator app is the
second thing the user has.

- The new password is checked against the password policy first, so a typo
  does not use up the code.
- Every identity failure (unknown username, no MFA set up, wrong, expired or
  already used code) gives the same message, so the form does not reveal which
  usernames exist.
- After 5 failed attempts for a username in 10 minutes, resets for that username
  are refused for a while, so codes cannot be guessed. SEC14 raises an alert.
- A successful reset logs out every existing session of the account (SEC-05)
  and is written to the audit log (SEC12).
"""
import json
from datetime import datetime, timedelta, timezone

from ..extensions import db
from ..models import AuditLog, AuthenticatedSession, User, utc_now
from . import audit, mfa, passwords

GENERIC_ERROR = ("The username or authenticator code is not correct, or this account "
                 "cannot be reset here. Please try again.")
MAX_FAILURES = 5
FAILURE_WINDOW = timedelta(minutes=10)


class PasswordResetError(ValueError):
    pass


def recent_failures(username):
    """Failed reset attempts for this username in the last 10 minutes."""
    since = (datetime.now(timezone.utc) - FAILURE_WINDOW).isoformat(timespec="microseconds")
    entries = db.session.scalars(db.select(AuditLog).where(
        AuditLog.action == "auth.password_reset", AuditLog.outcome == "failure",
        AuditLog.created_at >= since)).all()
    return sum(1 for entry in entries if json.loads(entry.details).get("username") == username)


def _fail(username, reason):
    # The reason is only in the audit log, never shown to the user.
    audit.record("auth.password_reset", "failure", actor=None,
                 details={"username": username[:80], "reason": reason}, commit=True)
    raise PasswordResetError(GENERIC_ERROR)


def reset_password(username, code, new_password, confirm_password):
    """Reset the password and return the user, or raise PasswordResetError."""
    username = (username or "").strip()
    if new_password != confirm_password:
        raise PasswordResetError("Passwords do not match.")
    errors = passwords.password_errors(new_password, username)
    if errors:
        raise PasswordResetError(" ".join(errors))

    if recent_failures(username) >= MAX_FAILURES:
        _fail(username, "too many attempts")
    user = db.session.scalar(db.select(User).where(User.username == username))
    credential = mfa.get_credential(user) if user is not None else None
    if user is None:
        _fail(username, "unknown username")
    if credential is None or not credential.confirmed:
        _fail(username, "no authenticator set up")
    if not mfa.verify_code(credential, code):
        _fail(username, "wrong code")
    if user.check_password(new_password):
        db.session.commit()  # keep the code marked as used
        raise PasswordResetError("Choose a password different from your current password.")

    user.set_password(new_password)
    passwords.assess_password(user, new_password)
    # Log out every existing session of this account (SEC-05 session records).
    db.session.execute(db.update(AuthenticatedSession).where(
        AuthenticatedSession.user_id == user.id, AuthenticatedSession.revoked_at.is_(None),
    ).values(revoked_at=utc_now()).execution_options(synchronize_session=False))
    audit.record("auth.password_reset", actor=user, target_type="user", target_id=user.id)
    db.session.commit()
    return user
