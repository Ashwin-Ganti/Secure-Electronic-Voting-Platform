"""SEC14 Security Monitoring and Anomaly Alerting.

Every new audit log entry (SEC12) is checked against a few simple rules. When a
rule matches, a SecurityAlert is saved and shown to admins on the Security
alerts page. The same rule does not raise a second alert for the same user or
IP address within the time window, so admins are not flooded.

Rules (all within 10 minutes):
- failed_logins_user: 5 failed logins for the same username.
- failed_logins_ip: 10 failed logins from the same IP address, for any usernames
  (one person trying many accounts).
- mfa_failures: 3 wrong MFA codes for the same account. The password was
  correct, so someone else may know it.
- access_denied: 5 blocked requests by the same account to pages outside its role.
- self_approval: an admin tries to approve their own SEC13 status change request.
- password_reset_failures: 5 failed FEA-005 password resets for the same username
  (someone may be guessing authenticator codes).
"""
import json
from datetime import datetime, timedelta, timezone

from ..extensions import db
from ..models import AuditLog, SecurityAlert

WINDOW = timedelta(minutes=10)
FAILED_LOGINS_PER_USER = 5
FAILED_LOGINS_PER_IP = 10
MFA_FAILURES = 3
ACCESS_DENIED = 5
PASSWORD_RESET_FAILURES = 5


def _now():
    return datetime.now(timezone.utc)


def _recent(action, outcome):
    """Audit entries with this action and outcome from the last 10 minutes."""
    since = (_now() - WINDOW).isoformat(timespec="microseconds")
    return db.session.scalars(db.select(AuditLog).where(
        AuditLog.action == action, AuditLog.outcome == outcome, AuditLog.created_at >= since)).all()


def _username(entry):
    return json.loads(entry.details).get("username")


def _raise_alert(rule, severity, message, username=None, source_ip=None):
    """Save an alert, unless the same rule already fired for the same user or IP recently."""
    already = db.session.scalar(db.select(SecurityAlert.id).where(
        SecurityAlert.rule == rule, SecurityAlert.username == username,
        SecurityAlert.source_ip == source_ip, SecurityAlert.created_at >= _now() - WINDOW))
    if already is not None:
        return None
    alert = SecurityAlert(rule=rule, severity=severity, message=message[:255],
                          username=username, source_ip=source_ip, created_at=_now())
    db.session.add(alert)
    return alert


def check(entry):
    """Run the rules for one new audit entry. Called from audit.record()."""
    if entry.action == "auth.login" and entry.outcome == "failure":
        failures = _recent("auth.login", "failure")
        username = _username(entry)
        same_user = [e for e in failures if _username(e) == username]
        if len(same_user) >= FAILED_LOGINS_PER_USER:
            _raise_alert("failed_logins_user", "medium",
                         f"{len(same_user)} failed logins for username '{username}' in 10 minutes.",
                         username=username)
        if entry.source_ip:
            same_ip = [e for e in failures if e.source_ip == entry.source_ip]
            if len(same_ip) >= FAILED_LOGINS_PER_IP:
                _raise_alert("failed_logins_ip", "high",
                             f"{len(same_ip)} failed logins from {entry.source_ip} in 10 minutes.",
                             source_ip=entry.source_ip)

    elif entry.action == "auth.mfa" and entry.outcome == "failure":
        same_user = [e for e in _recent("auth.mfa", "failure") if e.actor_id == entry.actor_id]
        if len(same_user) >= MFA_FAILURES:
            _raise_alert("mfa_failures", "high",
                         f"{len(same_user)} wrong MFA codes for '{entry.actor_username}' in 10 minutes. "
                         "The password was correct, so it may be known to someone else.",
                         username=entry.actor_username)

    elif entry.action == "access.denied":
        same_user = [e for e in _recent("access.denied", "denied") if e.actor_id == entry.actor_id]
        if len(same_user) >= ACCESS_DENIED:
            _raise_alert("access_denied", "medium",
                         f"'{entry.actor_username}' was blocked from {len(same_user)} pages outside "
                         "their role in 10 minutes.", username=entry.actor_username)

    elif entry.action == "approval.approve" and entry.outcome == "denied":
        _raise_alert("self_approval", "high",
                     f"Administrator '{entry.actor_username}' tried to approve their own status change request.",
                     username=entry.actor_username)

    elif entry.action == "auth.password_reset" and entry.outcome == "failure":
        username = _username(entry)
        same_user = [e for e in _recent("auth.password_reset", "failure") if _username(e) == username]
        if len(same_user) >= PASSWORD_RESET_FAILURES:
            _raise_alert("password_reset_failures", "high",
                         f"{len(same_user)} failed password resets for username '{username}' in 10 minutes. "
                         "Someone may be guessing authenticator codes.", username=username)
