"""SEC-05 — Server-managed role-aware inactivity policy and session records.

Checkpoint 1 provides lifecycle primitives only; login and request enforcement
are connected in later checkpoints. Callers supply an already authenticated user
ID, never a submitted role or timestamp. Mutations are staged in the caller's
transaction, so later audit integration can commit or roll back with them.
"""

import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import timedelta, timezone
from enum import Enum

from flask import current_app

from ..extensions import db
from ..models import AuthenticatedSession, User, utc_now
from .passwords import credential_digest

_TOKEN = re.compile(r"[0-9a-f]{64}\Z")
_TIMEOUT_SETTINGS = {
    "admin": "ADMIN_INACTIVITY_TIMEOUT_SECONDS",
    "voter": "VOTER_INACTIVITY_TIMEOUT_SECONDS",
}


class SessionStatus(str, Enum):
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    INVALID = "INVALID"


class SessionPolicyConfigurationError(RuntimeError):
    """Invalid server configuration must never disable inactivity expiration."""


@dataclass(frozen=True)
class SessionDecision:
    status: SessionStatus
    timeout_seconds: int | None = None

    @property
    def active(self):
        return self.status is SessionStatus.ACTIVE


def timeout_for_role(role):
    """Select centrally configured policy; callers must resolve the DB role first."""
    setting = _TIMEOUT_SETTINGS.get(role)
    if setting is None:
        raise ValueError("Unsupported session role.")
    seconds = current_app.config.get(setting)
    if type(seconds) is not int or seconds <= 0:
        raise SessionPolicyConfigurationError("Session timeout configuration is invalid.")
    return seconds


def _token_digest(token):
    if not isinstance(token, str) or _TOKEN.fullmatch(token) is None:
        return None
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _utc(timestamp):
    # SQLite returns naive DateTimes even for timezone=True columns. They were
    # written as UTC; explicitly restore that meaning rather than local time.
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc)


def _user(user_id):
    if type(user_id) is not int or user_id <= 0:
        return None
    return db.session.get(User, user_id, populate_existing=True)


def start_session(user_id):
    """Stage a new session after complete authentication; return its opaque token.

    This helper does not authenticate a password or complete MFA. The eventual
    login caller must perform those existing checks before invoking it.
    """
    user = _user(user_id)
    if user is None or user.role not in _TIMEOUT_SETTINGS:
        raise ValueError("A valid authenticated account is required.")
    timeout_for_role(user.role)
    now = _utc(utc_now())
    token = secrets.token_hex(32)
    db.session.add(AuthenticatedSession(
        token_digest=_token_digest(token), user_id=user.id,
        credential_digest=credential_digest(user), created_at=now,
        last_activity_at=now,
    ))
    db.session.flush()
    return token


def _evaluate(token, user_id, now):
    digest = _token_digest(token)
    user = _user(user_id) if digest is not None else None
    record = (db.session.get(AuthenticatedSession, digest, populate_existing=True)
              if user is not None else None)
    if (record is None or record.user_id != user.id or record.revoked_at is not None
            or user.role not in _TIMEOUT_SETTINGS
            or record.credential_digest != credential_digest(user)):
        return SessionDecision(SessionStatus.INVALID), None
    seconds = timeout_for_role(user.role)
    created, last_activity = _utc(record.created_at), _utc(record.last_activity_at)
    # SEC-05 — Future activity or backwards time is not permission to extend a
    # session. A missing/invalid record is never silently initialized on access.
    if not created <= last_activity <= now:
        return SessionDecision(SessionStatus.INVALID), None
    status = (SessionStatus.EXPIRED if now - last_activity >= timedelta(seconds=seconds)
              else SessionStatus.ACTIVE)
    return SessionDecision(status, seconds), record


def evaluate_session(token, user_id):
    """Read current server state without refreshing activity or committing."""
    return _evaluate(token, user_id, _utc(utc_now()))[0]


def refresh_session(token, user_id):
    """Stage activity for this active session only; never revive an expired one."""
    now = _utc(utc_now())
    decision, record = _evaluate(token, user_id, now)
    if not decision.active:
        return decision
    # SEC-05 — Recheck the deadline/revocation in the write itself. A concurrent
    # revoke cannot be overwritten, and an older request cannot move time back.
    updated = db.session.execute(db.update(AuthenticatedSession).where(
        AuthenticatedSession.token_digest == record.token_digest,
        AuthenticatedSession.user_id == user_id,
        AuthenticatedSession.credential_digest == record.credential_digest,
        AuthenticatedSession.revoked_at.is_(None),
        AuthenticatedSession.last_activity_at > now - timedelta(seconds=decision.timeout_seconds),
        AuthenticatedSession.last_activity_at <= now,
    ).values(last_activity_at=now).execution_options(synchronize_session=False))
    if updated.rowcount != 1:
        return SessionDecision(SessionStatus.INVALID)
    return decision


def revoke_session(token, user_id):
    """Stage irreversible invalidation for one token/account; return whether changed."""
    digest = _token_digest(token)
    if digest is None or type(user_id) is not int or user_id <= 0:
        return False
    updated = db.session.execute(db.update(AuthenticatedSession).where(
        AuthenticatedSession.token_digest == digest,
        AuthenticatedSession.user_id == user_id,
        AuthenticatedSession.revoked_at.is_(None),
    ).values(revoked_at=_utc(utc_now())).execution_options(synchronize_session=False))
    return updated.rowcount == 1
