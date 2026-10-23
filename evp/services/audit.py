"""SEC12 Tamper-Evident Audit Logging.

How it works:
- Every entry gets entry_hash = HMAC-SHA256(key, entry data + previous entry's hash).
  Changing or deleting any entry breaks the chain from that point on.
- The key is not stored in the database, so someone who edits the database
  cannot just recalculate the hashes.
- AuditChainHead remembers the newest entry, so deleting the latest entries
  is also detected.
- Database triggers block UPDATE and DELETE on the audit table.
- Ballot choices and secrets are never allowed in an audit entry.
"""
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone

from flask import current_app, g, has_app_context, has_request_context, request

from ..extensions import db
from ..models import AuditChainHead, AuditLog
from . import monitoring

GENESIS_HASH = "0" * 64
OUTCOMES = ("success", "failure", "denied")

# Fields that could reveal how someone voted, or a secret, are refused.
FORBIDDEN_DETAIL_KEYS = {
    "ballot", "candidate", "candidate_id", "candidate_name", "choice", "preference",
    "preferences", "selection", "vote", "password", "confirm_password", "secret",
    "otp", "totp", "token", "verification_code", "verification_code_hash",
    "current_password", "new_password",
    # SEC-05 — Session bearer values must never enter audit details.
    "session_id", "session_token", "auth_session_token",
    # SEC-09 — Neither bearer credentials nor their identity-side digests belong here.
    "authorisation_token", "token_digest", "session_digest", "authorisation_digest",
}

_CURRENT_USER = object()


class AuditLogError(ValueError):
    pass


@dataclass
class VerificationResult:
    ok: bool
    checked: int
    head_sequence: int
    problems: list = field(default_factory=list)


def audit_key():
    key = current_app.config.get("AUDIT_HMAC_KEY")
    if key:
        return key.encode() if isinstance(key, str) else key
    # Derive a separate key from SECRET_KEY so the session key is not reused directly.
    secret = current_app.config["SECRET_KEY"]
    secret = secret.encode() if isinstance(secret, str) else secret
    return hmac.new(secret, b"evp-audit-log", hashlib.sha256).digest()


def _entry_data(entry):
    # Everything that is protected by the hash, in a fixed order.
    data = {
        "seq": entry.sequence, "ts": entry.created_at,
        "actor_id": entry.actor_id, "actor_username": entry.actor_username,
        "actor_role": entry.actor_role, "action": entry.action, "outcome": entry.outcome,
        "target_type": entry.target_type, "target_id": entry.target_id,
        "details": entry.details, "source_ip": entry.source_ip, "prev": entry.prev_hash,
    }
    return json.dumps(data, sort_keys=True).encode()


def compute_entry_hash(entry, key=None):
    return hmac.new(key or audit_key(), _entry_data(entry), hashlib.sha256).hexdigest()


def _head_mac(sequence, entry_hash, key):
    return hmac.new(key, f"head:{sequence}:{entry_hash}".encode(), hashlib.sha256).hexdigest()


def _clean_details(details):
    details = details or {}
    for name, value in details.items():
        if name.lower() in FORBIDDEN_DETAIL_KEYS:
            raise AuditLogError(f"'{name}' is not allowed in audit details.")
        if isinstance(value, (dict, list)):
            raise AuditLogError("Audit details must be simple values.")
    return json.dumps(details, sort_keys=True)


def _get_head_for_update(key):
    # Updating the head row first locks it, so two requests cannot both
    # read the same previous hash and split the chain.
    result = db.session.execute(
        db.update(AuditChainHead).where(AuditChainHead.id == 1)
        .values(sequence=AuditChainHead.sequence)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount == 0:
        head = AuditChainHead(id=1, sequence=0, entry_hash=GENESIS_HASH,
                              head_mac=_head_mac(0, GENESIS_HASH, key))
        db.session.add(head)
        db.session.flush()
        return head
    return db.session.execute(
        db.select(AuditChainHead).where(AuditChainHead.id == 1)
        .execution_options(populate_existing=True)
    ).scalar_one()


def record(action, outcome="success", *, actor=_CURRENT_USER, target_type=None,
           target_id=None, details=None, commit=False, include_source_ip=True):
    """Add an audit entry. Call it before db.session.commit() so the action and
    its log entry are saved together. Use commit=True when nothing else is saved
    (for example a failed login)."""
    if outcome not in OUTCOMES:
        raise AuditLogError(f"Unknown outcome: {outcome}")
    if not action or len(action) > 64:
        raise AuditLogError("Action must be 1 to 64 characters.")
    if actor is _CURRENT_USER:
        actor = g.get("user") if has_app_context() else None

    details_json = _clean_details(details)
    key = audit_key()
    head = _get_head_for_update(key)
    entry = AuditLog(
        sequence=head.sequence + 1,
        created_at=datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        actor_id=actor.id if actor else None,
        actor_username=actor.username if actor else None,
        actor_role=actor.role if actor else None,
        action=action,
        outcome=outcome,
        target_type=target_type,
        target_id=target_id,
        details=details_json,
        source_ip=request.remote_addr if include_source_ip and has_request_context() else None,
        prev_hash=head.entry_hash,
    )
    entry.entry_hash = compute_entry_hash(entry, key)
    head.sequence = entry.sequence
    head.entry_hash = entry.entry_hash
    head.head_mac = _head_mac(entry.sequence, entry.entry_hash, key)
    db.session.add(entry)
    # SEC14: check the new entry against the monitoring rules.
    monitoring.check(entry)
    if commit:
        db.session.commit()
    return entry


def verify_chain(key=None, *, session=None):
    """Recalculate every hash and return a list of problems found."""
    key = key or audit_key()
    # SEC11 — Offline verification may bind a read-only Session to held source
    # locks; use the same verifier without mutating the live scoped session.
    session = session if session is not None else db.session
    problems = []
    expected_seq = 1
    expected_prev = GENESIS_HASH
    last = None
    entries = session.scalars(
        db.select(AuditLog).order_by(AuditLog.sequence).execution_options(populate_existing=True)
    ).all()

    for entry in entries:
        if entry.sequence != expected_seq:
            problems.append(f"Entry #{entry.sequence}: expected #{expected_seq}, entries are missing.")
        if entry.prev_hash != expected_prev:
            problems.append(f"Entry #{entry.sequence}: link to the previous entry is broken.")
        if not hmac.compare_digest(entry.entry_hash, compute_entry_hash(entry, key)):
            problems.append(f"Entry #{entry.sequence}: data does not match its hash (entry was modified).")
        expected_seq = entry.sequence + 1
        expected_prev = entry.entry_hash
        last = entry

    head = session.execute(
        db.select(AuditChainHead).where(AuditChainHead.id == 1)
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    last_seq = last.sequence if last else 0
    last_hash = last.entry_hash if last else GENESIS_HASH
    if head is None:
        if entries:
            problems.append("Chain head record is missing.")
    else:
        if not hmac.compare_digest(head.head_mac, _head_mac(head.sequence, head.entry_hash, key)):
            problems.append("Chain head record was modified.")
        if head.sequence != last_seq or head.entry_hash != last_hash:
            problems.append(f"Chain head expects entry #{head.sequence} but the log ends at "
                            f"#{last_seq}, so recent entries were removed.")

    return VerificationResult(ok=not problems, checked=len(entries),
                              head_sequence=head.sequence if head else 0, problems=problems)


def security_failure(action, reason, *, election_id=None, status=409, persist=True):
    """Persist a sanitized detection after rollback; never commit a failed action.

    Emit independently first, so an unavailable audit store does not hide the
    incident. False means callers must preserve their unavailable/fail-closed path.
    Identity/IP suppression is mandatory for all events through this interface.
    """
    from sqlalchemy.exc import SQLAlchemyError
    from ..security.storage import StorageConfigurationError
    from ..security.events import emit
    emit(action, reason, status, election_id)
    if not persist:
        try:
            db.session.rollback()
        except SQLAlchemyError:
            pass
        return False
    try:
        db.session.rollback()
        record(action, 'failure', actor=None,
               target_type='election' if election_id is not None else None,
               target_id=election_id, details={'reason': reason},
               include_source_ip=False, commit=True)
        return True
    except (AuditLogError, SQLAlchemyError, StorageConfigurationError):
        try:
            db.session.rollback()
        except SQLAlchemyError:
            pass
        emit('audit.persistence_failed', 'audit_write_failed', 503, election_id)
        return False
