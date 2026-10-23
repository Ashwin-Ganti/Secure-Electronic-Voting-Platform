"""SEC-20 — Best-effort operator events using the existing SEC12 audit chain.

Operations must still be usable after loss/corruption of the live application
database. Never initialize a missing store to log its recovery, and never write
operation events into immutable backup files or restored historical snapshots.
"""

from pathlib import Path

from flask import current_app
from sqlalchemy.exc import SQLAlchemyError

from ..extensions import db
from . import audit
from .recovery import ID_PATTERN


def record_recovery_event(action, identifier, *, outcome="success"):
    """Return False when persistence is unavailable; callers show a warning.

    A separate context avoids committing/rolling back any caller-owned ORM work.
    Only operator CLI paths call this helper; the read-only worker never does.
    """
    engine = db.engines[None]
    filename = engine.url.database
    if engine.dialect.name != "sqlite" or not filename or not Path(filename).is_file():
        return False
    # Never log arbitrary user-supplied path-like IDs or error diagnostics.
    details = {"source": "cli"}
    if isinstance(identifier, str) and ID_PATTERN.fullmatch(identifier):
        details["recovery_id"] = identifier
    app = current_app._get_current_object()
    with app.app_context():
        try:
            if not audit.verify_chain().ok:
                return False
            audit.record(action, outcome, actor=None, target_type="recovery_set",
                         details=details, include_source_ip=False, commit=True)
            return True
        except (SQLAlchemyError, audit.AuditLogError, OSError):
            db.session.rollback()
            return False
