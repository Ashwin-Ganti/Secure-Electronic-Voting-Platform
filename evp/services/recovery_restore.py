"""SEC-20 — Verify, stage and publish a paired restore into a NEW directory.

Never replace active SQLite files individually. One same-filesystem directory
rename publishes the complete verified pair. Operators stop serving processes
before explicitly switching their live-data mount/configuration to this folder.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile
import time

from flask import current_app
from sqlalchemy.engine import URL
from sqlalchemy.exc import SQLAlchemyError

from ..extensions import db
from . import audit
from .recovery import (
    FORMAT_VERSION, RecoveryError, STORES, _deadline, _inspect, backup_directory,
    verify_recovery_set,
)
from .recovery_scheduler import worker_lock


def _restore_target(value):
    if not isinstance(value, (str, Path)) or not str(value).strip():
        raise RecoveryError("Specify a new, separate restore target directory.")
    candidate = Path(value).absolute()
    # Check the un-resolved final component too: broken links are still existing
    # destinations and must never be treated as an empty/new restore location.
    if candidate.is_symlink() or candidate.exists():
        raise RecoveryError("Restore target already exists; choose a new directory. No files were replaced.")
    target = candidate.resolve()
    root = backup_directory()
    if target == root or root in target.parents or target in root.parents:
        raise RecoveryError("Restore target must be outside recovery-set storage.")
    for bind in STORES.values():
        engine = db.engines[bind]
        value = engine.url.database
        if engine.dialect.name != "sqlite" or not value or value == ":memory:":
            raise RecoveryError("Restore requires file-backed SQLite configuration.")
        live = Path(value).resolve()
        # No source-existence check: restore must work when live files are lost.
        if target == live or target in live.parents:
            raise RecoveryError("Restore target cannot contain configured live database files.")
    return target


def verify_staged_audit(directory):
    """Reuse SEC12 verification against staged data, with the existing key.

    A separate Flask context gives this check its own ORM session and engines.
    Dispose every connection before publishing (also required on Windows).
    No audit events are appended to the restored historical snapshot.
    """
    from .. import create_app
    config = dict(current_app.config)
    config.update(
        SQLALCHEMY_DATABASE_URI=URL.create("sqlite", database=str(directory / "evp.sqlite")),
        SQLALCHEMY_BINDS={"registry": URL.create(
            "sqlite", database=str(directory / "citizen_registry.sqlite"))},
    )
    app = create_app(config)
    with app.app_context():
        try:
            if not audit.verify_chain().ok:
                raise RecoveryError("Restored audit chain verification failed; check the original audit signing key.")
        finally:
            db.session.remove()
            for engine in db.engines.values():
                engine.dispose()


def restore_recovery_set(identifier, target_dir):
    """Restore the same recovery set's pair without changing any existing data.

    Stop the automatic worker first: its lifetime lock also excludes retention
    throughout source verification, staging and publication. Manual backup
    creation may continue because completed sets are immutable.
    """
    started = time.monotonic()
    staging = None
    try:
        # Verify BEFORE creating target directories or copying anything.
        with worker_lock():
            manifest = verify_recovery_set(identifier)
            target = _restore_target(target_dir)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            staging = Path(tempfile.mkdtemp(prefix=".sec20-restore-", dir=target.parent))
            staging.chmod(0o700)
            source = backup_directory() / identifier
            for filename in STORES:
                # These are CLOSED recovery files, not live database copying.
                # The staged copy is checked against the verified source digest.
                path = staging / filename
                shutil.copyfile(source / filename, path)
                path.chmod(0o600)
            for filename, bind in STORES.items():
                if _inspect(staging / filename, _deadline(), bind) != manifest["databases"][filename]:
                    raise RecoveryError("Staged recovery database does not match the verified recovery set.")
            verify_staged_audit(staging)
            result = {"format_version": FORMAT_VERSION, "recovery_id": identifier,
                      "restored_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
                      "databases": manifest["databases"], "audit_chain": "verified",
                      "restore_elapsed_seconds": round(time.monotonic() - started, 6)}
            receipt = staging / "recovery.json"
            receipt.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            receipt.chmod(0o600)
            # Do not merge folders or move two SQLite files independently. A
            # single directory rename makes the pair visible together. This is
            # process-failure safety, not a host power-loss durability claim.
            if target.exists() or target.is_symlink():
                raise RecoveryError("Restore target appeared during staging; no existing files were replaced.")
            staging.rename(target)
            staging = None
            return result
    except (OSError, sqlite3.Error, SQLAlchemyError, ValueError, KeyError):
        raise RecoveryError("Restore failed; no completed target was published and existing data was not replaced.") from None
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)
