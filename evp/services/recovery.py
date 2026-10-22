"""SEC-20 — Paired, verified SQLite recovery sets (format version 1).

Each SQLite snapshot is transactionally consistent independently. Sequential
snapshots do NOT provide a distributed transaction across the two databases.
SHA-256 detects changes relative to a trusted manifest, not malicious rewriting
of both data and manifest. Backups are sensitive and are not encrypted here.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import shutil
import sqlite3
import time
from uuid import uuid4

from flask import current_app

from ..extensions import db


FORMAT_VERSION = 1
STORES = {"evp.sqlite": None, "citizen_registry.sqlite": "registry"}
ID_PATTERN = re.compile(r"backup-\d{8}T\d{12}Z-[0-9a-f]{32}")


class RecoveryError(Exception):
    """Safe operator message; never include SQL diagnostics or row values."""


def backup_directory():
    value = current_app.config["BACKUP_DIRECTORY"]
    if not isinstance(value, (str, Path)) or not str(value).strip():
        raise RecoveryError("Configure a nonempty BACKUP_DIRECTORY.")
    path = Path(value)
    if not path.is_absolute():
        path = Path(current_app.root_path).parent / path
    return path.resolve()


def _deadline():
    timeout = current_app.config["BACKUP_TIMEOUT_SECONDS"]
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout) or timeout <= 0):
        raise RecoveryError("BACKUP_TIMEOUT_SECONDS must be a positive finite number.")
    return time.monotonic() + timeout


@contextmanager
def _readonly(path, deadline):
    # SEC-20 — mode=ro refuses missing sources instead of creating an empty DB.
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0.1)
    connection.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
    try:
        yield connection
    finally:
        connection.close()


def _sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _inspect(path, deadline, bind):
    with _readonly(path, deadline) as connection:
        # SEC-20 — Full scans run only in explicit backup/verification, never
        # public readiness requests. Do not expose diagnostic rows on failure.
        if connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise RecoveryError("SQLite integrity verification failed.")
        if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RecoveryError("SQLite foreign-key verification failed.")
        schema = connection.execute(
            "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name"
        ).fetchall()
        tables = {row[1] for row in schema if row[0] == "table"}
        if not set(db.metadatas[bind].tables).issubset(tables):
            raise RecoveryError("Required application tables are missing from a recovery database.")
        # Only schema fingerprints/version numbers leave the database boundary.
        schema_digest = hashlib.sha256(json.dumps(schema).encode()).hexdigest()
        user_version = connection.execute("PRAGMA user_version").fetchone()[0]
    return {"filename": path.name, "size_bytes": path.stat().st_size,
            "sha256": _sha256(path), "integrity": "ok",
            "schema_sha256": schema_digest, "user_version": user_version}


def _sources(root):
    paths = {}
    for filename, bind in STORES.items():
        engine = db.engines[bind]
        value = engine.url.database
        if engine.dialect.name != "sqlite" or not value or value == ":memory:":
            raise RecoveryError("Recovery requires two file-backed SQLite databases.")
        path = Path(value).resolve()
        # A recovery root cannot contain/replace live data. The default root is
        # separate from instance; custom roots must also stay outside instance.
        instance = Path(current_app.instance_path).resolve()
        if root == instance or instance in root.parents or root == path or root in path.parents:
            raise RecoveryError("Backup storage must be separate from live database storage.")
        if not path.is_file():
            raise RecoveryError("Both source databases must exist and be initialized.")
        paths[filename] = path
    if len(set(paths.values())) != len(STORES):
        raise RecoveryError("Application and registry must use distinct SQLite files.")
    return paths


def create_recovery_set():
    """Snapshot both stores; publish only after the complete pair verifies."""
    staging = None
    try:
        deadline = _deadline()
        root = backup_directory()
        sources = _sources(root)
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        now = datetime.now(timezone.utc)
        identifier = f"backup-{now:%Y%m%dT%H%M%S%fZ}-{uuid4().hex}"
        candidate = root / (".incomplete-" + identifier)
        candidate.mkdir(mode=0o700)
        staging = candidate  # Cleanup owns only a directory we created ourselves.
        manifest = {"format_version": FORMAT_VERSION, "recovery_id": identifier,
                    "created_at": now.isoformat(timespec="microseconds"),
                    "application": "group24-evp", "status": "complete", "databases": {}}

        def progress(_status, _remaining, _total):
            if time.monotonic() >= deadline:
                raise RecoveryError("SQLite backup exceeded its configured time limit.")

        for filename, source in sources.items():
            target = staging / filename
            # SEC-20 — The supported online API includes committed WAL data;
            # copying a live main file alone would not provide that guarantee.
            with _readonly(source, deadline) as reader:
                writer = sqlite3.connect(target)
                try:
                    reader.backup(writer, pages=256, progress=progress, sleep=0.05)
                finally:
                    writer.close()
            target.chmod(0o600)
            manifest["databases"][filename] = _inspect(target, deadline, STORES[filename])
        manifest_path = staging / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        manifest_path.chmod(0o600)
        # SEC-20 — Hidden incomplete sets are never offered as recovery points.
        final = root / identifier
        if final.exists():
            raise RecoveryError("Recovery ID already exists; no set was overwritten.")
        staging.rename(final)
        staging = None
        return manifest
    except (OSError, sqlite3.Error, ValueError, KeyError):
        raise RecoveryError("Recovery set creation failed; no completed set was published.") from None
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)


def verify_recovery_set(identifier):
    """Reject malformed, incomplete, altered or structurally invalid pairs."""
    if not isinstance(identifier, str) or not ID_PATTERN.fullmatch(identifier):
        raise RecoveryError("Invalid recovery-set ID.")
    try:
        deadline = _deadline()
        directory = backup_directory() / identifier
        expected = {*STORES, "manifest.json"}
        if directory.is_symlink() or {item.name for item in directory.iterdir()} != expected:
            raise RecoveryError("Recovery set has missing or unexpected files.")
        if any((directory / name).is_symlink() or not (directory / name).is_file()
               for name in expected):
            raise RecoveryError("Recovery files must be regular files, not links.")
        path = directory / "manifest.json"
        if path.stat().st_size > 65536:
            raise RecoveryError("Recovery manifest is too large.")
        manifest = json.loads(path.read_text(encoding="utf-8"))
        if (not isinstance(manifest, dict)
                or type(manifest.get("format_version")) is not int
                or manifest["format_version"] != FORMAT_VERSION
                or manifest.get("recovery_id") != identifier
                or manifest.get("status") != "complete"
                or manifest.get("application") != "group24-evp"
                or not isinstance(manifest.get("databases"), dict)
                or set(manifest["databases"]) != set(STORES)):
            raise RecoveryError("Recovery manifest is incomplete or unsupported.")
        created = datetime.fromisoformat(manifest["created_at"])
        if created.tzinfo != timezone.utc:
            raise RecoveryError("Recovery creation time must be UTC.")
        for filename, bind in STORES.items():
            recorded = manifest["databases"][filename]
            target = directory / filename
            if (not isinstance(recorded, dict) or recorded.get("filename") != filename
                    or type(recorded.get("size_bytes")) is not int
                    or recorded["size_bytes"] <= 0 or recorded.get("integrity") != "ok"
                    or type(recorded.get("user_version")) is not int
                    or not 0 <= recorded["user_version"] <= 2_147_483_647
                    or any(not isinstance(recorded.get(key), str)
                           or not re.fullmatch(r"[0-9a-f]{64}", recorded[key])
                           for key in ("sha256", "schema_sha256"))):
                raise RecoveryError("Invalid database manifest metadata.")
            if target.stat().st_size != recorded["size_bytes"] or _sha256(target) != recorded.get("sha256"):
                raise RecoveryError("Recovery database size or SHA-256 verification failed.")
            actual = _inspect(target, deadline, bind)
            if actual != recorded:
                raise RecoveryError("Recovery database integrity or schema metadata does not match.")
        return manifest
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
        raise RecoveryError("Recovery set verification failed; set is not usable.") from None


def list_recovery_sets():
    """List valid sets and explicitly mark damaged ones; omit incomplete staging."""
    root = backup_directory()
    if not root.exists():
        return []
    entries = []
    try:
        for path in sorted(root.iterdir(), reverse=True):
            if not ID_PATTERN.fullmatch(path.name):
                continue
            try:
                manifest = verify_recovery_set(path.name)
                entries.append({"recovery_id": path.name, "status": "verified",
                                "created_at": manifest["created_at"]})
            except RecoveryError:
                entries.append({"recovery_id": path.name, "status": "invalid"})
    except OSError:
        raise RecoveryError("Recovery storage cannot be listed.") from None
    return entries


def positive_backup_setting(name):
    """SEC-20 — Strict positive integers, from Flask config or environment."""
    value = current_app.config[name]
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,9}", value):
        value = int(value)
    if type(value) is not int or not 1 <= value <= 2_147_483_647:
        raise RecoveryError(f"{name} must be a positive integer.")
    return value


def prune_recovery_sets(protected_id):
    """SEC-20 — Prune verified old sets only, after a successful new backup.

    The worker is the sole automatic pruner. Never remove invalid/incomplete or
    unrelated artifacts: those require explicit operator review. A failed new
    backup never reaches retention, preserving the previous recovery points.
    """
    count = positive_backup_setting("BACKUP_RETENTION_COUNT")
    verify_recovery_set(protected_id)  # Fail closed before deleting anything.
    candidates = []
    for entry in list_recovery_sets():
        if entry["status"] == "verified":
            candidates.append(entry)
    candidates.sort(key=lambda entry: (entry["created_at"], entry["recovery_id"]), reverse=True)
    keep = {entry["recovery_id"] for entry in candidates[:count]} | {protected_id}
    removed = []
    for entry in candidates:
        identifier = entry["recovery_id"]
        if identifier in keep:
            continue
        # Reverify immediately before pruning; a changed/invalid set is not an
        # eligible deletion target. No symlinks or in-progress sets are followed.
        try:
            verify_recovery_set(identifier)
        except RecoveryError:
            continue
        try:
            shutil.rmtree(backup_directory() / identifier)
        except OSError:
            raise RecoveryError("Backup retention failed; retained recovery points were not removed.") from None
        removed.append(identifier)
    return removed
