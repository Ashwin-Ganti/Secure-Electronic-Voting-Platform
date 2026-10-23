"""SEC-20 checkpoint 3 — Paired staging, audit verification and fail-closed publish."""

import hashlib
import json
from pathlib import Path
import sqlite3

import pytest

from evp.extensions import db
from evp.models import AuditLog
from evp.services import audit, recovery, recovery_restore as restore
from evp.services.recovery_scheduler import worker_lock


@pytest.fixture
def restore_app(app, tmp_path):
    app.config["BACKUP_DIRECTORY"] = str(tmp_path / "backups")
    with app.app_context():
        # A real signed entry/head ensures staged verification tests more than
        # an empty audit table; signing keys remain fixture-only configuration.
        audit.record("test.recovery_state", actor=None, details={"source": "fixture"}, commit=True)
        yield app


def _snapshot():
    return recovery.create_recovery_set()["recovery_id"]


def _hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _live_paths():
    return {name: Path(db.engines[bind].url.database) for name, bind in recovery.STORES.items()}


def test_paired_restore_preserves_exact_snapshot_and_audit(restore_app, tmp_path):
    identifier = _snapshot()
    target = tmp_path / "outputs" / "restored"
    source = recovery.backup_directory() / identifier
    before = {name: _hash(path) for name, path in _live_paths().items()}
    result = restore.restore_recovery_set(identifier, target)
    assert result["recovery_id"] == identifier and result["audit_chain"] == "verified"
    assert result["restore_elapsed_seconds"] >= 0
    assert set(path.name for path in target.iterdir()) == {*recovery.STORES, "recovery.json"}
    assert json.loads((target / "recovery.json").read_text()) == result
    for name in recovery.STORES:
        assert _hash(target / name) == _hash(source / name)
        with sqlite3.connect(target / name) as connection:
            assert connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    with sqlite3.connect(target / "evp.sqlite") as connection:
        assert connection.execute("SELECT count(*) FROM user").fetchone()[0] == 4
        assert connection.execute("SELECT action FROM audit_log").fetchall() == [("test.recovery_state",)]
    with sqlite3.connect(target / "citizen_registry.sqlite") as connection:
        assert connection.execute("SELECT count(*) FROM synthetic_elector").fetchone()[0] == 25
    assert {name: _hash(path) for name, path in _live_paths().items()} == before
    assert recovery.verify_recovery_set(identifier)["status"] == "complete"


@pytest.mark.parametrize("change", ["checksum", "missing", "manifest", "corruption"])
def test_bad_source_is_refused_before_target_creation(restore_app, tmp_path, change):
    identifier = _snapshot()
    source = recovery.backup_directory() / identifier
    if change == "checksum":
        with (source / "evp.sqlite").open("ab") as stream:
            stream.write(b"altered")
    elif change == "missing":
        (source / "citizen_registry.sqlite").unlink()
    elif change == "manifest":
        (source / "manifest.json").write_text("{}")
    else:
        path = source / "citizen_registry.sqlite"
        path.write_bytes(b"not sqlite")
        manifest = json.loads((source / "manifest.json").read_text())
        manifest["databases"][path.name].update(size_bytes=path.stat().st_size, sha256=_hash(path))
        (source / "manifest.json").write_text(json.dumps(manifest))
    parent = tmp_path / "must-not-be-created"
    with pytest.raises(recovery.RecoveryError):
        restore.restore_recovery_set(identifier, parent / "target")
    assert not parent.exists()


@pytest.mark.parametrize("kind", ["healthy", "empty", "file", "symlink", "broken-symlink"])
def test_existing_destinations_never_overwritten(restore_app, tmp_path, kind):
    identifier = _snapshot()
    target = tmp_path / "target"
    if kind == "file":
        target.write_text("keep this file")
    elif "symlink" in kind:
        other = tmp_path / "other"
        if kind == "symlink":
            other.mkdir()
        target.symlink_to(other, target_is_directory=True)
    else:
        target.mkdir()
        if kind == "healthy":
            for name in recovery.STORES:
                (target / name).write_text(f"healthy target sentinel {name}")
    before = {path.name: path.read_bytes() for path in target.glob("*") if path.is_file()}
    with pytest.raises(recovery.RecoveryError, match="already exists"):
        restore.restore_recovery_set(identifier, target)
    assert {path.name: path.read_bytes() for path in target.glob("*") if path.is_file()} == before
    if "symlink" in kind:
        assert target.is_symlink()
    elif kind == "file":
        assert target.read_text() == "keep this file"


@pytest.mark.parametrize("failure", ["second-copy", "staged-check", "rename"])
def test_failure_does_not_publish_any_partial_pair(restore_app, tmp_path, monkeypatch, failure):
    identifier = _snapshot()
    source = recovery.backup_directory() / identifier
    before = {name: _hash(source / name) for name in recovery.STORES}
    target = tmp_path / "outputs" / "restored"
    if failure == "second-copy":
        original = restore.shutil.copyfile

        def fail(source, target):
            if source.name == "citizen_registry.sqlite":
                raise OSError("fixture disk failure")
            return original(source, target)

        monkeypatch.setattr(restore.shutil, "copyfile", fail)
    elif failure == "staged-check":
        original = restore._inspect

        def fail(path, deadline, bind):
            result = original(path, deadline, bind)
            if bind == "registry":
                result["sha256"] = "00" * 32
            return result

        monkeypatch.setattr(restore, "_inspect", fail)
    else:
        def fail(*_):
            raise PermissionError("fixture rename failure")

        monkeypatch.setattr(Path, "rename", fail)
    with pytest.raises(recovery.RecoveryError):
        restore.restore_recovery_set(identifier, target)
    assert not target.exists()
    assert list(target.parent.iterdir()) == []
    assert {name: _hash(source / name) for name in recovery.STORES} == before


def test_wrong_audit_key_refuses_restore_and_cleans_staging(restore_app, tmp_path):
    identifier = _snapshot()
    restore_app.config["AUDIT_HMAC_KEY"] = "different-test-only-key"
    target = tmp_path / "outputs" / "restored"
    with pytest.raises(recovery.RecoveryError, match="audit chain"):
        restore.restore_recovery_set(identifier, target)
    assert not target.exists() and list(target.parent.iterdir()) == []


def test_restore_refuses_while_backup_worker_holds_lock(restore_app, tmp_path):
    identifier = _snapshot()
    target = tmp_path / "restored"
    with worker_lock():
        with pytest.raises(recovery.RecoveryError, match="lock unavailable"):
            restore.restore_recovery_set(identifier, target)
    assert not target.exists()
    assert restore.restore_recovery_set(identifier, target)["audit_chain"] == "verified"


def test_restore_rejects_backup_storage_as_destination(restore_app):
    identifier = _snapshot()
    with pytest.raises(recovery.RecoveryError, match="outside recovery-set storage"):
        restore.restore_recovery_set(identifier, recovery.backup_directory() / "restored")


def test_target_appearing_during_staging_is_preserved(restore_app, tmp_path, monkeypatch):
    identifier = _snapshot()
    target = tmp_path / "restored"
    original = restore.verify_staged_audit

    def appear(directory):
        original(directory)
        target.mkdir()
        (target / "sentinel").write_text("preserve")

    monkeypatch.setattr(restore, "verify_staged_audit", appear)
    with pytest.raises(recovery.RecoveryError, match="appeared during staging"):
        restore.restore_recovery_set(identifier, target)
    assert (target / "sentinel").read_text() == "preserve"
    assert set(path.name for path in target.iterdir()) == {"sentinel"}
    assert not list(tmp_path.glob(".sec20-restore-*"))


def test_restore_cli_requires_target_and_records_lifecycle(restore_app, tmp_path):
    identifier = _snapshot()
    runner = restore_app.test_cli_runner()
    missing = runner.invoke(args=["backup", "restore", identifier])
    assert missing.exit_code != 0 and "--target-dir" in missing.output
    target = tmp_path / "restored"
    result = runner.invoke(args=["backup", "restore", identifier, "--target-dir", str(target)])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["recovery_id"] == identifier
    entries = list(db.session.scalars(db.select(AuditLog).order_by(AuditLog.sequence)))
    assert [entry.action for entry in entries][-2:] == ["recovery.restore_initiated", "recovery.restore_completed"]
    assert audit.verify_chain().ok
    # Operation events belong to the current store, not the historical snapshot.
    with sqlite3.connect(target / "evp.sqlite") as connection:
        assert connection.execute("SELECT action FROM audit_log").fetchall() == [("test.recovery_state",)]


def test_restore_cli_failure_is_audited_without_target_changes(restore_app, tmp_path):
    identifier = _snapshot()
    target = tmp_path / "healthy"
    target.mkdir()
    (target / "sentinel").write_text("preserve")
    result = restore_app.test_cli_runner().invoke(
        args=["backup", "restore", identifier, "--target-dir", str(target)])
    assert result.exit_code != 0
    assert (target / "sentinel").read_text() == "preserve"
    last = db.session.scalar(db.select(AuditLog).order_by(AuditLog.sequence.desc()))
    assert last.action == "recovery.restore_failed" and last.outcome == "failure"
    assert audit.verify_chain().ok


def test_backup_creation_and_verification_failures_reuse_existing_audit(restore_app):
    runner = restore_app.test_cli_runner()
    created = runner.invoke(args=["backup", "create"])
    assert created.exit_code == 0, created.output
    result = runner.invoke(args=["backup", "verify", "../../sensitive-supplied-path"])
    assert result.exit_code != 0
    entries = list(db.session.scalars(db.select(AuditLog).order_by(AuditLog.sequence)))
    assert [entry.action for entry in entries][-2:] == ["recovery.backup_created", "recovery.verification_failed"]
    assert all("sensitive-supplied-path" not in entry.details for entry in entries)
    assert audit.verify_chain().ok


def test_missing_live_stores_do_not_prevent_restore_or_get_recreated_for_audit(restore_app, tmp_path):
    identifier = _snapshot()
    live = _live_paths()
    db.session.remove()
    for engine in db.engines.values():
        engine.dispose()
    for path in live.values():
        path.unlink()
    target = tmp_path / "restored"
    result = restore_app.test_cli_runner().invoke(
        args=["backup", "restore", identifier, "--target-dir", str(target)])
    assert result.exit_code == 0, result.output
    assert "could not be persisted" in result.stderr
    assert all(not path.exists() for path in live.values())
    assert all((target / name).is_file() for name in recovery.STORES)
