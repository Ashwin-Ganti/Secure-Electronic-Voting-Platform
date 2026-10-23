"""SEC-20 checkpoint 1: real SQLite snapshots, isolated sources and storage."""

from datetime import datetime, timezone
import hashlib
import json
import sqlite3

import pytest

from evp.extensions import db
from evp.services import recovery


@pytest.fixture
def recovery_app(app, tmp_path):
    app.config.update(BACKUP_DIRECTORY=str(tmp_path / "recovery-store"))
    with app.app_context():
        yield app


def _create():
    manifest = recovery.create_recovery_set()
    return manifest, recovery.backup_directory() / manifest["recovery_id"]


def _write_manifest(directory, manifest):
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def test_pair_manifest_hashes_integrity_and_representative_data(recovery_app):
    manifest, directory = _create()
    assert set(item.name for item in directory.iterdir()) == {*recovery.STORES, "manifest.json"}
    assert manifest == json.loads((directory / "manifest.json").read_text())
    assert manifest["format_version"] == 1 and manifest["status"] == "complete"
    assert datetime.fromisoformat(manifest["created_at"]).tzinfo == timezone.utc
    assert recovery.ID_PATTERN.fullmatch(manifest["recovery_id"])
    for filename, bind in recovery.STORES.items():
        path = directory / filename
        metadata = manifest["databases"][filename]
        assert metadata["filename"] == filename
        assert metadata["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert metadata["size_bytes"] == path.stat().st_size
        assert metadata["integrity"] == "ok"
        assert len(metadata["schema_sha256"]) == 64
        with sqlite3.connect(path) as connection:
            assert connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
            table = "user" if bind is None else "synthetic_elector"
            assert connection.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0] > 0
    # Only metadata goes into the manifest; no row, credential or key dumps.
    serialized = json.dumps(manifest)
    for sensitive in ("demo-admin", "DEMO-ELECTOR", "password_hash", "test-only-secret"):
        assert sensitive not in serialized
    assert recovery.verify_recovery_set(manifest["recovery_id"]) == manifest


def test_multiple_sets_are_unique_immutable_and_listed(recovery_app):
    first, directory = _create()
    original = (directory / "manifest.json").read_bytes()
    second, _ = _create()
    assert first["recovery_id"] != second["recovery_id"]
    assert (directory / "manifest.json").read_bytes() == original
    entries = recovery.list_recovery_sets()
    assert {entry["recovery_id"] for entry in entries} == {first["recovery_id"], second["recovery_id"]}
    assert all(entry["status"] == "verified" for entry in entries)


def test_empty_and_incomplete_storage_is_not_a_recovery_point(recovery_app):
    assert recovery.list_recovery_sets() == []
    root = recovery.backup_directory()
    (root / ".incomplete-backup-test").mkdir(parents=True)
    assert recovery.list_recovery_sets() == []


@pytest.mark.parametrize("filename", list(recovery.STORES))
def test_changed_bytes_are_rejected_and_listed_invalid(recovery_app, filename):
    manifest, directory = _create()
    path = directory / filename
    data = bytearray(path.read_bytes())
    data[-1] ^= 1
    path.write_bytes(data)
    with pytest.raises(recovery.RecoveryError, match="SHA-256"):
        recovery.verify_recovery_set(manifest["recovery_id"])
    assert recovery.list_recovery_sets()[0]["status"] == "invalid"


def test_corrupt_database_rejected_even_with_updated_checksum(recovery_app):
    manifest, directory = _create()
    path = directory / "evp.sqlite"
    path.write_bytes(b"This is not SQLite")
    manifest["databases"][path.name].update(
        size_bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    _write_manifest(directory, manifest)
    with pytest.raises(recovery.RecoveryError):
        recovery.verify_recovery_set(manifest["recovery_id"])


@pytest.mark.parametrize("change", ["version", "boolean-version", "status", "id", "time",
                                         "databases", "size", "filename", "schema", "not-object"])
def test_invalid_manifest_is_rejected(recovery_app, change):
    manifest, directory = _create()
    identifier = manifest["recovery_id"]
    if change == "version":
        manifest["format_version"] = 999
    elif change == "boolean-version":
        manifest["format_version"] = True
    elif change == "status":
        manifest["status"] = "incomplete"
    elif change == "id":
        manifest["recovery_id"] = "another-id"
    elif change == "time":
        manifest["created_at"] = "2026-10-23T12:00:00"
    elif change == "databases":
        del manifest["databases"]["citizen_registry.sqlite"]
    elif change == "size":
        manifest["databases"]["evp.sqlite"]["size_bytes"] = True
    elif change == "filename":
        manifest["databases"]["evp.sqlite"]["filename"] = "../../live.sqlite"
    elif change == "schema":
        manifest["databases"]["evp.sqlite"]["schema_sha256"] = "00" * 32
    else:
        manifest = []
    _write_manifest(directory, manifest)
    with pytest.raises(recovery.RecoveryError):
        recovery.verify_recovery_set(identifier)


@pytest.mark.parametrize("identifier", ["../instance", "/tmp", "", "backup-test", None])
def test_ids_cannot_escape_storage(recovery_app, identifier):
    with pytest.raises(recovery.RecoveryError, match="Invalid recovery-set ID"):
        recovery.verify_recovery_set(identifier)


@pytest.mark.parametrize("change", ["missing", "extra", "symlink", "malformed-json", "oversized"])
def test_incomplete_or_unsafe_files_are_rejected(recovery_app, change):
    manifest, directory = _create()
    if change == "missing":
        (directory / "citizen_registry.sqlite").unlink()
    elif change == "extra":
        (directory / "evp.sqlite-wal").touch()
    elif change == "symlink":
        path = directory / "evp.sqlite"
        path.unlink()
        path.symlink_to(db.engines[None].url.database)
    elif change == "malformed-json":
        (directory / "manifest.json").write_text("{not json")
    else:
        (directory / "manifest.json").write_text(" " * 65537)
    with pytest.raises(recovery.RecoveryError):
        recovery.verify_recovery_set(manifest["recovery_id"])


def test_missing_source_is_not_created_or_published(recovery_app):
    path = recovery_app.config["SQLALCHEMY_BINDS"]["registry"].removeprefix("sqlite:///")
    db.session.remove()
    db.engines["registry"].dispose()
    from pathlib import Path
    Path(path).unlink()
    with pytest.raises(recovery.RecoveryError, match="Both source databases"):
        recovery.create_recovery_set()
    assert not Path(path).exists()
    assert recovery.list_recovery_sets() == []


def test_second_snapshot_failure_publishes_nothing_and_cleans_staging(recovery_app, monkeypatch):
    original = recovery._inspect

    def fail_registry(path, deadline, bind):
        if bind == "registry":
            raise recovery.RecoveryError("Injected verification failure")
        return original(path, deadline, bind)

    monkeypatch.setattr(recovery, "_inspect", fail_registry)
    with pytest.raises(recovery.RecoveryError, match="Injected"):
        recovery.create_recovery_set()
    assert list(recovery.backup_directory().iterdir()) == []


def test_invalid_source_foreign_keys_prevent_publication(recovery_app):
    # Raw SQLite's FK enforcement is off by default; simulate preexisting damage
    # only in this fixture database, without relaxing application enforcement.
    with sqlite3.connect(db.engines[None].url.database) as connection:
        connection.execute("UPDATE candidate SET election_id=99999 WHERE id=1")
    with pytest.raises(recovery.RecoveryError, match="foreign-key"):
        recovery.create_recovery_set()
    assert list(recovery.backup_directory().iterdir()) == []


def test_deadline_failure_leaves_no_recovery_point_without_real_wait(recovery_app, monkeypatch):
    monkeypatch.setattr(recovery, "_deadline", lambda: 0)
    with pytest.raises(recovery.RecoveryError, match="time limit"):
        recovery.create_recovery_set()
    assert list(recovery.backup_directory().iterdir()) == []


def test_sources_cannot_alias_the_same_database(recovery_app, monkeypatch):
    monkeypatch.setitem(db.engines, "registry", db.engines[None])
    with pytest.raises(recovery.RecoveryError, match="distinct"):
        recovery.create_recovery_set()


def test_schema_less_database_is_not_a_successful_backup(recovery_app):
    path = db.engines["registry"].url.database
    db.session.remove()
    db.engines["registry"].dispose()
    from pathlib import Path
    Path(path).unlink()
    sqlite3.connect(path).close()
    with pytest.raises(recovery.RecoveryError, match="Required application tables"):
        recovery.create_recovery_set()
    assert list(recovery.backup_directory().iterdir()) == []


def test_online_snapshot_includes_committed_wal_but_excludes_uncommitted_changes(recovery_app):
    path = db.engines[None].url.database
    db.session.remove()
    db.engines[None].dispose()
    connection = sqlite3.connect(path)
    try:
        assert connection.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        connection.execute("UPDATE user SET username='committed-wal-admin' WHERE id=1")
        connection.commit()
        connection.execute("UPDATE user SET username='uncommitted-admin' WHERE id=1")
        _, directory = _create()
        with sqlite3.connect(directory / "evp.sqlite") as snapshot:
            assert snapshot.execute("SELECT username FROM user WHERE id=1").fetchone() == ("committed-wal-admin",)
    finally:
        connection.rollback()
        connection.close()


def test_backup_directory_cannot_overlap_live_instance(recovery_app):
    recovery_app.config["BACKUP_DIRECTORY"] = recovery_app.instance_path + "/backups"
    with pytest.raises(recovery.RecoveryError, match="separate"):
        recovery.create_recovery_set()


@pytest.mark.parametrize("timeout", [0, -1, True, float("inf"), "30"])
def test_invalid_timeout_fails_clearly(recovery_app, timeout):
    recovery_app.config["BACKUP_TIMEOUT_SECONDS"] = timeout
    with pytest.raises(recovery.RecoveryError, match="positive finite"):
        recovery.create_recovery_set()


def test_cli_create_list_verify_and_nonzero_failure(recovery_app):
    runner = recovery_app.test_cli_runner()
    result = runner.invoke(args=["backup", "create"])
    assert result.exit_code == 0, result.output
    identifier = result.output.strip()
    listing = runner.invoke(args=["backup", "list"])
    assert listing.exit_code == 0
    assert json.loads(listing.output)[0]["recovery_id"] == identifier
    verified = runner.invoke(args=["backup", "verify", identifier])
    assert verified.exit_code == 0 and "both databases" in verified.output
    rejected = runner.invoke(args=["backup", "verify", "../instance"])
    assert rejected.exit_code != 0 and "Invalid recovery-set ID" in rejected.output
