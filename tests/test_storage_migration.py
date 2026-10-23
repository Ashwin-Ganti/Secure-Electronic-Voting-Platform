"""SEC11 conversion uses isolated synthetic sources; never local instance data."""

import json
import os
from pathlib import Path
import sqlite3

import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import OperationalError

from evp import create_app
from evp.extensions import db
from evp.models import AuditChainHead, BallotIntegrity, Candidate, Election, User, VotingAuthorisation
from evp.services import audit, storage_migration
from evp.services.voting import election_result
from tests.ballot_helpers import cast_vote


@pytest.fixture
def conversion(app, tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir()
    for name, value in (("application.key", "33" * 32), ("registry.key", "44" * 32)):
        (keys / name).write_text(value)
    app.config.update(STORAGE_APPLICATION_KEY_FILE=str(keys / "application.key"),
                      STORAGE_REGISTRY_KEY_FILE=str(keys / "registry.key"))
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        cast_vote(voter, db.session.get(Election, 1), [2, 1, 3])
        audit.record("storage.test_fixture", actor=None, include_source_ip=False,
                     details={"source": "synthetic"}, commit=True)
        db.session.remove()
        paths = [Path(db.engines[bind].url.database) for bind in (None, "registry")]
    return app, tmp_path / "encrypted-pair", paths


def invoke(conversion, *args):
    app, destination, _ = conversion
    return app.test_cli_runner().invoke(args=["encrypt-storage", "--destination", str(destination), *args])


def snapshot(app):
    with app.app_context():
        db.session.remove()
        result = {}
        for bind, engine in db.engines.items():
            with engine.connect() as connection:
                result[bind] = {
                    name: sorted(map(repr, connection.exec_driver_sql(f'SELECT * FROM "{name}"').all()))
                    for name in inspect(connection).get_table_names()}
        return result


def copied_app(conversion):
    original, destination, _ = conversion
    config = dict(original.config)
    config.update(STORAGE_ENCRYPTION_MODE="sqlcipher", STORAGE_ALLOW_CREATE=False,
        SQLALCHEMY_DATABASE_URI=f"sqlite:///{destination / 'application.sqlite'}",
        SQLALCHEMY_BINDS={"registry": f"sqlite:///{destination / 'registry.sqlite'}"},
        SQLALCHEMY_ENGINE_OPTIONS={})
    return create_app(config)


def dispose(app):
    with app.app_context():
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()


def test_default_checks_both_stores_without_creating_files(conversion):
    app, destination, paths = conversion
    before = snapshot(app)
    files = [p.read_bytes() for p in paths]
    result = invoke(conversion)
    assert result.exit_code == 0, result.output
    assert "No copies created" in result.output
    assert not destination.exists()
    assert snapshot(app) == before
    assert files == [p.read_bytes() for p in paths]


def test_apply_preserves_all_rows_evidence_and_tallies(conversion, monkeypatch):
    app, destination, paths = conversion
    before = snapshot(app)
    files = [p.read_bytes() for p in paths]
    with app.app_context():
        expected_tally = election_result(db.session.get(Election, 1))
        db.session.rollback()
    def no_resigning(*args, **kwargs):
        pytest.fail("Encryption must preserve original SEC08 signatures")
    monkeypatch.setattr(storage_migration.ballot_integrity, "seal_storage", no_resigning)
    result = invoke(conversion, "--apply", "--writers-stopped")
    assert result.exit_code == 0, result.output
    marker = json.loads((destination / "VERIFIED.json").read_text())
    assert marker["state"] == "verified"
    if os.name == "posix":
        assert destination.stat().st_mode & 0o777 == 0o700
        for name in ("application.sqlite", "registry.sqlite"):
            assert (destination / name).stat().st_mode & 0o777 == 0o600
    assert set(destination.iterdir()) == {
        destination / "application.sqlite", destination / "registry.sqlite", destination / "VERIFIED.json"}
    assert files == [p.read_bytes() for p in paths]
    assert snapshot(app) == before
    restored = copied_app(conversion)
    try:
        assert snapshot(restored) == before
        with restored.app_context():
            assert audit.verify_chain().ok
            assert election_result(db.session.get(Election, 1)) == expected_tally
            # SEC-09 permission state survives encrypted conversion alongside
            # the accepted ballot; conversion must not reopen voting access.
            permissions = db.session.scalars(db.select(VotingAuthorisation)).all()
            assert len(permissions) == 1 and permissions[0].state == "consumed"
            db.session.rollback()
        for name in ("application.sqlite", "registry.sqlite"):
            path = destination / name
            assert b"demo-voter1" not in path.read_bytes()
            assert b"DEMO-ELECTOR-001" not in path.read_bytes()
            with sqlite3.connect(path) as raw:
                with pytest.raises(sqlite3.DatabaseError):
                    raw.execute("SELECT name FROM sqlite_master").fetchall()
    finally:
        dispose(restored)


def test_apply_requires_stopped_writers_confirmation(conversion):
    result = invoke(conversion, "--apply")
    assert result.exit_code != 0
    assert "--writers-stopped" in result.output
    assert not conversion[1].exists()


@pytest.mark.parametrize("apply", [False, True])
def test_preexisting_destination_never_overwritten(conversion, apply):
    destination = conversion[1]
    destination.mkdir()
    preserved = destination / "keep.txt"
    preserved.write_text("existing destination")
    result = invoke(conversion, *(["--apply", "--writers-stopped"] if apply else []))
    assert result.exit_code != 0
    assert preserved.read_text() == "existing destination"


@pytest.mark.parametrize("tamper", ["ballot", "candidate", "audit", "missing_evidence", "orphan"])
def test_unverified_source_never_published(conversion, tamper):
    app, destination, _ = conversion
    with app.app_context():
        if tamper == "ballot":
            db.session.scalar(db.select(BallotIntegrity)).tag = "00" * 32
        elif tamper == "candidate":
            db.session.get(Candidate, 1).description = "modified candidate"
        elif tamper == "audit":
            db.session.get(AuditChainHead, 1).head_mac = "00" * 32
        elif tamper == "missing_evidence":
            db.session.delete(db.session.scalar(db.select(BallotIntegrity)))
        else:
            db.session.execute(text("INSERT INTO voter_registry_link VALUES (99999, 'nonexistent')"))
        db.session.commit()
    before = snapshot(app)
    result = invoke(conversion, "--apply", "--writers-stopped")
    assert result.exit_code != 0
    assert not destination.exists()
    assert snapshot(app) == before


def test_unknown_schema_rejected(conversion):
    app = conversion[0]
    with app.app_context(), db.engine.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE unrelated_private_data (value TEXT)")
    result = invoke(conversion)
    assert result.exit_code != 0
    assert "unsupported" in result.output


def test_failed_second_export_removes_staging_and_preserves_sources(conversion, monkeypatch):
    app, destination, _ = conversion
    before = snapshot(app)
    original = storage_migration._export
    calls = 0
    def fail_second(*args):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("sensitive-internal-diagnostic")
        return original(*args)
    monkeypatch.setattr(storage_migration, "_export", fail_second)
    result = invoke(conversion, "--apply", "--writers-stopped")
    assert result.exit_code != 0
    assert "sensitive-internal" not in result.output
    assert not destination.exists()
    assert not list(destination.parent.glob(".sec11-stage-*"))
    assert snapshot(app) == before


def test_partial_publication_cleaned_without_completion_marker(conversion, monkeypatch):
    before = snapshot(conversion[0])
    original = storage_migration.os.link
    calls = 0
    def fail_second(*args):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated publication failure")
        return original(*args)
    monkeypatch.setattr(storage_migration.os, "link", fail_second)
    result = invoke(conversion, "--apply", "--writers-stopped")
    assert result.exit_code != 0
    assert not conversion[1].exists()
    assert snapshot(conversion[0]) == before


def test_source_writer_locks_held_during_export(conversion, monkeypatch):
    original = storage_migration._export
    def check_locks(*args):
        for path in conversion[2]:
            with sqlite3.connect(path, timeout=0) as writer:
                with pytest.raises(sqlite3.OperationalError, match="locked"):
                    writer.execute("BEGIN IMMEDIATE")
        return original(*args)
    monkeypatch.setattr(storage_migration, "_export", check_locks)
    result = invoke(conversion, "--apply", "--writers-stopped")
    assert result.exit_code == 0, result.output


def test_committed_wal_data_and_database_metadata_preserved(conversion):
    app, destination, _ = conversion
    value = "SEC11-private-\u00e9-\u4e2d\U0001f512" * 5000
    with app.app_context():
        for engine in db.engines.values():
            with engine.connect() as conn:
                conn.exec_driver_sql("PRAGMA journal_mode=WAL")
                conn.exec_driver_sql("PRAGMA wal_autocheckpoint=0")
                conn.exec_driver_sql("PRAGMA user_version=17")
                conn.exec_driver_sql("PRAGMA application_id=123456")
                conn.commit()
        db.session.get(Election, 1).description = value
        db.session.commit()
        db.session.remove()
    before = snapshot(app)
    result = invoke(conversion, "--apply", "--writers-stopped")
    assert result.exit_code == 0, result.output
    restored = copied_app(conversion)
    try:
        assert snapshot(restored) == before
        with restored.app_context():
            for engine in db.engines.values():
                with engine.connect() as conn:
                    assert conn.exec_driver_sql("PRAGMA user_version").scalar_one() == 17
                    assert conn.exec_driver_sql("PRAGMA application_id").scalar_one() == 123456
    finally:
        dispose(restored)


def test_bad_keys_error_never_prints_material(conversion):
    app = conversion[0]
    Path(app.config["STORAGE_APPLICATION_KEY_FILE"]).write_text("private-malformed-key")
    result = invoke(conversion)
    assert result.exit_code != 0
    assert "private-malformed-key" not in result.output
    assert not conversion[1].exists()


def test_verification_prohibits_source_writes_and_disk_temporary_tables(conversion, monkeypatch):
    original = storage_migration._verify_application
    called = False
    def verify(application, registry):
        nonlocal called
        if not called:
            called = True
            for connection in (application, registry):
                assert connection.exec_driver_sql("PRAGMA query_only").scalar_one() == 1
                assert connection.exec_driver_sql("PRAGMA temp_store").scalar_one() == 2
            with pytest.raises(OperationalError, match="readonly"):
                application.exec_driver_sql("UPDATE election SET title='forbidden' WHERE id=1")
        return original(application, registry)
    monkeypatch.setattr(storage_migration, "_verify_application", verify)
    before = snapshot(conversion[0])
    result = invoke(conversion, "--apply", "--writers-stopped")
    assert result.exit_code == 0, result.output
    assert snapshot(conversion[0]) == before


def test_corrupted_copy_cannot_be_published(conversion, monkeypatch):
    original = storage_migration._export
    def export(driver, source, destination, key):
        original(driver, source, destination, key)
        if destination.name == "application.sqlite":
            raw = storage_migration._connection_hook(driver, destination, key, False)(None, None, None, None)
            try:
                raw.execute("UPDATE user SET username='altered-copy' WHERE id=1")
                raw.commit()
            finally:
                raw.close()
    monkeypatch.setattr(storage_migration, "_export", export)
    result = invoke(conversion, "--apply", "--writers-stopped")
    assert result.exit_code != 0
    assert not conversion[1].exists()


def test_completion_marker_failure_cleans_unpublished_directory(conversion, monkeypatch):
    def fail_dump(*args, **kwargs):
        raise OSError("simulated marker write failure")
    monkeypatch.setattr(storage_migration.json, "dump", fail_dump)
    result = invoke(conversion, "--apply", "--writers-stopped")
    assert result.exit_code != 0
    assert not conversion[1].exists()
    assert not list(conversion[1].parent.glob(".sec11-stage-*"))


def test_duplicate_source_files_rejected(conversion):
    app, _, paths = conversion
    with app.app_context():
        app.config["SQLALCHEMY_BINDS"] = {"registry": f"sqlite:///{paths[0]}"}
        # Validate the actual engine paths, not a client or configuration claim.
        original = db.engines["registry"]
        db.engines["registry"] = db.engine
        try:
            result = invoke(conversion)
        finally:
            db.engines["registry"] = original
    assert result.exit_code != 0
    assert not conversion[1].exists()


def test_schema_cannot_attach_an_extra_plaintext_file(conversion):
    app, destination, _ = conversion
    unwanted = destination.parent / "unexpected-plaintext.sqlite"
    # A direct SQLite schema edit must not become executable file I/O during export.
    with app.app_context(), db.engine.begin() as connection:
        connection.exec_driver_sql("PRAGMA writable_schema=ON")
        connection.exec_driver_sql("UPDATE sqlite_master SET sql=sql || ? WHERE type='table' AND name='user'",
            (f"; ATTACH DATABASE '{unwanted}' AS extra",))
        connection.exec_driver_sql("PRAGMA writable_schema=OFF")
    result = invoke(conversion, "--apply", "--writers-stopped")
    assert result.exit_code != 0
    assert not unwanted.exists()
    assert not destination.exists()


def test_export_still_rejects_unlisted_constraint_functions(tmp_path):
    source = tmp_path / "source.sqlite"
    with sqlite3.connect(source) as connection:
        connection.execute("CREATE TABLE protected (value INTEGER CHECK (abs(value) > 0))")
        connection.execute("INSERT INTO protected VALUES (1)")
    before = source.read_bytes()
    driver = storage_migration._driver()
    # Allowing SEC-09's typeof/length/glob must not disable the export function
    # allowlist. Even a harmless but unlisted CHECK function remains denied.
    with pytest.raises(driver.DatabaseError):
        storage_migration._export(driver, source, tmp_path / "encrypted.sqlite", bytes.fromhex("33" * 32))
    assert source.read_bytes() == before
