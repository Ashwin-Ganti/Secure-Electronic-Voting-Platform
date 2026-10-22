"""Real SQLCipher tests against temporary application AND registry stores."""

import sqlite3
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from evp import create_app
from evp.extensions import db
from evp.models import SyntheticElector, User
from evp.security import storage


@pytest.fixture
def encrypted_config(tmp_path):
    paths = [tmp_path / name for name in ("application.sqlite", "registry.sqlite")]
    keys = [tmp_path / name for name in ("application.key", "registry.key")]
    for key, value in zip(keys, ("33" * 32, "44" * 32)):
        key.write_text(value)
    return {"TESTING": True, "SECRET_KEY": "test-only-storage-secret",
            "STORAGE_ENCRYPTION_MODE": "sqlcipher", "STORAGE_ALLOW_CREATE": True,
            "STORAGE_APPLICATION_KEY_FILE": str(keys[0]),
            "STORAGE_REGISTRY_KEY_FILE": str(keys[1]),
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{paths[0]}",
            "SQLALCHEMY_BINDS": {"registry": f"sqlite:///{paths[1]}"}}


def stores(config):
    return [Path(config["SQLALCHEMY_DATABASE_URI"].removeprefix("sqlite:///")),
            Path(config["SQLALCHEMY_BINDS"]["registry"].removeprefix("sqlite:///"))]


def dispose(app):
    with app.app_context():
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()


def populate(config):
    app = create_app(config)
    with app.app_context():
        db.create_all()
        db.session.add(User(username="SEC11-private-voter-\u00e9", password_hash="test-only-hash", role="voter"))
        db.session.add(SyntheticElector(reference="SEC11-private-registry", active=True, enrolled=False))
        db.session.commit()
    return app


def test_both_stores_encrypted_and_survive_restart(encrypted_config):
    app = populate(encrypted_config)
    dispose(app)
    for path in stores(encrypted_config):
        data = path.read_bytes()
        assert not data.startswith(b"SQLite format 3")
        assert b"SEC11-private" not in data
        with sqlite3.connect(path) as raw:
            with pytest.raises(sqlite3.DatabaseError):
                raw.execute("SELECT name FROM sqlite_master").fetchall()
    restarted = create_app({**encrypted_config, "STORAGE_ALLOW_CREATE": False})
    try:
        with restarted.app_context():
            assert db.session.scalar(db.select(User.username)) == "SEC11-private-voter-\u00e9"
            elector = db.session.get(SyntheticElector, "SEC11-private-registry")
            assert elector.active is True and elector.enrolled is False
        assert restarted.test_client().get("/login").status_code == 200
    finally:
        dispose(restarted)


@pytest.mark.parametrize("key_setting", ["STORAGE_APPLICATION_KEY_FILE", "STORAGE_REGISTRY_KEY_FILE"])
def test_wrong_key_rejected_without_changing_files(encrypted_config, key_setting):
    dispose(populate(encrypted_config))
    before = [path.read_bytes() for path in stores(encrypted_config)]
    Path(encrypted_config[key_setting]).write_text("55" * 32)
    with pytest.raises(storage.StorageConfigurationError, match="verification failed"):
        create_app(encrypted_config)
    assert before == [path.read_bytes() for path in stores(encrypted_config)]


def test_swapped_keys_rejected(encrypted_config):
    dispose(populate(encrypted_config))
    config = dict(encrypted_config)
    config["STORAGE_APPLICATION_KEY_FILE"], config["STORAGE_REGISTRY_KEY_FILE"] = (
        config["STORAGE_REGISTRY_KEY_FILE"], config["STORAGE_APPLICATION_KEY_FILE"])
    with pytest.raises(storage.StorageConfigurationError):
        create_app(config)


@pytest.mark.parametrize("bind", [0, 1])
def test_plaintext_store_never_converted_implicitly(encrypted_config, bind):
    path = stores(encrypted_config)[bind]
    with sqlite3.connect(path) as raw:
        raw.execute("CREATE TABLE protected (value TEXT)")
        raw.execute("INSERT INTO protected VALUES ('preserve original')")
        raw.commit()
    before = path.read_bytes()
    with pytest.raises(storage.StorageConfigurationError):
        create_app(encrypted_config)
    assert path.read_bytes() == before
    assert not stores(encrypted_config)[1 - bind].exists()


def test_disappearing_store_not_recreated_on_reconnection(encrypted_config):
    app = populate(encrypted_config)
    try:
        with app.app_context():
            engine = db.engines["registry"]
            engine.dispose()
            path = stores(encrypted_config)[1]
            path.unlink()
            with pytest.raises(storage.StorageConfigurationError):
                engine.connect()
            assert not path.exists()
    finally:
        dispose(app)


def test_keys_and_pragmas_apply_to_new_pooled_connections(encrypted_config):
    app = populate(encrypted_config)
    try:
        with app.app_context():
            for engine in db.engines.values():
                engine.dispose()
                with engine.connect() as one, engine.connect() as two:
                    for conn in (one, two):
                        assert conn.exec_driver_sql("PRAGMA cipher_status").scalar_one() == "1"
                        assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
                        assert conn.exec_driver_sql("PRAGMA temp_store").scalar_one() == 2
                        assert conn.exec_driver_sql("SELECT count(*) FROM sqlite_master").scalar_one() > 0
    finally:
        dispose(app)


def test_transaction_rollback_and_foreign_keys(encrypted_config):
    app = populate(encrypted_config)
    try:
        with app.app_context():
            user = db.session.scalar(db.select(User))
            original = user.username
            user.username = "rolled-back"
            db.session.flush()
            db.session.rollback()
            assert db.session.get(User, user.id).username == original
            with pytest.raises(IntegrityError):
                db.session.execute(text("INSERT INTO voter_registry_link (user_id, elector_reference) VALUES (99999, 'absent')"))
                db.session.commit()
            db.session.rollback()
    finally:
        dispose(app)


@pytest.mark.parametrize("bind", [0, 1])
def test_wal_page_content_is_encrypted(encrypted_config, bind):
    app = populate(encrypted_config)
    try:
        with app.app_context():
            engine = db.engines[None if bind == 0 else "registry"]
            with engine.connect() as conn:
                assert conn.exec_driver_sql("PRAGMA journal_mode=WAL").scalar_one() == "wal"
                conn.exec_driver_sql("PRAGMA wal_autocheckpoint=0")
                conn.exec_driver_sql("CREATE TABLE storage_marker (value TEXT)")
                conn.exec_driver_sql("INSERT INTO storage_marker VALUES (?)", ("SEC11-WAL-sensitive-value",))
                conn.commit()
                wal = Path(str(stores(encrypted_config)[bind]) + "-wal")
                assert wal.stat().st_size > 0
                assert b"SEC11-WAL-sensitive-value" not in wal.read_bytes()
                assert conn.exec_driver_sql("SELECT value FROM storage_marker").scalar_one() == "SEC11-WAL-sensitive-value"
    finally:
        dispose(app)


@pytest.mark.parametrize("bind", [0, 1])
def test_rollback_journal_page_content_is_encrypted(encrypted_config, bind):
    app = populate(encrypted_config)
    marker = "SEC11-rollback-sensitive-value"
    try:
        with app.app_context():
            engine = db.engines[None if bind == 0 else "registry"]
            with engine.connect() as conn:
                assert conn.exec_driver_sql("PRAGMA journal_mode=DELETE").scalar_one() == "delete"
                conn.exec_driver_sql("CREATE TABLE journal_marker (value TEXT)")
                conn.exec_driver_sql("INSERT INTO journal_marker VALUES (?)", (marker,))
                conn.commit()
                conn.exec_driver_sql("UPDATE journal_marker SET value = 'pending update'")
                journal = Path(str(stores(encrypted_config)[bind]) + "-journal")
                assert journal.stat().st_size > 0
                assert marker.encode() not in journal.read_bytes()
                conn.rollback()
                assert conn.exec_driver_sql("SELECT value FROM journal_marker").scalar_one() == marker
    finally:
        dispose(app)


@pytest.mark.parametrize("uri", ["sqlite://", "sqlite:///:memory:", "sqlite:///file:test?uri=true", "sqlite:///a?mode=rw", "not-a-url", "postgresql://host/db"])
def test_unsupported_connection_urls_rejected(encrypted_config, uri):
    with pytest.raises(storage.StorageConfigurationError):
        create_app({**encrypted_config, "SQLALCHEMY_DATABASE_URI": uri})


def test_driver_missing_has_no_plaintext_fallback(encrypted_config, monkeypatch):
    def missing(name):
        raise ImportError("private internal details")
    monkeypatch.setattr(storage.importlib, "import_module", missing)
    with pytest.raises(storage.StorageConfigurationError, match="no plaintext fallback") as error:
        create_app(encrypted_config)
    assert "private internal" not in str(error.value)
    assert not any(path.exists() for path in stores(encrypted_config))


@pytest.mark.parametrize("echo", [True, "debug"])
def test_sql_echo_rejected(encrypted_config, echo):
    with pytest.raises(storage.StorageConfigurationError, match="SQL echo"):
        create_app({**encrypted_config, "SQLALCHEMY_ECHO": echo})


def test_same_file_for_both_stores_rejected(encrypted_config):
    with pytest.raises(storage.StorageConfigurationError, match="files must differ"):
        create_app({**encrypted_config, "SQLALCHEMY_BINDS": {
            "registry": encrypted_config["SQLALCHEMY_DATABASE_URI"]}})


@pytest.mark.parametrize("bind", [0, 1])
def test_corrupted_database_header_rejected_without_repair(encrypted_config, bind):
    dispose(populate(encrypted_config))
    path = stores(encrypted_config)[bind]
    data = bytearray(path.read_bytes())
    data[32] ^= 1
    path.write_bytes(data)
    with pytest.raises(storage.StorageConfigurationError):
        create_app(encrypted_config)
    assert path.read_bytes() == data


def test_driver_without_real_cipher_support_is_rejected(encrypted_config, monkeypatch):
    monkeypatch.setattr(storage, "_driver", lambda: sqlite3)
    with pytest.raises(storage.StorageConfigurationError):
        create_app(encrypted_config)
    for path in stores(encrypted_config):
        if path.exists():
            assert not path.read_bytes().startswith(b"SQLite format 3")


@pytest.mark.parametrize("bind", [0, 1])
def test_empty_existing_database_not_overwritten(encrypted_config, bind):
    path = stores(encrypted_config)[bind]
    path.touch()
    with pytest.raises(storage.StorageConfigurationError, match="empty"):
        create_app(encrypted_config)
    assert path.read_bytes() == b""


@pytest.mark.parametrize("option", [{"creator": lambda: None}, {"module": sqlite3},
                                   {"connect_args": {}}, {"echo": True},
                                   {"url": "sqlite://"}])
def test_connection_overrides_rejected(encrypted_config, option):
    with pytest.raises(storage.StorageConfigurationError, match="custom database"):
        create_app({**encrypted_config, "SQLALCHEMY_ENGINE_OPTIONS": option})


def test_long_unicode_null_data_survives_restart(encrypted_config):
    app = populate(encrypted_config)
    value = "SEC11-sensitive-\u00e9-\u4e2d\U0001f512" * 20000
    with app.app_context():
        for engine in db.engines.values():
            with engine.begin() as conn:
                conn.exec_driver_sql("CREATE TABLE long_values (value TEXT, optional TEXT)")
                conn.exec_driver_sql("INSERT INTO long_values VALUES (?, ?)", (value, None))
    dispose(app)
    restarted = create_app({**encrypted_config, "STORAGE_ALLOW_CREATE": False})
    try:
        with restarted.app_context():
            for engine in db.engines.values():
                with engine.connect() as conn:
                    assert conn.exec_driver_sql("SELECT value, optional FROM long_values").one() == (value, None)
    finally:
        dispose(restarted)


def test_key_setup_not_exposed_in_sqlalchemy_logs(encrypted_config, caplog):
    import logging
    with caplog.at_level(logging.INFO, logger="sqlalchemy.engine"):
        app = create_app(encrypted_config)
        dispose(app)
    assert "33" * 32 not in caplog.text
    assert "44" * 32 not in caplog.text
    assert "PRAGMA key" not in caplog.text


@pytest.mark.parametrize("bind", [0, 1])
@pytest.mark.parametrize("damage", ["truncate", "flip"])
def test_damaged_data_page_does_not_return_partial_plaintext(encrypted_config, bind, damage):
    app = populate(encrypted_config)
    marker = "SEC11-private-overflow-value" * 10000
    with app.app_context():
        engine = db.engines[None if bind == 0 else "registry"]
        with engine.begin() as conn:
            conn.exec_driver_sql("CREATE TABLE protected_overflow (value TEXT)")
            conn.exec_driver_sql("INSERT INTO protected_overflow VALUES (?)", (marker,))
            root_page = int(conn.exec_driver_sql("SELECT rootpage FROM sqlite_master WHERE name='protected_overflow'").scalar_one())
            page_size = int(conn.exec_driver_sql("PRAGMA page_size").scalar_one())
    dispose(app)
    path = stores(encrypted_config)[bind]
    original = path.read_bytes()
    damaged = bytearray(original[:-4096] if damage == "truncate" else original)
    if damage == "flip":
        # Target a known active data page, not unused trailing/free-list space
        # that a normal table read need not visit.
        damaged[(root_page - 1) * page_size + 128] ^= 1
    path.write_bytes(damaged)
    restarted = None
    try:
        # Startup validates the schema/key, not every stored page. If the schema
        # remains readable, the damaged overflow read itself must fail closed.
        from sqlalchemy.exc import DatabaseError
        try:
            restarted = create_app({**encrypted_config, "STORAGE_ALLOW_CREATE": False})
        except storage.StorageConfigurationError:
            pass
        else:
            with restarted.app_context(), db.engines[None if bind == 0 else "registry"].connect() as conn:
                with pytest.raises(DatabaseError):
                    conn.exec_driver_sql("SELECT value FROM protected_overflow").scalar_one()
        assert path.read_bytes() == damaged  # No repair, rekey or replacement.
    finally:
        if restarted is not None:
            dispose(restarted)


def test_hardlinked_store_alias_rejected_before_key_access(encrypted_config):
    dispose(populate(encrypted_config))
    application, registry = stores(encrypted_config)
    registry.unlink()
    os.link(application, registry)
    before = application.read_bytes()
    with pytest.raises(storage.StorageConfigurationError, match="files must differ"):
        create_app(encrypted_config)
    assert application.read_bytes() == registry.read_bytes() == before


def test_committed_encrypted_wal_survives_abrupt_process_exit(encrypted_config):
    dispose(populate(encrypted_config))
    script = '''
import json, os, sys
from evp import create_app
from evp.extensions import db
config = json.loads(sys.argv[1])
app = create_app(config)
connections = []
with app.app_context():
    for engine in db.engines.values():
        connection = engine.connect()
        connections.append(connection)
        connection.exec_driver_sql("PRAGMA journal_mode=WAL")
        connection.exec_driver_sql("PRAGMA wal_autocheckpoint=0")
        connection.exec_driver_sql("CREATE TABLE crash_marker (value TEXT)")
        connection.exec_driver_sql("INSERT INTO crash_marker VALUES ('SEC11-private-committed-WAL')")
        connection.commit()
        # Keep connections open; os._exit deliberately skips pool cleanup.
os._exit(0)
'''
    config = {**encrypted_config, "STORAGE_ALLOW_CREATE": False, "SEC10_TRANSPORT_MODE": "development"}
    subprocess.run([sys.executable, "-c", script, json.dumps(config)],
                   check=True, capture_output=True, text=True, timeout=30)
    for path in stores(encrypted_config):
        wal = Path(str(path) + "-wal")
        assert wal.stat().st_size > 0
        assert b"SEC11-private-committed-WAL" not in wal.read_bytes()
    restarted = create_app(config)
    try:
        with restarted.app_context():
            for engine in db.engines.values():
                with engine.connect() as conn:
                    assert conn.exec_driver_sql("SELECT value FROM crash_marker").scalar_one() == "SEC11-private-committed-WAL"
                    assert conn.exec_driver_sql("PRAGMA integrity_check").all() == [("ok",)]
    finally:
        dispose(restarted)
