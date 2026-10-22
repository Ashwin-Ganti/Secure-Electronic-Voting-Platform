"""SEC11 + SEC19: keyed read-only probes and bounded native lock handling."""

from pathlib import Path

import pytest
from sqlalchemy.exc import OperationalError

from evp import create_app
from evp.extensions import db
from evp.services import audit
from evp.services.database_resilience import (
    check_database_integrity, is_sqlite_busy, readonly_database,
)


@pytest.fixture
def encrypted_app(tmp_path):
    application_key = tmp_path / "application.key"
    registry_key = tmp_path / "registry.key"
    application_key.write_text("77" * 32)
    registry_key.write_text("88" * 32)
    app = create_app({
        "TESTING": True, "SECRET_KEY": "TEST-ONLY-storage-resilience",
        "STORAGE_ENCRYPTION_MODE": "sqlcipher", "STORAGE_ALLOW_CREATE": True,
        "STORAGE_APPLICATION_KEY_FILE": str(application_key),
        "STORAGE_REGISTRY_KEY_FILE": str(registry_key),
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'application.sqlite'}",
        "SQLALCHEMY_BINDS": {"registry": f"sqlite:///{tmp_path / 'registry.sqlite'}"},
        "SQLITE_BUSY_TIMEOUT_MS": 17,
        "AVAILABILITY_PROBE_TIMEOUT_SECONDS": 0.01,
        "SEC10_TRANSPORT_MODE": "development", "TRUST_PROXY_HEADERS": False,
    })
    with app.app_context():
        db.create_all()
    yield app
    with app.app_context():
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()


@pytest.mark.parametrize("bind", [None, "registry"])
def test_encrypted_initial_and_replacement_pool_connections_obey_busy_bound(encrypted_app, bind):
    with encrypted_app.app_context():
        engine = db.engines[bind]
        with engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA busy_timeout").scalar_one() == 17
        engine.dispose()
        with engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA busy_timeout").scalar_one() == 17
            assert connection.exec_driver_sql("PRAGMA cipher_status").scalar_one() == "1"


def test_encrypted_readiness_and_explicit_integrity_succeed_without_mutation(encrypted_app):
    with encrypted_app.app_context():
        paths = [Path(engine.url.database) for engine in db.engines.values()]
        before = [path.read_bytes() for path in paths]
        assert check_database_integrity() == {"application": True, "registry": True}
    response = encrypted_app.test_client().get("/health/ready")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}
    assert "Set-Cookie" not in response.headers
    result = encrypted_app.test_cli_runner().invoke(args=["check-db-integrity"])
    assert result.exit_code == 0, result.output
    assert result.output == "application: ok\nregistry: ok\n"
    assert [path.read_bytes() for path in paths] == before


@pytest.mark.parametrize("bind", [None, "registry"])
def test_keyed_probes_are_native_readonly_and_use_probe_timeout(encrypted_app, bind):
    with encrypted_app.app_context():
        native_error = db.engines[bind].dialect.dbapi.OperationalError
        with readonly_database(bind, timeout=0.02) as execute:
            assert execute("PRAGMA cipher_status").fetchone() == ("1",)
            assert execute("PRAGMA busy_timeout").fetchone() == (20,)
            # A SQL-level query_only flag on a writable connection is weaker
            # than the OS/native mode=ro used for these health probes.
            execute("PRAGMA query_only=OFF")
            with pytest.raises(native_error):
                execute("CREATE TABLE forbidden_health_write (value TEXT)")


@pytest.mark.parametrize("bind", [None, "registry"])
@pytest.mark.parametrize("damage", ["missing", "corrupt"])
def test_encrypted_probe_failure_is_redacted_without_recreation(encrypted_app, bind, damage):
    with encrypted_app.app_context():
        engine = db.engines[bind]
        path = Path(engine.url.database)
        engine.dispose()
        if damage == "missing":
            path.unlink()
        else:
            path.write_bytes(b"TEST-ONLY private corruption diagnostic")
    client = encrypted_app.test_client()
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.get_json() == {"status": "unavailable"}
    assert "Set-Cookie" not in response.headers
    assert client.get("/health/live").status_code == 200
    result = encrypted_app.test_cli_runner().invoke(args=["check-db-integrity"])
    assert result.exit_code == 1
    assert "FAILED" in result.output
    assert str(path) not in result.output
    assert "diagnostic" not in result.output
    if damage == "missing":
        assert not path.exists()
    else:
        assert path.read_bytes() == b"TEST-ONLY private corruption diagnostic"


@pytest.mark.parametrize("bind", [None, "registry"])
def test_encrypted_probe_lock_pressure_fails_then_recovers(encrypted_app, bind):
    client = encrypted_app.test_client()
    with encrypted_app.app_context():
        with db.engines[bind].connect() as blocker:
            blocker.exec_driver_sql("BEGIN EXCLUSIVE")
            try:
                assert client.get("/health/ready").status_code == 503
                assert client.get("/health/live").status_code == 200
            finally:
                blocker.rollback()
    assert client.get("/health/ready").status_code == 200


@pytest.mark.parametrize("bind", [None, "registry"])
def test_shared_busy_classifier_recognises_native_sqlcipher_errors(encrypted_app, bind):
    with encrypted_app.app_context():
        engine = db.engines[bind]
        with engine.connect() as blocker, engine.connect() as reader:
            blocker.exec_driver_sql("BEGIN EXCLUSIVE")
            try:
                with pytest.raises(OperationalError) as failure:
                    reader.exec_driver_sql("SELECT count(*) FROM sqlite_master").scalar_one()
                assert is_sqlite_busy(failure.value)
            finally:
                blocker.rollback()
        with engine.connect() as reader:
            with pytest.raises(OperationalError) as failure:
                reader.exec_driver_sql("SELECT * FROM definitely_missing_table")
            assert not is_sqlite_busy(failure.value)


def test_encrypted_failed_login_audit_lock_uses_safe_503_and_recovers(encrypted_app):
    client = encrypted_app.test_client()
    with encrypted_app.app_context(), db.engine.connect() as blocker:
        blocker.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            response = client.post("/login", data={"username": "unknown", "password": "incorrect"})
            assert response.status_code == 503
            assert response.get_json() == {"status": "unavailable"}
            assert response.headers["Retry-After"] == "1"
            assert response.headers["Cache-Control"] == "no-store"
        finally:
            blocker.rollback()
    assert client.post("/login", data={"username": "unknown", "password": "incorrect"}).status_code == 200
    with encrypted_app.app_context():
        assert audit.verify_chain().ok
