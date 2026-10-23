"""SEC-19 checkpoint 1: dependency health without authentication side effects."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

import pytest
from sqlalchemy.exc import OperationalError

from evp import create_app
from evp.extensions import db
from evp.models import AuditLog, AuthenticatedSession, SecurityAlert
from evp.services import availability, sessions


@pytest.mark.parametrize("endpoint", ["live", "ready"])
def test_public_health_is_minimal_uncached_and_needs_no_login(client, endpoint):
    response = client.get(f"/health/{endpoint}")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}
    assert response.headers["Cache-Control"] == "no-store"
    assert "Set-Cookie" not in response.headers


@pytest.mark.parametrize("bind", [None, "registry"])
def test_missing_database_fails_readiness_without_creating_a_file(app, client, bind):
    with app.app_context():
        db.session.remove()
        engine = db.engines[bind]
        filename = Path(engine.url.database)
        engine.dispose()
        filename.unlink()
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.get_json() == {"status": "unavailable"}
    assert not filename.exists()
    assert client.get("/health/live").status_code == 200


@pytest.mark.parametrize("bind,table", [(None, "authenticated_session"), ("registry", "election_eligibility")])
def test_missing_required_table_is_not_ready(app, client, bind, table):
    with app.app_context(), db.engines[bind].begin() as connection:
        connection.exec_driver_sql(f'DROP TABLE "{table}"')
    assert client.get("/health/ready").status_code == 503
    assert client.get("/health/live").status_code == 200


@pytest.mark.parametrize("bind", [None, "registry"])
def test_corrupt_store_returns_safe_failure(app, client, bind):
    with app.app_context():
        db.session.remove()
        engine = db.engines[bind]
        filename = Path(engine.url.database)
        engine.dispose()
        filename.write_bytes(b"Not a SQLite database: secret-test-diagnostic")
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.get_json() == {"status": "unavailable"}
    assert str(filename).encode() not in response.data
    assert b"secret-test-diagnostic" not in response.data


def test_dependency_exception_is_redacted_and_liveness_remains_independent(client, monkeypatch):
    def unavailable(*args):
        raise OperationalError("private SQL", {}, Exception("secret filesystem diagnostic"))
    monkeypatch.setattr(availability, "_database_ready", unavailable)
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.get_json() == {"status": "unavailable"}
    assert b"SQL" not in response.data and b"secret" not in response.data
    assert client.get("/health/live").status_code == 200


def test_exclusive_database_lock_is_unavailable_then_recovers(app, client):
    app.config["AVAILABILITY_PROBE_TIMEOUT_SECONDS"] = 0.01
    with app.app_context():
        db.session.remove()
        filename = db.engine.url.database
    writer = sqlite3.connect(filename)
    try:
        writer.execute("BEGIN EXCLUSIVE")
        assert client.get("/health/ready").status_code == 503
        assert client.get("/health/live").status_code == 200
    finally:
        writer.rollback()
        writer.close()
    assert client.get("/health/ready").status_code == 200


@pytest.mark.parametrize("timeout", [None, True, 0, -1, "1", float("nan"), float("inf")])
def test_invalid_probe_timeout_cannot_report_ready(app, client, timeout):
    app.config["AVAILABILITY_PROBE_TIMEOUT_SECONDS"] = timeout
    assert client.get("/health/ready").status_code == 503
    assert client.get("/health/live").status_code == 200


def test_health_skips_user_lookup_even_with_an_authentication_cookie(app, client, monkeypatch):
    with client.session_transaction() as state:
        state["user_id"] = 123
    def forbidden_lookup(*args, **kwargs):
        raise AssertionError("Health must not resolve an authenticated user")
    monkeypatch.setattr(db.session, "get", forbidden_lookup)
    assert client.get("/health/live").status_code == 200
    assert client.get("/health/ready").status_code == 200


@pytest.mark.parametrize("username,password,seconds,url", [
    ("demo-admin", "TEST-ONLY-long-admin-pass", 180, "/admin/"),
    ("demo-voter1", "TEST-ONLY-long-voter1-pass", 600, "/voter/"),
])
def test_monitoring_does_not_refresh_sessions_or_write_audit_alerts(
    app, client, login, monkeypatch, username, password, seconds, url,
):
    clock = {"now": datetime(2026, 10, 22, tzinfo=timezone.utc)}
    monkeypatch.setattr(sessions, "utc_now", lambda: clock["now"])
    login(username, password)
    def stored_state():
        with app.app_context():
            return {
                model.__tablename__: [tuple(row) for row in db.session.execute(
                    db.select(model.__table__).order_by(*model.__table__.primary_key.columns)
                )] for model in (AuthenticatedSession, AuditLog, SecurityAlert)
            }
    before = stored_state()
    with client.session_transaction() as state:
        cookie_before = dict(state)
    clock["now"] += timedelta(seconds=seconds - 1)
    for endpoint in ("live", "ready"):
        response = client.get(f"/health/{endpoint}")
        assert response.status_code == 200
        assert "Set-Cookie" not in response.headers
    assert stored_state() == before
    with client.session_transaction() as state:
        assert dict(state) == cookie_before
    clock["now"] += timedelta(seconds=1)
    assert client.get(url).headers["Location"] == "/login"


@pytest.mark.parametrize("memory", [False, True])
def test_readiness_requires_initialization_and_supports_empty_initialized_stores(tmp_path, memory):
    primary = "sqlite:///:memory:" if memory else f"sqlite:///{tmp_path / 'fresh.sqlite'}"
    registry = "sqlite:///:memory:" if memory else f"sqlite:///{tmp_path / 'fresh-registry.sqlite'}"
    app = create_app({"TESTING": True, "SECRET_KEY": "test-only-secret",
                      "SQLALCHEMY_DATABASE_URI": primary,
                      "SQLALCHEMY_BINDS": {"registry": registry}})
    try:
        client = app.test_client()
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/ready").status_code == 503
        if not memory:
            assert not (tmp_path / "fresh.sqlite").exists()
            assert not (tmp_path / "fresh-registry.sqlite").exists()
        with app.app_context():
            db.create_all()
        assert client.get("/health/ready").status_code == 200
    finally:
        with app.app_context():
            db.session.remove()
            for engine in db.engines.values():
                engine.dispose()
