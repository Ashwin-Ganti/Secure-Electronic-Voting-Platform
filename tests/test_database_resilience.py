from tests.ballot_helpers import ballot_post
"""SEC-19 — Real lock pressure, bounded connections, rollback and recovery."""

from pathlib import Path
import sqlite3

import pytest
from sqlalchemy.exc import OperationalError

from evp import create_app
from evp.extensions import db
from evp.models import AuditLog, AuthenticatedSession, Election, User, Vote
from evp.services import audit
from evp.services.database_resilience import check_database_integrity, is_sqlite_busy
from tests.ballot_helpers import review_fields


@pytest.mark.parametrize("bind", [None, "registry"])
def test_busy_timeout_is_applied_to_each_new_pooled_connection(app, bind):
    with app.app_context():
        engine = db.engines[bind]
        with engine.connect() as first, engine.connect() as second:
            assert first.scalar(db.text("PRAGMA busy_timeout")) == 1000
            assert second.scalar(db.text("PRAGMA busy_timeout")) == 1000
            assert first.scalar(db.text("PRAGMA journal_mode")) == "delete"
        engine.dispose()
        with engine.connect() as replacement:
            assert replacement.scalar(db.text("PRAGMA busy_timeout")) == 1000


def test_busy_configuration_is_per_app_and_covers_both_stores(app):
    second = create_app({**app.config, "SQLITE_BUSY_TIMEOUT_MS": 7})
    try:
        with second.app_context():
            for engine in db.engines.values():
                with engine.connect() as connection:
                    assert connection.scalar(db.text("PRAGMA busy_timeout")) == 7
        with app.app_context(), db.engine.connect() as connection:
            assert connection.scalar(db.text("PRAGMA busy_timeout")) == 1000
    finally:
        with second.app_context():
            db.session.remove()
            for engine in db.engines.values():
                engine.dispose()


@pytest.mark.parametrize("invalid", [None, True, -1, "1000", 1.5, 2_147_483_648])
def test_invalid_busy_configuration_fails_before_serving(app, invalid):
    with pytest.raises(ValueError, match="SQLITE_BUSY_TIMEOUT_MS"):
        create_app({**app.config, "SQLITE_BUSY_TIMEOUT_MS": invalid})


@pytest.mark.parametrize("code", [sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_BUSY_SNAPSHOT])
def test_existing_busy_classification_includes_extended_codes(code):
    original = sqlite3.OperationalError("private diagnostic")
    original.sqlite_errorcode = code
    assert is_sqlite_busy(OperationalError("private SQL", {}, original))


def test_error_message_alone_cannot_be_misclassified_as_busy():
    assert not is_sqlite_busy(OperationalError("SQL", {}, sqlite3.OperationalError("database is locked")))


def test_locked_admin_post_rolls_back_without_refresh_and_recovers(app, client, login):
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    with app.app_context():
        before = db.session.scalar(db.select(db.func.count()).select_from(Election))
        activity = db.session.scalar(db.select(AuthenticatedSession.last_activity_at))
        entries = db.session.scalar(db.select(db.func.count()).select_from(AuditLog))
        db.session.execute(db.text("PRAGMA busy_timeout=0"))
        with db.engine.connect() as blocker:
            blocker.exec_driver_sql("BEGIN IMMEDIATE")
            try:
                response = client.post("/admin/elections/new", data={"title": "SEC19 lock check"})
                assert response.status_code == 503
                assert response.get_json() == {"status": "unavailable"}
                assert response.headers["Retry-After"] == "1"
                assert response.headers["Cache-Control"] == "no-store"
                assert b"locked" not in response.data and b"INSERT" not in response.data
            finally:
                blocker.rollback()
        assert db.session.scalar(db.select(db.func.count()).select_from(Election)) == before
        assert db.session.scalar(db.select(db.func.count()).select_from(AuditLog)) == entries
        assert db.session.scalar(db.select(AuthenticatedSession.last_activity_at)) == activity
    # A failed operation does not discard otherwise valid authentication.
    assert client.post("/admin/elections/new", data={"title": "SEC19 recovered"}).status_code == 302
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Election)) == before + 1
        assert audit.verify_chain().ok
        assert all(check_database_integrity().values())


def test_lock_during_failed_login_audit_returns_503_then_recovers(app, client):
    with app.app_context():
        db.session.execute(db.text("PRAGMA busy_timeout=0"))
        with db.engine.connect() as blocker:
            blocker.exec_driver_sql("BEGIN IMMEDIATE")
            try:
                response = client.post("/login", data={"username": "unknown", "password": "incorrect"})
                assert response.status_code == 503
                assert response.get_json() == {"status": "unavailable"}
            finally:
                blocker.rollback()
        assert db.session.scalar(db.select(db.func.count()).select_from(AuditLog)) == 0
    assert client.post("/login", data={"username": "unknown", "password": "incorrect"}).status_code == 200
    with app.app_context():
        assert audit.verify_chain().ok


def test_registration_rolls_back_partial_account_when_registry_is_locked(app, client, submit_registration):
    # The public GET creates a real CSRF token before pressure starts.
    page = client.get("/register")
    import re
    token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
    with app.app_context():
        db.session.execute(db.text("PRAGMA busy_timeout=0"), bind_arguments={"bind": db.engines["registry"]})
        with db.engines["registry"].connect() as blocker:
            blocker.exec_driver_sql("BEGIN EXCLUSIVE")
            try:
                response = client.post("/register", data={
                    "username": "Amelia Patel", "password": "TEST-ONLY-registry-pressure-pass",
                    "confirm_password": "TEST-ONLY-registry-pressure-pass", "csrf_token": token,
                    "elector_reference": "DEMO-ELECTOR-004", "verification_code": "DEMO-ONLY-card-004",
                })
                assert response.status_code == 503
            finally:
                blocker.rollback()
        assert db.session.scalar(db.select(User).where(User.username == "Amelia Patel")) is None
    assert submit_registration(data={
        "username": "Amelia Patel", "password": "TEST-ONLY-registry-pressure-pass",
        "confirm_password": "TEST-ONLY-registry-pressure-pass",
    }).status_code == 302
    with app.app_context():
        assert audit.verify_chain().ok
        assert all(check_database_integrity().values())


def test_existing_ballot_busy_path_keeps_review_unconsumed_then_accepts(app, client, login):
    login()
    fields = review_fields(ballot_post(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"}))
    assert set(fields) == {"payload", "tag", "csrf_token", "authorisation_token"}
    with app.app_context():
        db.session.execute(db.text("PRAGMA busy_timeout=0"))
        with db.engine.connect() as blocker:
            blocker.exec_driver_sql("BEGIN IMMEDIATE")
            try:
                response = ballot_post(client, "/voter/elections/1/confirm", data=fields)
                assert response.status_code == 503
            finally:
                blocker.rollback()
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 0
    assert ballot_post(client, "/voter/elections/1/confirm", data=fields).status_code == 302
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 1
        assert all(check_database_integrity().values())


def test_unrelated_schema_error_is_not_disguised_as_overload(app, client):
    with app.app_context(), db.engine.begin() as connection:
        connection.exec_driver_sql("DROP TABLE user")
    with pytest.raises(OperationalError):
        client.post("/login", data={"username": "unknown", "password": "incorrect"})


def test_integrity_command_is_read_only_and_checks_both_stores(app):
    with app.app_context():
        paths = [Path(engine.url.database) for engine in db.engines.values()]
        before = [path.read_bytes() for path in paths]
    result = app.test_cli_runner().invoke(args=["check-db-integrity"])
    assert result.exit_code == 0
    assert result.output == "application: ok\nregistry: ok\n"
    assert [path.read_bytes() for path in paths] == before


@pytest.mark.parametrize("bind", [None, "registry"])
def test_integrity_command_fails_without_creating_missing_store(app, bind):
    with app.app_context():
        db.session.remove()
        engine = db.engines[bind]
        path = Path(engine.url.database)
        engine.dispose()
        path.unlink()
    result = app.test_cli_runner().invoke(args=["check-db-integrity"])
    assert result.exit_code == 1 and "FAILED" in result.output
    assert str(path) not in result.output
    assert not path.exists()


def test_integrity_command_detects_foreign_key_inconsistency(app):
    with app.app_context(), db.engine.begin() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
        connection.exec_driver_sql("INSERT INTO candidate (election_id, name, description, display_order) VALUES (999999, 'TEST-ONLY orphan', '', 0)")
    result = app.test_cli_runner().invoke(args=["check-db-integrity"])
    assert result.exit_code == 1
    assert "application: FAILED" in result.output
    assert "registry: ok" in result.output
    assert "999999" not in result.output
