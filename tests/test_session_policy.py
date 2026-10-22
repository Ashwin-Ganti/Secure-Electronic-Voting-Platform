"""SEC-05 checkpoint 1: server-owned session policy, without route enforcement."""

import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from flask import session

from evp.extensions import db
from evp.models import AuthenticatedSession, User
from evp.services import sessions


@pytest.fixture
def clock(monkeypatch):
    state = {"now": datetime(2026, 10, 22, 0, 0, tzinfo=timezone.utc)}
    monkeypatch.setattr(sessions, "utc_now", lambda: state["now"])
    return state


def user_id(role):
    return db.session.scalar(db.select(User.id).where(User.role == role).order_by(User.id))


def record_for(token):
    return db.session.get(AuthenticatedSession, hashlib.sha256(token.encode()).hexdigest(),
                          populate_existing=True)


@pytest.mark.parametrize("role,seconds", [("admin", 180), ("voter", 600)])
@pytest.mark.parametrize("offset,expected", [
    (-0.001, sessions.SessionStatus.ACTIVE),
    (0, sessions.SessionStatus.EXPIRED),
    (0.001, sessions.SessionStatus.EXPIRED),
])
def test_default_role_boundaries_use_server_clock(app, clock, role, seconds, offset, expected):
    with app.app_context():
        account_id = user_id(role)
        token = sessions.start_session(account_id)
        db.session.commit()
        clock["now"] += timedelta(seconds=seconds + offset)
        decision = sessions.evaluate_session(token, account_id)
        assert decision.status is expected
        assert decision.timeout_seconds == seconds
        assert decision.active is (expected is sessions.SessionStatus.ACTIVE)


def test_defaults_and_test_overrides_are_central(app, clock):
    with app.app_context():
        assert sessions.timeout_for_role("admin") == 180
        assert sessions.timeout_for_role("voter") == 600
        app.config.update(ADMIN_INACTIVITY_TIMEOUT_SECONDS=2, VOTER_INACTIVITY_TIMEOUT_SECONDS=4)
        admin_id, voter_id = user_id("admin"), user_id("voter")
        admin, voter = sessions.start_session(admin_id), sessions.start_session(voter_id)
        db.session.commit()
        clock["now"] += timedelta(seconds=2)
        assert sessions.evaluate_session(admin, admin_id).status is sessions.SessionStatus.EXPIRED
        assert sessions.evaluate_session(voter, voter_id).active
        clock["now"] += timedelta(seconds=2)
        assert sessions.evaluate_session(voter, voter_id).status is sessions.SessionStatus.EXPIRED


@pytest.mark.parametrize("setting", ["ADMIN_INACTIVITY_TIMEOUT_SECONDS", "VOTER_INACTIVITY_TIMEOUT_SECONDS"])
@pytest.mark.parametrize("invalid", [None, 0, -1, True, "180", 1.5])
def test_invalid_configuration_cannot_disable_expiration(app, setting, invalid):
    with app.app_context():
        app.config[setting] = invalid
        with pytest.raises(sessions.SessionPolicyConfigurationError):
            sessions.timeout_for_role("admin" if setting.startswith("ADMIN") else "voter")


def test_unknown_role_has_no_default_allow_policy(app):
    with app.app_context(), pytest.raises(ValueError, match="Unsupported"):
        sessions.timeout_for_role("superuser")


def test_authoritative_record_survives_session_reload_without_raw_token(app, clock):
    with app.app_context():
        account_id = user_id("voter")
        token = sessions.start_session(account_id)
        db.session.commit()
        db.session.remove()
        stored = record_for(token)
        assert stored is not None and stored.user_id == account_id
        assert len(token) == 64 and stored.token_digest != token
        assert token not in [getattr(stored, column.name) for column in stored.__table__.columns]
        assert sessions.evaluate_session(token, account_id).active


@pytest.mark.parametrize("token", [None, "", "forged", "A" * 64, "a" * 64, "x" * 1000, 123])
def test_missing_malformed_or_unknown_token_is_not_silently_registered(app, clock, token):
    with app.app_context():
        assert sessions.evaluate_session(token, user_id("admin")).status is sessions.SessionStatus.INVALID
        assert db.session.scalar(db.select(db.func.count()).select_from(AuthenticatedSession)) == 0


@pytest.mark.parametrize("bad_id", [None, True, -1, "1", 999999])
def test_session_creation_requires_a_persisted_account(app, clock, bad_id):
    with app.app_context(), pytest.raises(ValueError, match="valid authenticated"):
        sessions.start_session(bad_id)


def test_token_cannot_authorize_another_account(app, clock):
    with app.app_context():
        admin_id, voter_id = user_id("admin"), user_id("voter")
        token = sessions.start_session(admin_id)
        db.session.commit()
        assert sessions.evaluate_session(token, voter_id).status is sessions.SessionStatus.INVALID
        assert not sessions.revoke_session(token, voter_id)
        assert sessions.evaluate_session(token, admin_id).active


@pytest.mark.parametrize("role,seconds", [("admin", 180), ("voter", 600)])
def test_refresh_only_extends_current_active_session(app, clock, role, seconds):
    with app.app_context():
        account_id = user_id(role)
        first, second = sessions.start_session(account_id), sessions.start_session(account_id)
        db.session.commit()
        start = clock["now"]
        clock["now"] += timedelta(seconds=seconds - 1)
        assert sessions.refresh_session(first, account_id).active
        db.session.commit()
        clock["now"] += timedelta(seconds=1)
        assert sessions.evaluate_session(first, account_id).active
        assert sessions.evaluate_session(second, account_id).status is sessions.SessionStatus.EXPIRED
        assert record_for(second).last_activity_at.replace(tzinfo=timezone.utc) == start


def test_evaluation_is_read_only_and_expired_refresh_cannot_revive_session(app, clock):
    with app.app_context():
        account_id = user_id("admin")
        token = sessions.start_session(account_id)
        db.session.commit()
        start = record_for(token).last_activity_at
        clock["now"] += timedelta(seconds=100)
        assert sessions.evaluate_session(token, account_id).active
        assert record_for(token).last_activity_at == start
        clock["now"] += timedelta(seconds=80)
        assert sessions.refresh_session(token, account_id).status is sessions.SessionStatus.EXPIRED
        db.session.commit()
        assert record_for(token).last_activity_at == start


def test_revocation_is_idempotent_and_new_authentication_uses_new_token(app, clock):
    with app.app_context():
        account_id = user_id("admin")
        old = sessions.start_session(account_id)
        db.session.commit()
        assert sessions.revoke_session(old, account_id)
        db.session.commit()
        assert not sessions.revoke_session(old, account_id)
        assert sessions.refresh_session(old, account_id).status is sessions.SessionStatus.INVALID
        new = sessions.start_session(account_id)
        db.session.commit()
        assert new != old
        assert sessions.evaluate_session(new, account_id).active
        assert sessions.evaluate_session(old, account_id).status is sessions.SessionStatus.INVALID


def test_database_role_selects_policy_despite_browser_claims(app, clock):
    with app.app_context():
        account_id = user_id("admin")
        token = sessions.start_session(account_id)
        db.session.commit()
        clock["now"] += timedelta(seconds=180)
        with app.test_request_context('/?role=voter&timeout=999999', method="POST", data={
            "role": "voter", "timeout": "999999", "last_activity_at": "2099-01-01",
        }):
            session.update(role="voter", timeout=999999, last_activity_at="2099-01-01")
            assert sessions.evaluate_session(token, account_id).status is sessions.SessionStatus.EXPIRED


def test_current_database_role_replaces_old_role_policy(app, clock):
    with app.app_context():
        account_id = user_id("voter")
        token = sessions.start_session(account_id)
        db.session.commit()
        clock["now"] += timedelta(seconds=180)
        assert sessions.evaluate_session(token, account_id).active
        db.session.get(User, account_id).role = "admin"
        db.session.commit()
        assert sessions.evaluate_session(token, account_id).status is sessions.SessionStatus.EXPIRED


def test_old_credential_record_is_invalid_after_password_change(app, clock):
    with app.app_context():
        account_id = user_id("voter")
        token = sessions.start_session(account_id)
        db.session.commit()
        db.session.get(User, account_id).set_password("TEST-ONLY-replacement-session-password")
        db.session.commit()
        assert sessions.evaluate_session(token, account_id).status is sessions.SessionStatus.INVALID


def test_backwards_clock_cannot_extend_session(app, clock):
    with app.app_context():
        account_id = user_id("voter")
        token = sessions.start_session(account_id)
        db.session.commit()
        clock["now"] -= timedelta(seconds=1)
        assert sessions.evaluate_session(token, account_id).status is sessions.SessionStatus.INVALID


def test_session_creation_and_activity_follow_callers_transaction(app, clock):
    with app.app_context():
        account_id = user_id("voter")
        token = sessions.start_session(account_id)
        db.session.rollback()
        assert sessions.evaluate_session(token, account_id).status is sessions.SessionStatus.INVALID
        token = sessions.start_session(account_id)
        db.session.commit()
        start = record_for(token).last_activity_at
        clock["now"] += timedelta(seconds=1)
        assert sessions.refresh_session(token, account_id).active
        db.session.rollback()
        assert record_for(token).last_activity_at == start
