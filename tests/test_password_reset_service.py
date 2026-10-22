"""FEA-005 unit tests for the forgot-password logic (evp/services/password_reset.py)."""
import time

import pyotp
import pytest

from evp.extensions import db
from evp.models import AuditLog, AuthenticatedSession, MfaCredential, SecurityAlert, User
from evp.services import mfa, password_reset, sessions

NEW_PASSWORD = "purple tram winter garden 42"


def _user(username="demo-voter1"):
    return db.session.scalar(db.select(User).where(User.username == username))


def _set_up_mfa(username="demo-voter1"):
    """Give the user a confirmed authenticator and return its secret."""
    credential = mfa.start_enrolment(_user(username))
    credential.confirmed = True
    db.session.commit()
    return credential.secret


def _code(secret, seconds_from_now=0):
    return pyotp.TOTP(secret).at(time.time() + seconds_from_now)


def _wrong(code):
    return str((int(code) + 1) % 1_000_000).zfill(6)


def _reset(username, code, password=NEW_PASSWORD, confirm=None):
    return password_reset.reset_password(username, code, password, password if confirm is None else confirm)


def _expect_generic(username, code):
    with pytest.raises(password_reset.PasswordResetError) as error:
        _reset(username, code)
    assert str(error.value) == password_reset.GENERIC_ERROR


def test_correct_code_resets_password(app):
    """AC2: username + valid authenticator code + compliant password resets it."""
    with app.app_context():
        secret = _set_up_mfa()
        user = _reset("demo-voter1", _code(secret))
        assert user.check_password(NEW_PASSWORD)
        assert not user.check_password("TEST-ONLY-long-voter1-pass")
        entry = db.session.scalar(db.select(AuditLog).where(AuditLog.action == "auth.password_reset"))
        assert entry.outcome == "success" and entry.actor_username == "demo-voter1"
        text = " ".join(str(v) for row in db.session.execute(db.text("SELECT * FROM audit_log")) for v in row)
        assert NEW_PASSWORD not in text


def test_reset_logs_out_existing_sessions(app):
    """AC4: every session that existed before the reset stops working."""
    with app.app_context():
        secret = _set_up_mfa()
        user_id = _user().id
        tokens = [sessions.start_session(user_id) for _ in range(2)]
        db.session.commit()
        assert all(sessions.evaluate_session(token, user_id).active for token in tokens)
        _reset("demo-voter1", _code(secret))
        records = db.session.scalars(db.select(AuthenticatedSession).where(
            AuthenticatedSession.user_id == user_id)).all()
        assert len(records) == 2 and all(record.revoked_at is not None for record in records)
        assert not any(sessions.evaluate_session(token, user_id).active for token in tokens)


@pytest.mark.parametrize("case", ["wrong code", "expired code", "unknown username", "no mfa", "unconfirmed mfa"])
def test_failures_give_the_same_message(app, case):
    """AC3: the form never reveals which usernames exist or what was wrong."""
    with app.app_context():
        username = "demo-voter1"
        if case == "no mfa":
            code = "123456"
        elif case == "unconfirmed mfa":
            code = _code(mfa.start_enrolment(_user()).secret)
        else:
            secret = _set_up_mfa()
            code = {"wrong code": _wrong(_code(secret)), "expired code": _code(secret, -120),
                    "unknown username": _code(secret)}[case]
            if case == "unknown username":
                username = "no-such-user"
        _expect_generic(username, code)
        assert _user().check_password("TEST-ONLY-long-voter1-pass")
        entry = db.session.scalar(db.select(AuditLog).where(AuditLog.action == "auth.password_reset"))
        assert entry.outcome == "failure" and entry.actor_id is None


def test_used_code_cannot_reset_twice(app):
    with app.app_context():
        secret = _set_up_mfa()
        code = _code(secret)
        _reset("demo-voter1", code)
        _expect_generic("demo-voter1", code)


@pytest.mark.parametrize("password,confirm,message", [
    ("short", "short", "Use a password of"),
    (NEW_PASSWORD, NEW_PASSWORD + "x", "Passwords do not match."),
])
def test_bad_new_password_is_rejected_without_using_the_code(app, password, confirm, message):
    with app.app_context():
        secret = _set_up_mfa()
        with pytest.raises(password_reset.PasswordResetError, match=message):
            _reset("demo-voter1", _code(secret), password, confirm)
        credential = db.session.scalar(db.select(MfaCredential))
        assert credential.last_used_step is None  # the code was not used up
        assert _user().check_password("TEST-ONLY-long-voter1-pass")


def test_new_password_must_differ_from_current(app):
    with app.app_context():
        secret = _set_up_mfa()
        user = _user()
        user.set_password(NEW_PASSWORD)
        db.session.commit()
        with pytest.raises(password_reset.PasswordResetError, match="different from your current"):
            _reset("demo-voter1", _code(secret))


def test_too_many_failures_block_resets_and_raise_alert(app):
    """AC5: repeated failures are audited, raise a SEC14 alert and stop code guessing."""
    with app.app_context():
        secret = _set_up_mfa()
        for _ in range(password_reset.MAX_FAILURES):
            _expect_generic("demo-voter1", _wrong(_code(secret)))
        _expect_generic("demo-voter1", _code(secret))  # even a correct code is refused now
        assert _user().check_password("TEST-ONLY-long-voter1-pass")
        [alert] = db.session.scalars(db.select(SecurityAlert)).all()
        assert alert.rule == "password_reset_failures" and alert.username == "demo-voter1"


def test_a_few_failures_then_success_raise_no_alert(app):
    with app.app_context():
        secret = _set_up_mfa()
        for _ in range(password_reset.MAX_FAILURES - 1):
            _expect_generic("demo-voter1", _wrong(_code(secret)))
        _reset("demo-voter1", _code(secret))
        assert _user().check_password(NEW_PASSWORD)
        assert db.session.scalars(db.select(SecurityAlert)).all() == []
