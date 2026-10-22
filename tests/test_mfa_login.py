"""SEC03 tests: users must complete MFA before using the app (admins and voters)."""
import time

import pyotp
import pytest

from evp.auth import routes as auth_routes
from evp.extensions import db
from evp.models import AuditLog, MfaCredential, User

ADMIN = {"username": "demo-admin", "password": "TEST-ONLY-long-admin-pass"}
VOTER = {"username": "demo-voter1", "password": "TEST-ONLY-long-voter1-pass"}


def _password_step(client, account=ADMIN):
    return client.post("/login", data=account)


def _credential(app, username="demo-admin"):
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == username))
        credential = db.session.scalar(db.select(MfaCredential).where(MfaCredential.user_id == user.id))
        db.session.expunge_all()
        return credential


def _enrol(app, client, account=ADMIN):
    """Log in with the password, finish setup with a valid code, then log out."""
    _password_step(client, account)
    client.get("/mfa/setup")
    secret = _credential(app, account["username"]).secret
    response = client.post("/mfa/setup", data={"code": pyotp.TOTP(secret).now()})
    client.post("/logout")
    return secret, response


def _wrong(code):
    return str((int(code) + 1) % 1_000_000).zfill(6)


def _logged_in_user_id(client):
    with client.session_transaction() as session:
        return session.get("user_id")


def test_password_alone_does_not_log_admin_in(client):
    """AC1: a correct password is not enough for an administrator."""
    response = _password_step(client)
    assert response.status_code == 302 and response.headers["Location"] == "/mfa"
    assert _logged_in_user_id(client) is None
    assert client.get("/admin/").headers["Location"] == "/login"
    assert client.get("/admin/elections/1/results").headers["Location"] == "/login"
    assert client.post("/admin/elections/1/status", data={"status": "closed"}).headers["Location"] == "/login"


def test_first_login_shows_setup_with_qr_code(client):
    _password_step(client)
    response = client.get("/mfa", follow_redirects=True)
    assert response.request.path == "/mfa/setup"
    assert b"<svg" in response.data
    assert b"Set up two-step verification" in response.data


def test_setup_with_valid_code_confirms_and_logs_in(app, client):
    secret, response = _enrol(app, client)
    assert response.headers["Location"] == "/admin/"
    assert _credential(app).confirmed
    assert len(secret) == 32


def test_valid_code_grants_access(app, client):
    """AC2: a valid second factor gives access to admin pages."""
    secret, _ = _enrol(app, client)
    _password_step(client)
    assert client.get("/mfa").status_code == 200
    # Use the next 30-second code because the current one was just used during setup.
    code = pyotp.TOTP(secret).at(time.time() + 30)
    response = client.post("/mfa", data={"code": code}, follow_redirects=True)
    assert b"Admin dashboard" in response.data
    assert _logged_in_user_id(client) is not None
    with client.session_transaction() as session:
        assert session["mfa_verified"] is True and "pending_user_id" not in session


def test_wrong_code_is_rejected(app, client):
    """AC3: an invalid code is rejected and the admin stays logged out."""
    secret, _ = _enrol(app, client)
    _password_step(client)
    response = client.post("/mfa", data={"code": _wrong(pyotp.TOTP(secret).now())}, follow_redirects=True)
    assert b"Incorrect or expired code" in response.data
    assert _logged_in_user_id(client) is None
    assert client.get("/admin/").headers["Location"] == "/login"


def test_expired_code_is_rejected(app, client):
    """AC3: a code from a few minutes ago is rejected."""
    secret, _ = _enrol(app, client)
    _password_step(client)
    old_code = pyotp.TOTP(secret).at(time.time() - 120)
    response = client.post("/mfa", data={"code": old_code}, follow_redirects=True)
    assert b"Incorrect or expired code" in response.data
    assert _logged_in_user_id(client) is None


def test_used_code_cannot_be_replayed(app, client):
    """The code used during setup cannot be used again to log in."""
    secret, _ = _enrol(app, client)
    used_code = pyotp.TOTP(secret).now()
    _password_step(client)
    response = client.post("/mfa", data={"code": used_code}, follow_redirects=True)
    assert b"Incorrect or expired code" in response.data
    assert _logged_in_user_id(client) is None


def test_too_many_wrong_codes_restart_login(app, client):
    secret, _ = _enrol(app, client)
    _password_step(client)
    bad = _wrong(pyotp.TOTP(secret).now())
    for _ in range(auth_routes.MAX_MFA_ATTEMPTS - 1):
        client.post("/mfa", data={"code": bad})
    response = client.post("/mfa", data={"code": bad}, follow_redirects=True)
    assert response.request.path == "/login"
    assert b"Too many incorrect codes" in response.data
    with client.session_transaction() as session:
        assert "pending_user_id" not in session


def test_pending_login_expires(app, client, monkeypatch):
    _enrol(app, client)
    _password_step(client)
    real_time = auth_routes.time.time
    monkeypatch.setattr(auth_routes.time, "time", lambda: real_time() + auth_routes.PENDING_MFA_SECONDS + 1)
    response = client.get("/mfa", follow_redirects=True)
    assert response.request.path == "/login"
    assert b"Please log in again" in response.data


@pytest.mark.parametrize("path", ["/mfa", "/mfa/setup"])
def test_mfa_pages_need_the_password_step_first(client, path):
    response = client.get(path, follow_redirects=True)
    assert response.request.path == "/login"


def test_admin_session_without_mfa_flag_is_rejected(app, client):
    """Even a session that somehow has an admin user_id needs the MFA flag."""
    with app.app_context():
        admin_id = db.session.scalar(db.select(User.id).where(User.username == "demo-admin"))
    with client.session_transaction() as session:
        session["user_id"] = admin_id
    assert client.get("/admin/").headers["Location"] == "/login"


def test_mfa_applies_to_every_admin_account(app, client, login):
    """AC4: a newly created admin also has to use MFA."""
    with app.app_context():
        second = User(username="second-admin", role="admin")
        second.set_password("second-admin-pass")
        db.session.add(second)
        db.session.commit()
    response = client.post("/login", data={"username": "second-admin", "password": "second-admin-pass"})
    assert response.headers["Location"] == "/mfa"
    assert _logged_in_user_id(client) is None
    assert b"Admin dashboard" in login("second-admin", "second-admin-pass").data


def test_voter_password_alone_does_not_log_in(client):
    """Scope update: voters also need a second factor."""
    response = _password_step(client, VOTER)
    assert response.headers["Location"] == "/mfa"
    assert _logged_in_user_id(client) is None
    assert client.get("/voter/").headers["Location"] == "/login"
    assert client.post("/voter/elections/1", data={"candidate_id": "1"}).headers["Location"] == "/login"


def test_voter_sets_up_mfa_and_reaches_dashboard(app, client):
    secret, response = _enrol(app, client, VOTER)
    assert response.headers["Location"] == "/voter/"
    assert _credential(app, "demo-voter1").confirmed
    _password_step(client, VOTER)
    response = client.post("/mfa", data={"code": pyotp.TOTP(secret).at(time.time() + 30)}, follow_redirects=True)
    assert b"Voter dashboard" in response.data


def test_voter_wrong_code_is_rejected(app, client):
    secret, _ = _enrol(app, client, VOTER)
    _password_step(client, VOTER)
    response = client.post("/mfa", data={"code": _wrong(pyotp.TOTP(secret).now())}, follow_redirects=True)
    assert b"Incorrect or expired code" in response.data
    assert _logged_in_user_id(client) is None


def test_voter_session_without_mfa_flag_is_rejected(app, client):
    with app.app_context():
        voter_id = db.session.scalar(db.select(User.id).where(User.username == "demo-voter1"))
    with client.session_transaction() as session:
        session["user_id"] = voter_id
    assert client.get("/voter/").headers["Location"] == "/login"


def test_newly_registered_voter_must_set_up_mfa(client, submit_registration):
    submit_registration(data={"username": "Amelia Patel", "password": "TEST-ONLY-new-voter-pass",
                                   "confirm_password": "TEST-ONLY-new-voter-pass"})
    response = client.post("/login", data={"username": "Amelia Patel", "password": "TEST-ONLY-new-voter-pass"},
                           follow_redirects=True)
    assert response.request.path == "/mfa/setup"
    assert b"<svg" in response.data


def test_mfa_events_are_audited_without_secrets(app, client):
    secret, _ = _enrol(app, client)
    _password_step(client)
    wrong = _wrong(pyotp.TOTP(secret).now())
    client.post("/mfa", data={"code": wrong})
    with app.app_context():
        entries = db.session.scalars(db.select(AuditLog).order_by(AuditLog.sequence)).all()
        actions = [(e.action, e.outcome) for e in entries]
        rows = db.session.execute(db.text("SELECT * FROM audit_log")).all()
    assert actions == [("auth.password", "success"), ("auth.mfa_enrol", "success"),
                       ("auth.login", "success"), ("auth.logout", "success"),
                       ("auth.password", "success"), ("auth.mfa", "failure")]
    text = " ".join(str(value) for row in rows for value in row)
    assert secret not in text and wrong not in text
