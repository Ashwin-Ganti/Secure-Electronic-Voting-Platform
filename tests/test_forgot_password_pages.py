"""FEA-005 tests for the Forgot password page."""
import time

import pyotp

from evp.extensions import db
from evp.models import MfaCredential, User

VOTER = ("demo-voter1", "TEST-ONLY-long-voter1-pass")
NEW_PASSWORD = "purple tram winter garden 42"


def _secret(app, username="demo-voter1"):
    with app.app_context():
        user_id = db.session.scalar(db.select(User.id).where(User.username == username))
        return db.session.scalar(db.select(MfaCredential.secret).where(MfaCredential.user_id == user_id))


def _set_up_mfa(app, client, login):
    """Log in once (which sets up the authenticator), then log out."""
    login(*VOTER)
    client.post("/logout")
    return _secret(app)


def _reset_form(username, code, password=NEW_PASSWORD):
    return {"username": username, "code": code, "new_password": password, "confirm_password": password}


def test_login_page_links_to_forgot_password(client):
    """AC1: the login page has a Forgot password link to the reset form."""
    assert b'href="/forgot-password"' in client.get("/login").data
    page = client.get("/forgot-password")
    assert page.status_code == 200
    for field in (b'name="username"', b'name="code"', b'name="new_password"', b'name="confirm_password"',
                  b'name="csrf_token"'):
        assert field in page.data


def test_reset_from_the_page_then_log_in_with_new_password(app, client, login, form_post):
    """AC2 and AC4: reset works, then the new password and MFA are needed to log in."""
    secret = _set_up_mfa(app, client, login)
    # The current code was just used to set up MFA, so use the next 30-second code.
    response = form_post("/forgot-password", data=_reset_form("demo-voter1", pyotp.TOTP(secret).at(time.time() + 30)),
                         follow_redirects=True)
    assert response.request.path == "/login"
    assert b"Password reset. Please log in" in response.data
    assert client.post("/login", data={"username": VOTER[0], "password": VOTER[1]}).status_code == 200
    response = client.post("/login", data={"username": VOTER[0], "password": NEW_PASSWORD})
    assert response.headers["Location"] == "/mfa"  # MFA is still required after a reset
    with app.app_context():
        # That code was used by the reset; clear replay protection so the test can log in now.
        db.session.scalar(db.select(MfaCredential)).last_used_step = None
        db.session.commit()
    response = client.post("/mfa", data={"code": pyotp.TOTP(secret).now()}, follow_redirects=True)
    assert b"Voter dashboard" in response.data


def test_reset_logs_out_other_browsers(app, client, login, form_post):
    """AC4: a browser that was logged in before the reset is sent back to login."""
    login(*VOTER)
    assert client.get("/voter/").status_code == 200
    other_browser = app.test_client()
    page = other_browser.get("/forgot-password").get_data(as_text=True)
    token = page.split('name="csrf_token" value="')[1].split('"')[0]
    other_browser.post("/forgot-password", data={**_reset_form("demo-voter1", pyotp.TOTP(_secret(app)).at(time.time() + 30)),
                                                 "csrf_token": token})
    response = client.get("/voter/")
    assert response.status_code == 302 and response.headers["Location"] == "/login"


def test_wrong_code_and_unknown_user_show_the_same_message(app, client, login, form_post):
    """AC3: the page does not reveal whether the username exists."""
    secret = _set_up_mfa(app, client, login)
    wrong = str((int(pyotp.TOTP(secret).now()) + 1) % 1_000_000).zfill(6)
    first = form_post("/forgot-password", data=_reset_form("demo-voter1", wrong)).data
    second = form_post("/forgot-password", data=_reset_form("nobody-here", wrong)).data
    message = b"The username or authenticator code is not correct"
    assert message in first and message in second
    assert b"nobody-here" in second  # username is kept in the form, nothing else
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        assert user.check_password(VOTER[1])


def test_weak_password_shows_policy_message(app, client, login, form_post):
    secret = _set_up_mfa(app, client, login)
    response = form_post("/forgot-password", data=_reset_form("demo-voter1", pyotp.TOTP(secret).now(), "short"))
    assert b"Use a password of" in response.data


def test_form_without_csrf_token_is_rejected(client):
    response = client.post("/forgot-password", data=_reset_form("demo-voter1", "123456"))
    assert response.status_code == 403


def test_logged_in_user_is_sent_to_update_password(client, login):
    login(*VOTER)
    response = client.get("/forgot-password")
    assert response.status_code == 302 and response.headers["Location"] == "/password"
