import pyotp
import pytest

from evp import create_app
from evp.cli import seed_demo_data
from evp.extensions import db
from evp.models import MfaCredential, User


@pytest.fixture
def app(tmp_path):
    app = create_app({"TESTING": True, "SECRET_KEY": "test-only-secret",
                      "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.sqlite'}",
                      # SEC-01 — Isolate the authority as well as the application DB.
                      "SQLALCHEMY_BINDS": {
                          "registry": f"sqlite:///{tmp_path / 'registry.sqlite'}"
                      }})
    with app.app_context():
        db.create_all()
        seed_demo_data()
    yield app
    with app.app_context():
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()


@pytest.fixture
def client(app):
    return app.test_client()


def complete_mfa(app, client, username):
    """SEC03: enter a valid authenticator code for an admin who is at the MFA step."""
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == username))
        credential = db.session.scalar(db.select(MfaCredential).where(MfaCredential.user_id == user.id))
        # Tests may log the same admin in several times within 30 seconds, so the
        # replay check is reset here. Replay protection is tested in test_mfa_login.py.
        credential.last_used_step = None
        db.session.commit()
        code = pyotp.TOTP(credential.secret).now()
        path = "/mfa" if credential.confirmed else "/mfa/setup"
    return client.post(path, data={"code": code}, follow_redirects=True)


@pytest.fixture
def login(app, client):
    def do_login(username="demo-voter1", password="DEMO-ONLY-voter1"):
        response = client.post("/login", data={"username": username, "password": password}, follow_redirects=True)
        if response.request.path in ("/mfa", "/mfa/setup"):
            response = complete_mfa(app, client, username)
        return response
    return do_login
