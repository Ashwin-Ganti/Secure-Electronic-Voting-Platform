import pyotp
import pytest

from evp import create_app
from evp.cli import seed_demo_data
from evp.extensions import db
from evp.models import ApprovalRequest, MfaCredential, User


@pytest.fixture
def app(tmp_path):
    app = create_app({"TESTING": True, "SECRET_KEY": "test-only-secret",
                      "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.sqlite'}"})
    with app.app_context():
        db.create_all()
        seed_demo_data()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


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


@pytest.fixture
def second_admin(app):
    """SEC13: a second administrator so status changes can be approved."""
    with app.app_context():
        if db.session.scalar(db.select(User).where(User.username == "demo-admin2")) is None:
            user = User(username="demo-admin2", role="admin")
            user.set_password("DEMO-ONLY-admin2")
            db.session.add(user)
            db.session.commit()
    return "demo-admin2", "DEMO-ONLY-admin2"


@pytest.fixture
def change_status(app, client, login, second_admin):
    """SEC13: demo-admin requests a status change and demo-admin2 approves it.

    Returns the response of the approval, and leaves demo-admin2 logged in.
    """
    def do_change(election_id, status):
        login("demo-admin", "DEMO-ONLY-admin")
        client.post(f"/admin/elections/{election_id}/status", data={"status": status})
        with app.app_context():
            request_id = db.session.scalar(db.select(ApprovalRequest.id).where(
                ApprovalRequest.election_id == election_id, ApprovalRequest.state == "pending"))
        login(*second_admin)
        return client.post(f"/admin/approvals/{request_id}/approve", follow_redirects=True)
    return do_change
