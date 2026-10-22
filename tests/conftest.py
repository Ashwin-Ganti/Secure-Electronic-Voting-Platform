import re
from datetime import date
from contextlib import nullcontext

from flask import current_app, has_app_context

import pyotp
import pytest
from werkzeug.security import generate_password_hash

from evp import create_app
from evp.cli import DEMO_CARD_CODES, seed_demo_data
from evp.extensions import db
from evp.models import (
    ApprovalRequest, Election, MfaCredential, SyntheticCitizenProfile, SyntheticElector, User, VoterRegistryLink,
)
from evp.services.registry import review_voter_eligibility


@pytest.fixture(scope="session")
def test_account_hashes():
    # Password policy — Legacy regression scenarios use compliant TEST-ONLY
    # credentials. Dedicated policy tests explicitly restore weak/demo passwords.
    # Hash once to avoid repeating expensive scrypt work for isolated databases.
    return {f"demo-{name}": generate_password_hash(f"TEST-ONLY-long-{name}-pass")
            for name in ("admin", "voter1", "voter2", "voter3")}


@pytest.fixture
def app(tmp_path, test_account_hashes):
    app = create_app({"TESTING": True, "SECRET_KEY": "test-only-secret",
                      "BALLOT_INTEGRITY_KEY": "11" * 32,
                      "BALLOT_INTEGRITY_KEY_ID": "v1",
                      "BALLOT_INTEGRITY_VERIFICATION_KEYS": None,
                      "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.sqlite'}",
                      # SEC-01 — Isolate the authority as well as the application DB.
                      "SQLALCHEMY_BINDS": {
                          "registry": f"sqlite:///{tmp_path / 'registry.sqlite'}"
                      }})
    with app.app_context():
        db.create_all()
        seed_demo_data()
        for username, encoded in test_account_hashes.items():
            user = db.session.scalar(db.select(User).where(User.username == username))
            user.password_hash = encoded
        db.session.commit()
    yield app
    with app.app_context():
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def form_post(client):
    """Submit a new SEC-01 form with its real browser-session CSRF token."""
    def submit(page, *, data, action=None, **kwargs):
        response = client.get(page)
        assert response.status_code == 200
        token = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True))
        assert token is not None
        return client.post(action or page, data={**data, "csrf_token": token.group(1)}, **kwargs)
    return submit


@pytest.fixture
def submit_registration(form_post):
    """Use an unclaimed synthetic card; callers can override invalid fields."""
    def submit(*, data, **kwargs):
        return form_post("/register", data={
            "elector_reference": "DEMO-ELECTOR-004",
            "verification_code": DEMO_CARD_CODES["DEMO-ELECTOR-004"],
            **data,
        }, **kwargs)
    return submit


def complete_mfa(app, client, username):
    """SEC03: enter a valid code for a voter or admin at the MFA step."""
    client.get("/mfa", follow_redirects=True)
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
    def do_login(username="demo-voter1", password="TEST-ONLY-long-voter1-pass"):
        response = client.post("/login", data={"username": username, "password": password}, follow_redirects=True)
        if response.request.path in ("/mfa", "/mfa/setup"):
            response = complete_mfa(app, client, username)
        return response
    return do_login


@pytest.fixture
def grant_eligibility(app):
    """SEC-01 — Simulate trusted provisioning for authorised baseline test flows."""
    def grant(username, election_id=1):
        # SEC-01 — Reuse an active fixture context so newly flushed test users
        # and elections are visible; HTTP callers still get a fresh context.
        context = (nullcontext() if has_app_context()
                   and current_app._get_current_object() is app else app.app_context())
        with context:
            user = db.session.scalar(db.select(User).where(User.username == username))
            assert user is not None
            link = db.session.get(VoterRegistryLink, user.id)
            if link is None:
                reference = f"TEST-ELECTOR-{user.id}"
                db.session.add(SyntheticElector(reference=reference, active=True, enrolled=True))
                db.session.add(SyntheticCitizenProfile(
                    elector_reference=reference, full_name="Fictional Test Elector",
                    date_of_birth=date(1995, 1, 1), is_citizen=True,
                ))
                link = VoterRegistryLink(user=user, elector_reference=reference)
                db.session.add(link)
            db.session.flush()
            admin = db.session.scalar(db.select(User).where(User.username == "demo-admin"))
            review_voter_eligibility(admin, user, db.session.get(Election, election_id), approved=True)
            db.session.commit()
    return grant


@pytest.fixture
def second_admin(app):
    """SEC13: a second administrator so status changes can be approved."""
    with app.app_context():
        if db.session.scalar(db.select(User).where(User.username == "demo-admin2")) is None:
            user = User(username="demo-admin2", role="admin")
            user.set_password("TEST-ONLY-long-admin2-pass")
            db.session.add(user)
            db.session.commit()
    return "demo-admin2", "TEST-ONLY-long-admin2-pass"


@pytest.fixture
def change_status(app, client, login, second_admin):
    """SEC13: demo-admin requests a status change and demo-admin2 approves it.

    Returns the response of the approval, and leaves demo-admin2 logged in.
    """
    def do_change(election_id, status):
        login("demo-admin", "TEST-ONLY-long-admin-pass")
        client.post(f"/admin/elections/{election_id}/status", data={"status": status})
        with app.app_context():
            request_id = db.session.scalar(db.select(ApprovalRequest.id).where(
                ApprovalRequest.election_id == election_id, ApprovalRequest.state == "pending"))
        login(*second_admin)
        return client.post(f"/admin/approvals/{request_id}/approve", follow_redirects=True)
    return do_change
