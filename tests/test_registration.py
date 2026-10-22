from tests.ballot_helpers import post_ballot
import pytest

from evp.cli import DEMO_ACCOUNTS
from evp.extensions import db
from evp.models import User, Ballot, VoterParticipation


def test_registration_page_and_login_link(client):
    login = client.get("/login")
    assert b'href="/register"' in login.data
    assert b"Register as Voter" in login.data
    response = client.get("/register")
    assert response.status_code == 200
    for field in ("username", "password", "confirm_password", "elector_reference", "verification_code", "csrf_token"):
        assert f'name="{field}"'.encode() in response.data
    assert b'name="role"' not in response.data
    assert b"does not perform real-world identity or voter-eligibility verification" in response.data


def test_registered_voter_login_and_vote(app, client, login, grant_eligibility, submit_registration):
    response = submit_registration(data={
        "username": " Amelia Patel ", "password": "sunlit cedar rivers drift",
        "confirm_password": "sunlit cedar rivers drift",
    })
    assert response.status_code == 302
    assert response.headers["Location"] == "/login"
    with client.session_transaction() as session:
        assert "user_id" not in session
    response = client.get("/login")
    assert b"Voter account created. Please log in." in response.data
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == "Amelia Patel"))
        assert user is not None
        assert user.role == "voter"
        assert user.password_hash != "sunlit cedar rivers drift"
        assert user.check_password("sunlit cedar rivers drift")
        assert db.session.scalar(db.select(db.func.count(User.id))) == len(DEMO_ACCOUNTS) + 1
    response = login("Amelia Patel", "sunlit cedar rivers drift")
    assert response.status_code == 200
    assert response.request.path == "/voter/"
    assert b"Voter dashboard" in response.data
    assert b"Demo: Student Representative" in response.data
    # SEC-01 — Registration links the verified card, but creates no eligibility grant.
    assert client.get("/voter/elections/1").status_code == 403
    assert post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"}).status_code == 403
    # Simulate trusted server-side enrolment before continuing the original flow.
    grant_eligibility("Amelia Patel")
    assert client.get("/voter/elections/1").status_code == 200
    response = post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"}, follow_redirects=True)
    assert b"Vote recorded" in response.data
    with app.app_context():
        vote = db.session.scalar(db.select(Ballot))
        voter_id = db.session.scalar(db.select(User.id).where(User.username == "Amelia Patel"))
        assert db.session.get(VoterParticipation, (voter_id, 1)) is not None
        assert not hasattr(vote, "user_id")


@pytest.mark.parametrize("data,message", [
    ({"username": "demo-voter1", "password": "different", "confirm_password": "different"},
     b"That username is already in use."),
    ({"username": " demo-admin ", "password": "different", "confirm_password": "different"},
     b"That username is already in use."),
    ({"username": "Amelia Patel", "password": "sunlit cedar rivers drift", "confirm_password": "other"},
     b"Passwords do not match."),
    ({"username": "Amelia Patel", "password": "sunlit cedar rivers drift"}, b"Passwords do not match."),
    ({"username": "", "password": "sunlit cedar rivers drift", "confirm_password": "sunlit cedar rivers drift"},
     b"Enter a username"),
    ({"username": "   ", "password": "sunlit cedar rivers drift", "confirm_password": "sunlit cedar rivers drift"},
     b"Enter a username"),
    ({"username": "x" * 81, "password": "sunlit cedar rivers drift", "confirm_password": "sunlit cedar rivers drift"},
     b"Enter a username"),
    ({"username": "Amelia Patel", "password": "", "confirm_password": ""}, b"Enter a password."),
    ({"username": "Amelia Patel"}, b"Enter a password."),
    ({}, b"Enter a username"),
])
def test_failed_registration_creates_no_user(app, client, data, message, submit_registration):
    response = submit_registration(data=data)
    assert response.status_code == 200
    assert message in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(User.id))) == len(DEMO_ACCOUNTS)
        voter = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        assert voter.check_password("TEST-ONLY-long-voter1-pass")
        admin = db.session.scalar(db.select(User).where(User.username == "demo-admin"))
        assert admin.role == "admin"
        assert admin.check_password("TEST-ONLY-long-admin-pass")
    with client.session_transaction() as session:
        assert "user_id" not in session


def test_registration_ignores_submitted_admin_role(app, client, login, submit_registration):
    response = submit_registration(data={
        "username": "Amelia Patel", "password": "sunlit cedar rivers drift",
        "confirm_password": "sunlit cedar rivers drift", "role": "admin",
    })
    assert response.status_code == 302
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == "Amelia Patel"))
        assert user.role == "voter"
        assert db.session.scalar(db.select(db.func.count(User.id)).where(User.role == "admin")) == 1
    assert b"Voter dashboard" in login("Amelia Patel", "sunlit cedar rivers drift").data
    assert client.get("/admin/").status_code == 403


def test_username_conflict_at_commit_rolls_back(app, client, monkeypatch, submit_registration):
    original_scalar = db.session.scalar
    lookups = 0

    def miss_initial_lookup(*args, **kwargs):
        nonlocal lookups
        lookups += 1
        # Simulate a username claimed after the initial availability check.
        if lookups == 1:
            return None
        return original_scalar(*args, **kwargs)

    monkeypatch.setattr(db.session, "scalar", miss_initial_lookup)
    response = submit_registration(data={
        "username": "demo-voter1", "password": "different long passphrase",
        "confirm_password": "different long passphrase",
    })
    assert response.status_code == 200
    assert b"That username is already in use." in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(User.id))) == len(DEMO_ACCOUNTS)
        user = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        assert user.check_password("TEST-ONLY-long-voter1-pass")
    # A subsequent registration still succeeds after the failed transaction.
    response = submit_registration(data={
        "username": "Amelia Patel", "password": "sunlit cedar rivers drift",
        "confirm_password": "sunlit cedar rivers drift",
    })
    assert response.status_code == 302
