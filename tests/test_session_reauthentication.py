from tests.ballot_helpers import ballot_post
"""SEC-05 checkpoint 3: fresh authentication, browser-session retirement and SEC01."""

import hashlib
import re
from datetime import date, datetime, timedelta, timezone

import pytest

from evp.extensions import db
from evp.models import (
    AuthenticatedSession, BallotReview, Candidate, Election, ElectionEligibility,
    SyntheticCitizenProfile, SyntheticElector, User, Vote, VoterElectionApproval,
)
from evp.services import sessions
from tests.ballot_helpers import post_ballot, review_fields
from tests.conftest import complete_mfa

ADMIN = ("demo-admin", "TEST-ONLY-long-admin-pass")
VOTER = ("demo-voter1", "TEST-ONLY-long-voter1-pass")
RANKS = {"rank_1": "1", "rank_2": "2", "rank_3": "3"}


@pytest.fixture
def clock(monkeypatch):
    state = {"now": datetime(2026, 10, 22, tzinfo=timezone.utc)}
    monkeypatch.setattr(sessions, "utc_now", lambda: state["now"])
    return state


def token_for(client):
    with client.session_transaction() as state:
        return state["auth_session_token"]


def record_for(token):
    return db.session.get(AuthenticatedSession, hashlib.sha256(token.encode()).hexdigest(),
                          populate_existing=True)


@pytest.mark.parametrize("credentials,seconds,dashboard", [(ADMIN, 180, "/admin/"), (VOTER, 600, "/voter/")])
def test_expiry_requires_password_then_existing_mfa_before_fresh_session(
    app, client, login, clock, credentials, seconds, dashboard,
):
    login(*credentials)
    old_token = token_for(client)
    clock["now"] += timedelta(seconds=seconds)
    assert client.get(dashboard).headers["Location"] == "/login"
    # No existing or stale pending MFA state can restore the expired login.
    assert client.get("/mfa").headers["Location"] == "/login"
    response = client.post("/login", data={
        "username": credentials[0], "password": credentials[1], "mfa_verified": "true",
    })
    assert response.headers["Location"] == "/mfa"
    with client.session_transaction() as state:
        assert "pending_user_id" in state
        for key in ("user_id", "mfa_verified", "auth_session_token", "credential_version", "ballot_binding"):
            assert key not in state
    with app.app_context():
        assert record_for(old_token).revoked_at is not None
        assert db.session.scalar(db.select(db.func.count()).select_from(AuthenticatedSession)) == 1
    assert client.get(dashboard).headers["Location"] == "/login"
    assert client.post("/mfa", data={"code": "invalid"}, follow_redirects=True).request.path == "/mfa"
    assert client.get(dashboard).headers["Location"] == "/login"
    response = complete_mfa(app, client, credentials[0])
    assert response.request.path == dashboard
    new_token = token_for(client)
    assert new_token != old_token
    with app.app_context():
        current = record_for(new_token)
        assert current.created_at.replace(tzinfo=timezone.utc) == clock["now"]
        assert current.last_activity_at.replace(tzinfo=timezone.utc) == clock["now"]
        assert current.revoked_at is None


def test_copied_expired_admin_cookie_cannot_restore_mfa_or_access(app, client, login, clock):
    login(*ADMIN)
    old_cookie = client.get_cookie("session").value
    token = token_for(client)
    clock["now"] += timedelta(seconds=180)
    assert client.get("/admin/").headers["Location"] == "/login"
    copied = app.test_client()
    copied.set_cookie("session", old_cookie)
    assert copied.get("/admin/").headers["Location"] == "/login"
    assert copied.get("/mfa").headers["Location"] == "/login"
    with app.app_context():
        assert record_for(token).revoked_at is not None


def test_new_login_retires_prior_browser_record_before_mfa(app, client, login, clock):
    login(*ADMIN)
    old_cookie = client.get_cookie("session").value
    old_token = token_for(client)
    response = client.post("/login", data={"username": ADMIN[0], "password": ADMIN[1]})
    assert response.headers["Location"] == "/mfa"
    with app.app_context():
        assert record_for(old_token).revoked_at is not None
        assert db.session.scalar(db.select(db.func.count()).select_from(AuthenticatedSession)) == 1
    copied = app.test_client()
    copied.set_cookie("session", old_cookie)
    assert copied.get("/admin/").headers["Location"] == "/login"
    assert complete_mfa(app, client, ADMIN[0]).request.path == "/admin/"
    assert token_for(client) != old_token


def test_logout_retires_only_current_browser_and_rejects_its_copied_cookie(app, client, login, clock):
    login()
    first_token = token_for(client)
    old_cookie = client.get_cookie("session").value
    other = app.test_client()
    other.post("/login", data={"username": VOTER[0], "password": VOTER[1]})
    assert complete_mfa(app, other, VOTER[0]).request.path == "/voter/"
    other_token = token_for(other)
    assert client.post("/logout").headers["Location"] == "/login"
    copied = app.test_client()
    copied.set_cookie("session", old_cookie)
    assert copied.get("/voter/").headers["Location"] == "/login"
    assert other.get("/voter/").status_code == 200
    with app.app_context():
        assert record_for(first_token).revoked_at is not None
        assert record_for(other_token).revoked_at is None


@pytest.mark.parametrize("credentials,dashboard", [(ADMIN, "/admin/"), (VOTER, "/voter/")])
def test_password_update_retires_session_and_reuses_mfa_on_login(
    app, client, login, form_post, clock, credentials, dashboard,
):
    login(*credentials)
    old_token = token_for(client)
    replacement = "TEST-ONLY-new-password-for-session-lifecycle"
    response = form_post("/password", data={
        "current_password": credentials[1], "new_password": replacement,
        "confirm_password": replacement,
    })
    assert response.headers["Location"] == "/login"
    with app.app_context():
        assert record_for(old_token).revoked_at is not None
    response = client.post("/login", data={"username": credentials[0], "password": replacement})
    assert response.headers["Location"] == "/mfa"
    assert client.get(dashboard).headers["Location"] == "/login"
    assert complete_mfa(app, client, credentials[0]).request.path == dashboard
    assert token_for(client) != old_token


@pytest.mark.parametrize("change", ["approval", "registry_grant", "card_link", "citizenship", "age", "active", "enrolled", "profile"])
def test_sec01_rechecks_current_authority_after_voter_reauthentication(app, client, login, clock, change):
    login()
    assert client.get("/voter/elections/1").status_code == 200
    clock["now"] += timedelta(seconds=600)
    assert client.get("/voter/").headers["Location"] == "/login"
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.username == VOTER[0]))
        if change == "approval":
            db.session.get(VoterElectionApproval, (voter.id, 1)).approved = False
        elif change == "registry_grant":
            decision = db.session.scalar(db.select(ElectionEligibility).where(
                ElectionEligibility.elector_reference == "DEMO-ELECTOR-001",
                ElectionEligibility.election_id == 1,
            ))
            decision.eligible = False
        elif change == "card_link":
            db.session.delete(voter.registry_link)
        elif change in ("citizenship", "age", "profile"):
            profile = db.session.get(SyntheticCitizenProfile, "DEMO-ELECTOR-001")
            if change == "citizenship":
                profile.is_citizen = False
            elif change == "age":
                profile.date_of_birth = date(2020, 1, 1)
            else:
                db.session.delete(profile)
        else:
            setattr(db.session.get(SyntheticElector, "DEMO-ELECTOR-001"), change, False)
        db.session.commit()
    assert login().request.path == "/voter/"
    for response in (client.get("/voter/elections/1"), ballot_post(client, "/voter/elections/1", data=RANKS)):
        assert response.status_code == 403
        assert b'name="rank_1"' not in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 0


def test_ineligible_voter_stays_ineligible_after_timeout_and_login(client, login, clock):
    credentials = ("demo-voter2", "TEST-ONLY-long-voter2-pass")
    login(*credentials)
    assert client.get("/voter/elections/1").status_code == 403
    clock["now"] += timedelta(seconds=600)
    assert client.get("/voter/").headers["Location"] == "/login"
    assert login(*credentials).request.path == "/voter/"
    assert client.get("/voter/elections/1").status_code == 403


def test_election_approval_is_not_inherited_after_relogin(app, client, login, clock):
    login()
    clock["now"] += timedelta(seconds=600)
    assert client.get("/voter/").headers["Location"] == "/login"
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin"))
        other = Election(title="Separate election", status="open", creator=admin)
        db.session.add(other)
        db.session.flush()
        db.session.add(Candidate(election=other, name="Other option"))
        db.session.commit()
        other_id = other.id
    login()
    assert client.get(f"/voter/elections/{other_id}").status_code == 403
    assert client.get("/voter/elections/1").status_code == 200


def test_unsubmitted_selection_is_not_saved_or_restored_after_timeout(app, client, login, clock):
    login()
    assert client.get("/voter/elections/1").status_code == 200
    clock["now"] += timedelta(seconds=600)
    assert ballot_post(client, "/voter/elections/1", data=RANKS).headers["Location"] == "/login"
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 0
        assert db.session.scalar(db.select(db.func.count()).select_from(BallotReview)) == 0
    login()
    page = client.get("/voter/elections/1")
    assert page.status_code == 200
    assert re.search(rb'<option[^>]*\bselected\b', page.data) is None
    assert post_ballot(client, "/voter/elections/1", data={
        "rank_1": "3", "rank_2": "2", "rank_3": "1",
    }).status_code == 302
    with app.app_context():
        assert db.session.scalar(db.select(Vote)).candidate_id == 3


def test_old_review_does_not_survive_reauthentication_as_an_acceptable_submission(app, client, login, clock):
    login()
    old_review = review_fields(ballot_post(client, "/voter/elections/1", data=RANKS))
    assert set(old_review) == {"payload", "tag", "csrf_token", "authorisation_token"}
    clock["now"] += timedelta(seconds=600)
    assert ballot_post(client, "/voter/elections/1/confirm", data=old_review).headers["Location"] == "/login"
    login()
    with client.session_transaction() as state:
        assert "ballot_binding" not in state
    assert ballot_post(client, "/voter/elections/1/confirm", data=old_review | {"csrf_token": review_fields(client.get("/password"))["csrf_token"]}).status_code == 400
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 0
    assert post_ballot(client, "/voter/elections/1", data=RANKS).status_code == 302


def test_reauthentication_ignores_external_destination(client, login, clock):
    login(*ADMIN)
    clock["now"] += timedelta(seconds=180)
    assert client.get("/admin/?next=https://example.invalid/").headers["Location"] == "/login"
    client.post("/login?next=https://example.invalid/", data={"username": ADMIN[0], "password": ADMIN[1]})
    assert complete_mfa(client.application, client, ADMIN[0]).request.path == "/admin/"
