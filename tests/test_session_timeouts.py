"""SEC-05 checkpoint 2: expire before protected views; refresh authorized activity."""

import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import OperationalError

from evp.extensions import db
from evp.models import (
    ApprovalRequest, AuthenticatedSession, Ballot, BallotEvidence, BallotPreference, VoterParticipation, BallotIntegrity, BallotReview,
    Candidate, Election, User, Vote, VotePreference, VoterElectionApproval,
    VoterRegistryLink,
)
from evp.services import sessions
from tests.ballot_helpers import review_fields


@pytest.fixture
def clock(monkeypatch):
    state = {"now": datetime(2026, 10, 22, tzinfo=timezone.utc)}
    monkeypatch.setattr(sessions, "utc_now", lambda: state["now"])
    return state


def account(role):
    return ("demo-admin", "TEST-ONLY-long-admin-pass") if role == "admin" else (
        "demo-voter1", "TEST-ONLY-long-voter1-pass")


def token_for(client):
    with client.session_transaction() as state:
        return state["auth_session_token"]


def stored(app, token):
    with app.app_context():
        row = db.session.get(AuthenticatedSession, hashlib.sha256(token.encode()).hexdigest())
        return row.last_activity_at.replace(tzinfo=timezone.utc), row.revoked_at


def business_state(app):
    with app.app_context():
        return {
            model.__tablename__: [tuple(row) for row in db.session.execute(
                db.select(model.__table__).order_by(*model.__table__.primary_key.columns)
            )]
            for model in (User, Election, Candidate, Vote, VotePreference, BallotReview,
                          BallotIntegrity, ApprovalRequest, VoterElectionApproval, VoterRegistryLink,
                          Ballot, BallotEvidence, BallotPreference, VoterParticipation)
        }


@pytest.mark.parametrize("role,seconds,url", [
    ("admin", 180, "/admin/"), ("voter", 600, "/voter/"),
])
@pytest.mark.parametrize("offset,allowed", [(-0.001, True), (0, False), (0.001, False)])
def test_role_threshold_is_enforced_before_dashboard(app, client, login, clock, role, seconds, url, offset, allowed):
    assert login(*account(role)).status_code == 200
    token = token_for(client)
    clock["now"] += timedelta(seconds=seconds + offset)
    response = client.get(url)
    if allowed:
        assert response.status_code == 200
        assert stored(app, token)[0] == clock["now"]
    else:
        assert response.status_code == 302 and response.headers["Location"] == "/login"
        assert stored(app, token)[1] is not None
        with client.session_transaction() as state:
            for key in ("user_id", "mfa_verified", "credential_version", "pending_user_id", "auth_session_token"):
                assert key not in state
        page = client.get("/login")
        assert (b"3 minutes" if role == "admin" else b"10 minutes") in page.data


@pytest.mark.parametrize("url", [
    "/admin/", "/admin/elections/new", "/admin/elections/1",
    "/admin/elections/1/candidates/new", "/admin/elections/1/results",
    "/admin/voters", "/admin/voters/2", "/admin/approvals", "/admin/audit",
])
def test_all_current_admin_get_features_require_an_active_session(app, client, login, clock, url):
    login(*account("admin"))
    before = business_state(app)
    clock["now"] += timedelta(seconds=180)
    response = client.get(url)
    assert response.status_code == 302 and response.headers["Location"] == "/login"
    assert business_state(app) == before


@pytest.mark.parametrize("url,data", [
    ("/admin/elections/new", {"title": "Must not be created"}),
    ("/admin/elections/1/candidates/new", {"name": "Must not be added"}),
    ("/admin/elections/1/status", {"status": "closed"}),
    ("/admin/elections/1/release", {}),
    ("/admin/voters/4/card", {"elector_reference": "DEMO-ELECTOR-004", "verification_code": "DEMO-ONLY-card-004"}),
    ("/admin/voters/3/eligibility", {"election_id": "1", "action": "approve"}),
    ("/admin/approvals/9999/approve", {}),
    ("/password", {"current_password": "TEST-ONLY-long-admin-pass", "new_password": "new compliant test-only passphrase"}),
])
def test_expired_admin_post_does_not_reach_mutation_or_form_processing(app, client, login, clock, url, data):
    login(*account("admin"))
    before = business_state(app)
    clock["now"] += timedelta(seconds=180)
    response = client.post(url, data=data)
    assert response.status_code == 302 and response.headers["Location"] == "/login"
    assert business_state(app) == before


@pytest.mark.parametrize("url", [
    "/", "/voter/", "/voter/card", "/voter/elections/1",
    "/voter/elections/1/confirmation", "/voter/elections/1/results", "/password",
])
def test_voter_protected_get_routes_require_login_after_expiry(app, client, login, clock, url):
    login()
    before = business_state(app)
    clock["now"] += timedelta(seconds=600)
    response = client.get(url)
    assert response.status_code == 302 and response.headers["Location"] == "/login"
    assert business_state(app) == before


def test_expired_ranked_ballot_post_creates_neither_review_nor_vote(app, client, login, clock):
    login()
    before = business_state(app)
    clock["now"] += timedelta(seconds=600)
    response = client.post("/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"})
    assert response.headers["Location"] == "/login"
    assert business_state(app) == before


def test_expired_confirmation_does_not_consume_review_or_accept_ballot(app, client, login, clock):
    login()
    fields = review_fields(client.post("/voter/elections/1", data={
        "rank_1": "1", "rank_2": "2", "rank_3": "3",
    }))
    assert set(fields) == {"payload", "tag"}
    before = business_state(app)
    clock["now"] += timedelta(seconds=600)
    response = client.post("/voter/elections/1/confirm", data=fields)
    assert response.headers["Location"] == "/login"
    assert business_state(app) == before


@pytest.mark.parametrize("role,seconds,url", [("admin", 180, "/admin/"), ("voter", 600, "/voter/")])
def test_successful_protected_request_refreshes_inactivity(app, client, login, clock, role, seconds, url):
    login(*account(role))
    token = token_for(client)
    clock["now"] += timedelta(seconds=seconds - 1)
    assert client.get(url).status_code == 200
    assert stored(app, token)[0] == clock["now"]
    clock["now"] += timedelta(seconds=seconds - 1)
    assert client.get(url).status_code == 200


@pytest.mark.parametrize("url,status", [
    ("/static/css/style.css", 200), ("/login", 200), ("/register", 200),
    ("/voter/", 403), ("/admin/elections/999999", 404),
])
def test_static_public_and_denied_requests_do_not_refresh_admin_activity(app, client, login, clock, url, status):
    login(*account("admin"))
    token = token_for(client)
    initial, _ = stored(app, token)
    clock["now"] += timedelta(seconds=100)
    assert client.get(url).status_code == status
    assert stored(app, token)[0] == initial
    clock["now"] += timedelta(seconds=80)
    assert client.get("/admin/").headers["Location"] == "/login"


def test_failed_login_attempt_does_not_extend_an_existing_session(app, client, login, clock):
    login(*account("admin"))
    token = token_for(client)
    initial, _ = stored(app, token)
    clock["now"] += timedelta(seconds=100)
    assert client.post("/login", data={"username": "demo-admin", "password": "wrong"}).status_code == 200
    assert stored(app, token)[0] == initial
    clock["now"] += timedelta(seconds=80)
    assert client.get("/admin/").headers["Location"] == "/login"


def test_another_clients_activity_does_not_extend_current_session(app, client, login, clock):
    login(*account("admin"))
    token = token_for(client)
    initial, _ = stored(app, token)
    clock["now"] += timedelta(seconds=100)
    other = app.test_client()
    assert other.get("/admin/").headers["Location"] == "/login"
    assert other.get("/login").status_code == 200
    assert stored(app, token)[0] == initial
    clock["now"] += timedelta(seconds=80)
    assert client.get("/admin/").headers["Location"] == "/login"


def test_eligibility_denial_does_not_refresh_voter_activity(app, client, login, clock):
    login("demo-voter2", "TEST-ONLY-long-voter2-pass")
    token = token_for(client)
    initial, _ = stored(app, token)
    clock["now"] += timedelta(seconds=599)
    assert client.get("/voter/elections/1").status_code == 403
    assert stored(app, token)[0] == initial
    clock["now"] += timedelta(seconds=1)
    assert client.get("/voter/").headers["Location"] == "/login"


def test_authenticated_cookie_without_server_record_requires_login(client, login, clock):
    login()
    with client.session_transaction() as state:
        state.pop("auth_session_token")
    assert client.get("/voter/").headers["Location"] == "/login"


def test_public_pages_remain_available_after_expiry(client, login, clock):
    login()
    clock["now"] += timedelta(seconds=600)
    assert client.get("/register").status_code == 200
    assert client.get("/login").status_code == 200


def test_server_record_failure_blocks_admin_post_without_mutation(app, client, login, clock, monkeypatch):
    login(*account("admin"))
    before = business_state(app)
    def unavailable(*args):
        raise OperationalError("session store unavailable", {}, Exception("private detail"))
    monkeypatch.setattr(sessions, "evaluate_session", unavailable)
    response = client.post("/admin/elections/new", data={"title": "Must not be created"})
    assert response.status_code == 503 and b"private detail" not in response.data
    assert business_state(app) == before


def test_failed_activity_write_grants_no_extension_and_preserves_valid_form_session(app, client, login, clock, monkeypatch):
    login(*account("admin"))
    token = token_for(client)
    initial, _ = stored(app, token)
    clock["now"] += timedelta(seconds=100)
    original = db.session.commit
    def unavailable():
        raise OperationalError("commit", {}, Exception("private activity-store detail"))
    monkeypatch.setattr(db.session, "commit", unavailable)
    response = client.get("/password")
    assert response.status_code == 200
    assert token_for(client) == token
    assert stored(app, token)[0] == initial
    monkeypatch.setattr(db.session, "commit", original)
    clock["now"] += timedelta(seconds=80)
    assert client.get("/admin/").headers["Location"] == "/login"


def test_activity_marker_does_not_leak_when_an_app_context_is_reused(app, client, login, clock):
    with app.app_context():
        login(*account("admin"))
        token = token_for(client)
        initial, _ = stored(app, token)
        clock["now"] += timedelta(seconds=100)
        assert client.get("/login").status_code == 200
        assert client.get("/static/css/style.css").status_code == 200
        assert stored(app, token)[0] == initial
