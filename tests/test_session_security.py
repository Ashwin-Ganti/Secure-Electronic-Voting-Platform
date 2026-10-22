"""SEC-05 checkpoint 4: audit atomicity, bypass attempts and workflow regressions."""

import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import OperationalError

from evp.extensions import db
from evp.models import (
    AuditLog, AuthenticatedSession, Ballot, BallotEvidence, BallotPreference,
    Election, User, VoterElectionApproval, VoterParticipation,
)
from evp.services import audit, sessions
from tests.ballot_helpers import post_ballot
from tests.conftest import complete_mfa
from tests.test_session_timeouts import business_state, stored, token_for

ADMIN = ("demo-admin", "TEST-ONLY-long-admin-pass")
VOTER = ("demo-voter1", "TEST-ONLY-long-voter1-pass")


@pytest.fixture
def clock(monkeypatch):
    state = {"now": datetime(2026, 10, 22, tzinfo=timezone.utc)}
    monkeypatch.setattr(sessions, "utc_now", lambda: state["now"])
    return state


def expiry_events():
    return db.session.scalars(db.select(AuditLog).where(
        AuditLog.action == "auth.session_expired").order_by(AuditLog.sequence)).all()


@pytest.mark.parametrize("credentials,seconds,url", [(ADMIN, 180, "/admin/"), (VOTER, 600, "/voter/")])
@pytest.mark.parametrize("method", ["get", "post"])
def test_expiration_records_one_secret_free_event_with_valid_chain(app, client, login, clock, credentials, seconds, url, method):
    login(*credentials)
    token = token_for(client)
    old_cookie = client.get_cookie("session").value
    before = business_state(app)
    clock["now"] += timedelta(seconds=seconds)
    path = url if method == "get" else ("/admin/elections/new" if url == "/admin/" else "/voter/elections/1")
    response = getattr(client, method)(path, data={"title": "Never create", "rank_1": "secret-selection"})
    assert response.status_code == 302 and response.headers["Location"] == "/login"
    assert business_state(app) == before
    copied = app.test_client()
    copied.set_cookie("session", old_cookie)
    assert copied.get(url).headers["Location"] == "/login"
    with app.app_context():
        [entry] = expiry_events()
        role = "admin" if credentials == ADMIN else "voter"
        assert entry.actor_username == credentials[0] and entry.actor_role == role
        assert entry.outcome == "success"  # The recorded action is session expiration.
        assert entry.target_type == "user" and entry.target_id == entry.actor_id
        assert json.loads(entry.details) == {
            "reason": "inactivity", "role": role, "timeout_seconds": seconds,
            "reauthentication_required": True, "mfa_required": True,
        }
        text = str(db.session.execute(db.text("SELECT * FROM audit_log")).all())
        for value in (token, old_cookie, credentials[1], "secret-selection"):
            assert value not in text
        assert stored(app, token)[1] is not None
        assert audit.verify_chain().ok


@pytest.mark.parametrize("failure", ["audit", "commit"])
def test_expiry_audit_failure_cannot_execute_admin_post_or_leave_partial_audit(app, client, login, clock, monkeypatch, failure):
    login(*ADMIN)
    token = token_for(client)
    before = business_state(app)
    clock["now"] += timedelta(seconds=180)
    if failure == "audit":
        def unavailable(*args, **kwargs):
            raise audit.AuditLogError("private audit failure")
        monkeypatch.setattr(audit, "record", unavailable)
    else:
        def unavailable():
            raise OperationalError("commit", {}, Exception("private commit failure"))
        monkeypatch.setattr(db.session, "commit", unavailable)
    response = client.post("/admin/elections/new", data={"title": "Never create"})
    assert response.status_code == 503 and b"private" not in response.data
    assert business_state(app) == before
    with client.session_transaction() as state:
        assert "user_id" not in state and "mfa_verified" not in state
    with app.app_context():
        assert expiry_events() == []
        assert stored(app, token)[1] is None  # Revocation rolled back with the failed event.
        assert audit.verify_chain().ok
        owner_id = db.session.scalar(db.select(User.id).where(User.username == ADMIN[0]))
        assert sessions.evaluate_session(token, owner_id).status is sessions.SessionStatus.EXPIRED


@pytest.mark.parametrize("key", ["session_id", "session_token", "auth_session_token"])
def test_session_bearer_values_are_rejected_by_existing_audit_service(app, key):
    with app.app_context(), pytest.raises(audit.AuditLogError):
        audit.record("test.session_secret", details={key: "never-store-this"})


@pytest.mark.parametrize("channel", ["query", "form", "cookie"])
def test_client_role_activity_and_timeout_claims_cannot_extend_admin_session(app, client, login, clock, channel):
    login(*ADMIN)
    before = business_state(app)
    claims = {"role": "voter", "timeout_seconds": "999999", "last_activity_at": "2099-01-01", "disable_timeout": "true"}
    path = "/admin/elections/new"
    data = {"title": "Never create"}
    if channel == "query":
        path += "?role=voter&timeout_seconds=999999&last_activity_at=2099-01-01&disable_timeout=true"
    elif channel == "form":
        data.update(claims)
    else:
        with client.session_transaction() as state:
            state.update(claims)
    clock["now"] += timedelta(seconds=180)
    response = client.post(path, data=data)
    assert response.headers["Location"] == "/login"
    assert business_state(app) == before
    with app.app_context():
        [entry] = expiry_events()
        assert json.loads(entry.details)["role"] == "admin"
        assert json.loads(entry.details)["timeout_seconds"] == 180


def test_committed_ballot_and_integrity_rows_survive_timeout_and_reauthentication(app, client, login, clock):
    login()
    assert post_ballot(client, "/voter/elections/1", data={
        "rank_1": "2", "rank_2": "1", "rank_3": "3",
    }).status_code == 302
    def accepted_rows():
        with app.app_context():
            return {model.__tablename__: [tuple(row) for row in db.session.execute(
                db.select(model.__table__).order_by(*model.__table__.primary_key.columns)
            )] for model in (Ballot, BallotPreference, BallotEvidence, VoterParticipation)}
    before = accepted_rows()
    assert len(before["ballot"]) == 1 and len(before["ballot_preference"]) == 3
    clock["now"] += timedelta(seconds=600)
    assert client.get("/voter/elections/1/confirmation").headers["Location"] == "/login"
    assert accepted_rows() == before
    login()
    assert b"Vote recorded" in client.get("/voter/elections/1/confirmation").data
    assert accepted_rows() == before
    with app.app_context():
        assert audit.verify_chain().ok


def test_activity_in_one_authenticated_browser_does_not_refresh_another(app, client, login, clock):
    login(*ADMIN)
    first = token_for(client)
    other = app.test_client()
    other.post("/login", data={"username": ADMIN[0], "password": ADMIN[1]})
    assert complete_mfa(app, other, ADMIN[0]).request.path == "/admin/"
    second = token_for(other)
    clock["now"] += timedelta(seconds=179)
    assert client.get("/admin/").status_code == 200
    clock["now"] += timedelta(seconds=1)
    assert other.get("/admin/").headers["Location"] == "/login"
    assert client.get("/admin/").status_code == 200
    assert stored(app, first)[1] is None and stored(app, second)[1] is not None


def test_successful_admin_post_refreshes_activity(app, client, login, clock):
    login(*ADMIN)
    clock["now"] += timedelta(seconds=179)
    response = client.post("/admin/elections/new", data={"title": "Authorized activity"})
    assert response.status_code == 302
    clock["now"] += timedelta(seconds=1)
    assert client.get("/admin/").status_code == 200
    with app.app_context():
        assert db.session.scalar(db.select(Election).where(Election.title == "Authorized activity")) is not None
        assert expiry_events() == []


def test_registration_remains_public_after_an_old_session_expires(app, client, login, submit_registration, clock):
    login()
    clock["now"] += timedelta(seconds=600)
    response = submit_registration(data={
        "username": "Amelia Patel", "password": "TEST-ONLY-registration-after-timeout",
        "confirm_password": "TEST-ONLY-registration-after-timeout",
    })
    assert response.status_code == 302 and response.headers["Location"] == "/login"
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.username == "Amelia Patel"))
        assert voter.registry_link.elector_reference == "DEMO-ELECTOR-004"
        assert db.session.get(VoterElectionApproval, (voter.id, 1)) is None
        assert audit.verify_chain().ok


def test_card_linking_and_admin_review_still_work_after_reauthentication(app, client, login, form_post, clock):
    voter = ("demo-voter3", "TEST-ONLY-long-voter3-pass")
    login(*voter)
    clock["now"] += timedelta(seconds=600)
    assert client.get("/voter/card").headers["Location"] == "/login"
    login(*voter)
    assert form_post("/voter/card", data={
        "elector_reference": "DEMO-ELECTOR-004", "verification_code": "DEMO-ONLY-card-004",
    }).status_code == 302
    with app.app_context():
        voter_id = db.session.scalar(db.select(User.id).where(User.username == voter[0]))
    login(*ADMIN)
    clock["now"] += timedelta(seconds=180)
    assert client.get(f"/admin/voters/{voter_id}").headers["Location"] == "/login"
    login(*ADMIN)
    page = f"/admin/voters/{voter_id}"
    assert form_post(page, action=page + "/eligibility", data={"election_id": "1", "action": "approve"}).status_code == 302
    login(*voter)
    assert client.get("/voter/elections/1").status_code == 200
    login(*ADMIN)
    assert form_post(page, action=page + "/eligibility", data={"election_id": "1", "action": "revoke"}).status_code == 302
    login(*voter)
    assert client.get("/voter/elections/1").status_code == 403
    with app.app_context():
        assert audit.verify_chain().ok
