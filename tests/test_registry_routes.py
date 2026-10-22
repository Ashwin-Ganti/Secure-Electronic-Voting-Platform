from tests.ballot_helpers import post_ballot
"""SEC-01 checkpoint 7: browser workflows and state-changing form boundaries."""

import pytest
from sqlalchemy.exc import IntegrityError, OperationalError

from evp.cli import DEMO_ACCOUNTS, DEMO_CARD_CODES
from evp.extensions import db
from evp.models import (
    AuditLog, Election, SyntheticElector, User,
    VoterElectionApproval, VoterRegistryLink,
)
from evp.services import audit


def account(username):
    return db.session.scalar(db.select(User).where(User.username == username))


def voter_id(app, username="demo-voter2"):
    with app.app_context():
        return account(username).id


def card_data(reference="DEMO-ELECTOR-004"):
    return {"elector_reference": reference, "verification_code": DEMO_CARD_CODES[reference]}


def registration_data():
    return {"username": "Amelia Patel", "password": "test-only-registration-pass",
            "confirm_password": "test-only-registration-pass"}


def test_registration_creates_verified_link_but_waits_for_admin_approval(app, client, login, submit_registration):
    assert submit_registration(data={**registration_data(), "approved": "true", "is_eligible": "true"}).status_code == 302
    with app.app_context():
        voter = account("Amelia Patel")
        assert voter.registry_link.elector_reference == "DEMO-ELECTOR-004"
        assert db.session.get(VoterElectionApproval, (voter.id, 1)) is None
        assert audit.verify_chain().ok
    login("Amelia Patel", "test-only-registration-pass")
    assert client.get("/voter/elections/1").status_code == 403
    assert post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"}).status_code == 403
    response = client.get("/voter/card")
    assert b"DEMO-ELECTOR-004" in response.data
    assert b"administrator must approve" in response.data
    assert DEMO_CARD_CODES["DEMO-ELECTOR-004"].encode() not in response.data


@pytest.mark.parametrize("fields", [
    {"verification_code": "wrong-sensitive-value"}, {"verification_code": ""},
    {"elector_reference": "missing"}, {"elector_reference": ""},
    card_data("DEMO-ELECTOR-001"),
])
def test_invalid_registration_card_leaves_no_user_link_or_audit(app, submit_registration, fields):
    response = submit_registration(data={**registration_data(), **fields})
    assert response.status_code == 200
    assert b"could not be verified" in response.data
    assert b"wrong-sensitive-value" not in response.data
    with app.app_context():
        assert account("Amelia Patel") is None
        assert db.session.scalar(db.select(db.func.count(User.id))) == len(DEMO_ACCOUNTS)
        assert db.session.scalar(db.select(db.func.count(VoterRegistryLink.user_id))) == 2
        assert db.session.scalar(db.select(db.func.count(AuditLog.id))) == 0


def test_existing_voter_links_self_despite_forged_target_and_waits_for_approval(app, client, login, form_post):
    login("demo-voter3", "TEST-ONLY-long-voter3-pass")
    response = form_post("/voter/card", data={**card_data(), "user_id": "1", "approved": "true"}, follow_redirects=True)
    assert b"Card linked." in response.data
    with app.app_context():
        assert account("demo-voter3").registry_link.elector_reference == "DEMO-ELECTOR-004"
        assert account("demo-admin").registry_link is None
        assert db.session.get(VoterElectionApproval, (account("demo-voter3").id, 1)) is None
    assert client.get("/voter/elections/1").status_code == 403
    assert b'name="verification_code"' not in response.data


def test_wrong_self_link_code_does_not_change_mapping(app, login, form_post):
    login("demo-voter3", "TEST-ONLY-long-voter3-pass")
    response = form_post("/voter/card", data={**card_data(), "verification_code": "wrong"})
    assert response.status_code == 200
    assert b"could not be verified" in response.data
    with app.app_context():
        assert account("demo-voter3").registry_link is None


def test_admin_can_link_existing_voter_then_approve_and_revoke_election(app, client, login, form_post):
    target = voter_id(app, "demo-voter3")
    page = f"/admin/voters/{target}"
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    assert b"Manage voters" in client.get("/admin/").data
    assert b"demo-voter3" in client.get("/admin/voters").data
    response = form_post(page, action=page + "/card", data=card_data(), follow_redirects=True)
    assert b"Card linked." in response.data
    response = form_post(page, action=page + "/eligibility", data={"action": "approve", "election_id": "1"}, follow_redirects=True)
    assert b"Eligibility approved." in response.data
    with app.app_context():
        approval = db.session.get(VoterElectionApproval, (target, 1))
        assert approval.approved and approval.reviewed_by == account("demo-admin").id
    client.post("/logout")
    login("demo-voter3", "TEST-ONLY-long-voter3-pass")
    assert client.get("/voter/elections/1").status_code == 200
    client.post("/logout")
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    response = form_post(page, action=page + "/eligibility", data={"action": "revoke", "election_id": "1"}, follow_redirects=True)
    assert b"Eligibility revoked." in response.data
    client.post("/logout")
    login("demo-voter3", "TEST-ONLY-long-voter3-pass")
    assert client.get("/voter/elections/1").status_code == 403
    with app.app_context():
        assert audit.verify_chain().ok
        entries = db.session.scalars(db.select(AuditLog)).all()
        assert "registry.approve" in {entry.action for entry in entries}
        assert "registry.revoke" in {entry.action for entry in entries}
        assert all("DEMO-ONLY-card" not in entry.details for entry in entries)


def test_admin_can_make_prelinked_ineligible_voter_eligible_for_only_one_election(app, client, login, form_post):
    target = voter_id(app)
    with app.app_context():
        other = Election(title="Second approval election", status="open", creator=account("demo-admin"))
        db.session.add(other)
        db.session.commit()
        other_id = other.id
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    page = f"/admin/voters/{target}"
    assert form_post(page, action=page + "/eligibility", data={"action": "approve", "election_id": "1"}).status_code == 302
    client.post("/logout")
    login("demo-voter2", "TEST-ONLY-long-voter2-pass")
    assert client.get("/voter/elections/1").status_code == 200
    assert client.get(f"/voter/elections/{other_id}").status_code == 403
    assert post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"}, follow_redirects=True).status_code == 200


def test_newly_registered_voter_can_vote_after_admin_review(app, client, login, submit_registration, form_post):
    assert submit_registration(data=registration_data()).status_code == 302
    target = voter_id(app, "Amelia Patel")
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    page = f"/admin/voters/{target}"
    form_post(page, action=page + "/eligibility", data={"action": "approve", "election_id": "1"})
    client.post("/logout")
    login("Amelia Patel", "test-only-registration-pass")
    assert client.get("/voter/elections/1").status_code == 200
    response = post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"}, follow_redirects=True)
    assert b"Vote recorded" in response.data


@pytest.mark.parametrize("path", ["/admin/voters", "/admin/voters/3", "/admin/voters/3/card", "/admin/voters/3/eligibility"])
def test_voter_cannot_use_admin_registry_pages_or_actions(app, client, login, path):
    login()
    method = "post" if path.endswith(("/card", "/eligibility")) else "get"
    assert getattr(client, method)(path, data={"action": "approve", "election_id": "1"}).status_code == 403
    with app.app_context():
        assert db.session.get(VoterElectionApproval, (account("demo-voter2").id, 1)) is None


@pytest.mark.parametrize("path,method", [("/admin/voters", "get"), ("/admin/voters/3", "get"),
                                         ("/admin/voters/3/card", "post"), ("/admin/voters/3/eligibility", "post"),
                                         ("/voter/card", "get"), ("/voter/card", "post")])
def test_registry_pages_require_login(client, path, method):
    response = getattr(client, method)(path)
    assert response.status_code == 302 and response.headers["Location"] == "/login"


@pytest.mark.parametrize("suffix,method", [("", "get"), ("/card", "post"), ("/eligibility", "post")])
def test_admin_registry_workflow_requires_completed_mfa(app, client, suffix, method):
    with client.session_transaction() as session:
        session["user_id"] = voter_id(app, "demo-admin")
        session["mfa_verified"] = False
    response = getattr(client, method)("/admin/voters/3" + suffix)
    assert response.status_code == 302 and response.headers["Location"] == "/login"


@pytest.mark.parametrize("kind", ["register", "voter_link", "admin_link", "admin_approve"])
@pytest.mark.parametrize("token", [None, "forged", "é", "x" * 129])
def test_registry_state_changes_reject_missing_or_invalid_csrf(app, client, login, kind, token):
    if kind == "register":
        path, data = "/register", {**registration_data(), **card_data()}
        client.get(path)
    elif kind == "voter_link":
        login("demo-voter3", "TEST-ONLY-long-voter3-pass")
        path, data = "/voter/card", card_data()
        client.get(path)
    else:
        login("demo-admin", "TEST-ONLY-long-admin-pass")
        target = voter_id(app, "demo-voter3" if kind == "admin_link" else "demo-voter2")
        client.get(f"/admin/voters/{target}")
        path = f"/admin/voters/{target}/" + ("card" if kind == "admin_link" else "eligibility")
        data = card_data() if kind == "admin_link" else {"action": "approve", "election_id": "1"}
    if token is not None:
        data["csrf_token"] = token
    assert client.post(path, data=data).status_code == 403
    with app.app_context():
        assert account("Amelia Patel") is None
        assert account("demo-voter3").registry_link is None
        assert db.session.get(VoterElectionApproval, (account("demo-voter2").id, 1)) is None


def test_csrf_token_from_another_browser_is_rejected(app, client):
    other = app.test_client()
    other.get("/register")
    with other.session_transaction() as session:
        token = session["registry_csrf"]
    client.get("/register")
    assert client.post("/register", data={**registration_data(), **card_data(), "csrf_token": token}).status_code == 403


@pytest.mark.parametrize("action,election_id", [("true", "1"), ("approve", "not-an-id"), ("approve", "99999")])
def test_invalid_admin_review_is_rejected_without_grant(app, client, login, form_post, action, election_id):
    target = voter_id(app)
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    page = f"/admin/voters/{target}"
    response = form_post(page, action=page + "/eligibility", data={"action": action, "election_id": election_id}, follow_redirects=True)
    assert response.status_code == 200
    assert b"Eligibility approved." not in response.data
    with app.app_context():
        assert db.session.get(VoterElectionApproval, (target, 1)) is None


def test_admin_cannot_approve_inactive_elector_through_form(app, login, form_post):
    target = voter_id(app)
    with app.app_context():
        db.session.get(SyntheticElector, "DEMO-ELECTOR-002").active = False
        db.session.commit()
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    page = f"/admin/voters/{target}"
    response = form_post(page, action=page + "/eligibility", data={"action": "approve", "election_id": "1"}, follow_redirects=True)
    assert b"cannot be approved" in response.data
    with app.app_context():
        assert db.session.get(VoterElectionApproval, (target, 1)) is None


@pytest.mark.parametrize("kind", ["register", "voter_link", "admin_link", "admin_approve"])
def test_registry_outage_rolls_back_form_without_exposing_errors(app, client, login, form_post, submit_registration, kind):
    if kind == "voter_link":
        login("demo-voter3", "TEST-ONLY-long-voter3-pass")
    elif kind.startswith("admin"):
        login("demo-admin", "TEST-ONLY-long-admin-pass")
    with app.app_context():
        with db.engines["registry"].begin() as connection:
            connection.exec_driver_sql("DROP TABLE synthetic_elector")
    if kind == "register":
        response = submit_registration(data=registration_data())
    elif kind == "voter_link":
        response = form_post("/voter/card", data=card_data())
    else:
        target = voter_id(app, "demo-voter3" if kind == "admin_link" else "demo-voter2")
        page = f"/admin/voters/{target}"
        response = form_post(page, action=page + ("/card" if kind == "admin_link" else "/eligibility"),
                             data=card_data() if kind == "admin_link" else {"action": "approve", "election_id": "1"})
    assert response.status_code == 503
    assert b"OperationalError" not in response.data and b"Traceback" not in response.data
    with app.app_context():
        assert account("Amelia Patel") is None
        assert account("demo-voter3").registry_link is None
        assert db.session.get(VoterElectionApproval, (account("demo-voter2").id, 1)) is None


def test_card_claim_conflict_rolls_back_registration(app, submit_registration, monkeypatch):
    from evp.auth import routes
    def conflict(*args, **kwargs):
        raise IntegrityError("insert link", {}, Exception("simulated concurrent card claim"))
    monkeypatch.setattr(routes, "link_voter_card", conflict)
    response = submit_registration(data=registration_data())
    assert response.status_code == 200 and b"already linked" in response.data
    with app.app_context():
        assert account("Amelia Patel") is None


def test_registration_commit_failure_rolls_back_link_and_audit(app, submit_registration, monkeypatch):
    def unavailable():
        raise OperationalError("commit", {}, Exception("simulated unavailable database"))
    monkeypatch.setattr(db.session, "commit", unavailable)
    response = submit_registration(data=registration_data())
    assert response.status_code == 503
    with app.app_context():
        assert account("Amelia Patel") is None
        assert db.session.scalar(db.select(db.func.count(VoterRegistryLink.user_id))) == 2
        assert db.session.scalar(db.select(db.func.count(AuditLog.id))) == 0


def test_admin_detail_does_not_accept_admin_as_voter_target(app, client, login):
    target = voter_id(app, "demo-admin")
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    assert client.get(f"/admin/voters/{target}").status_code == 404
    assert client.get("/admin/voters/99999").status_code == 404
