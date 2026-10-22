from tests.ballot_helpers import post_ballot
"""SEC12 tests: security events from the app are written to the audit log."""
import json

import pytest

from evp.extensions import db
from evp.models import AuditLog, Ballot, BallotPreference, Election, Vote, VotePreference
from evp.services import audit

ADMIN = ("demo-admin", "TEST-ONLY-long-admin-pass")


def _entries(app, action=None):
    with app.app_context():
        query = db.select(AuditLog).order_by(AuditLog.sequence)
        if action:
            query = query.where(AuditLog.action == action)
        entries = db.session.scalars(query).all()
        db.session.expunge_all()
        return entries


def _all_audit_text(app):
    # Every stored column of every audit row, as one string.
    with app.app_context():
        rows = db.session.execute(db.text("SELECT * FROM audit_log")).all()
    return " ".join(str(value) for row in rows for value in row)


def test_successful_login_is_logged(app, login):
    login(*ADMIN)
    [entry] = _entries(app, "auth.login")
    assert entry.outcome == "success"
    assert entry.actor_username == "demo-admin" and entry.actor_role == "admin"
    assert entry.source_ip == "127.0.0.1"


def test_failed_login_is_logged_without_password(app, login):
    login("demo-voter1", "wrong-password-123")
    login("no-such-user", "another-guess-456")
    entries = _entries(app, "auth.login")
    assert [e.outcome for e in entries] == ["failure", "failure"]
    assert all(e.actor_id is None for e in entries)
    assert [json.loads(e.details)["username"] for e in entries] == ["demo-voter1", "no-such-user"]
    text = _all_audit_text(app)
    assert "wrong-password-123" not in text and "another-guess-456" not in text


def test_logout_is_logged(app, client, login):
    login()
    client.post("/logout")
    [entry] = _entries(app, "auth.logout")
    assert entry.actor_username == "demo-voter1"


def test_registration_is_logged_without_password(app, client, submit_registration):
    submit_registration(data={"username": "Amelia Patel", "password": "TEST-ONLY-secret-pass-789",
                                   "confirm_password": "TEST-ONLY-secret-pass-789"})
    [entry] = _entries(app, "auth.register")
    assert entry.actor_username == "Amelia Patel" and entry.target_type == "user"
    assert "TEST-ONLY-secret-pass-789" not in _all_audit_text(app)


@pytest.mark.parametrize("account,path", [
    (("demo-voter1", "TEST-ONLY-long-voter1-pass"), "/admin/"),
    (("demo-voter1", "TEST-ONLY-long-voter1-pass"), "/admin/elections/1/results"),
    (ADMIN, "/voter/"),
])
def test_access_denied_is_logged(app, client, login, account, path):
    login(*account)
    assert client.get(path).status_code == 403
    [entry] = _entries(app, "access.denied")
    assert entry.outcome == "denied"
    assert entry.actor_username == account[0]
    assert json.loads(entry.details)["path"] == path


def test_voter_posting_admin_action_is_denied_and_logged(app, client, login):
    """A voter sending the admin status form directly is blocked and recorded."""
    login()
    assert client.post("/admin/elections/1/status", data={"status": "closed"}).status_code == 403
    with app.app_context():
        assert db.session.get(Election, 1).status == "open"
    [entry] = _entries(app, "access.denied")
    assert entry.actor_username == "demo-voter1"


def test_admin_actions_are_logged(app, client, login, change_status):
    """AC1 and AC2: privileged actions create entries with actor, action, time and outcome."""
    login(*ADMIN)
    client.post("/admin/elections/new", data={"title": "Audit test", "description": ""})
    with app.app_context():
        election_id = db.session.scalar(db.select(Election.id).where(Election.title == "Audit test"))
    base = f"/admin/elections/{election_id}"
    client.post(base + "/candidates/new", data={"name": "Dana Demo", "description": ""})
    change_status(election_id, "open")  # requested by demo-admin, approved by demo-admin2
    client.get(base + "/results")

    actions = [(e.action, e.actor_username) for e in _entries(app) if not e.action.startswith("auth.")]
    assert actions == [("election.create", "demo-admin"), ("candidate.create", "demo-admin"),
                       ("approval.request", "demo-admin"), ("election.status_change", "demo-admin2"),
                       ("election.results_view", "demo-admin2")]
    for entry in _entries(app):
        assert entry.actor_username in ("demo-admin", "demo-admin2")
        assert entry.outcome == "success"
        assert entry.created_at
    [change] = _entries(app, "election.status_change")
    assert change.target_id == election_id
    details = json.loads(change.details)
    assert (details["from"], details["to"]) == ("draft", "open")
    assert (details["requested_by"], details["approved_by"]) == ("demo-admin", "demo-admin2")
    with app.app_context():
        assert audit.verify_chain().ok


def test_rejected_status_changes_are_logged_as_failures(app, client, login):
    login(*ADMIN)
    client.post("/admin/elections/1/status", data={"status": "invalid"})
    client.post("/admin/elections/new", data={"title": "Empty"})
    with app.app_context():
        empty_id = db.session.scalar(db.select(Election.id).where(Election.title == "Empty"))
    client.post(f"/admin/elections/{empty_id}/status", data={"status": "open"})
    failures = [e for e in _entries(app, "election.status_change") if e.outcome == "failure"]
    assert [json.loads(e.details)["reason"] for e in failures] == ["invalid status", "no candidates"]


def test_voting_writes_no_ballot_choice_to_the_audit_log(app, client, login, grant_eligibility):
    """AC3: casting votes adds nothing that reveals what anyone voted for."""
    login()
    post_ballot(client, "/voter/elections/1", data={"rank_1": "2", "rank_2": "1", "rank_3": "3"})
    # SEC-01 — Preserve SEC12's two-vote scenario using trusted test provisioning.
    grant_eligibility("demo-voter2")
    login("demo-voter2", "TEST-ONLY-long-voter2-pass")
    post_ballot(client, "/voter/elections/1", data={"rank_1": "3", "rank_2": "2", "rank_3": "1"})
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Ballot.id))) == 2
        assert db.session.scalar(db.select(db.func.count()).select_from(BallotPreference)) == 6
    actions = {e.action for e in _entries(app)}
    # SEC-01 — Trusted provisioning now records the admin's eligibility review;
    # casting the ballots still adds no entry disclosing either selection.
    assert actions == {"auth.password", "auth.mfa_enrol", "auth.login", "registry.approve"}
    text = _all_audit_text(app)
    for name in ("Alex Example", "Blair Example", "Casey Example"):
        assert name not in text
    assert "candidate" not in text


def test_action_is_not_saved_if_audit_entry_fails(app, client, login, monkeypatch):
    """The election and its audit entry are committed together, or not at all."""
    login(*ADMIN)

    def broken_record(*args, **kwargs):
        raise audit.AuditLogError("simulated audit failure")

    monkeypatch.setattr(audit, "record", broken_record)
    with pytest.raises(audit.AuditLogError):
        client.post("/admin/elections/new", data={"title": "Should not exist"})
    with app.app_context():
        db.session.rollback()
        assert db.session.scalar(db.select(Election).where(Election.title == "Should not exist")) is None
