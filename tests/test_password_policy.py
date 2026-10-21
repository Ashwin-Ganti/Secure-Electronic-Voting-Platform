"""SEC-01 extension: policy enforcement and required credential replacement."""

import pytest
from sqlalchemy.exc import OperationalError
from werkzeug.security import generate_password_hash

from evp.extensions import db
from evp.models import AuditLog, PasswordPolicyAssessment, User, Vote
from evp.services import audit, passwords

STRONG = "silver orchids drift beside quiet rivers"
CURRENT = "TEST-ONLY-long-voter1-pass"


def account(username="demo-voter1"):
    return db.session.scalar(db.select(User).where(User.username == username))


def set_existing_password(app, password, username="demo-voter1"):
    with app.app_context():
        user = account(username)
        user.set_password(password)
        db.session.commit()


def update(form_post, current=CURRENT, new=STRONG, confirmation=None, **extra):
    return form_post("/password", data={"current_password": current, "new_password": new,
                     "confirm_password": new if confirmation is None else confirmation,
                     **extra})


@pytest.mark.parametrize("value", ["a short pass", "x" * 14, "x" * 129, " " * 15,
                                    "passwordpassword", "PASSWORDPASSWORD", "123456789012345",
                                    "DEMO-ONLY-admin", "DEMO-ONLY-voter1",
                                    "electronic voting platform", "verylongaccountname123!"])
def test_rejects_short_common_expected_or_public_demo_passwords(value):
    assert passwords.password_errors(value, "verylongaccountname")


@pytest.mark.parametrize("value", [STRONG, "orbit drift glow", "a" * 128,
                                    " calme rivière nuage " * 2, "水星の静かな図書館に朝の光が差し込む"])
def test_accepts_long_passphrases_without_composition_rules(value):
    assert passwords.password_errors(value, "someone") == []


def test_bundled_blocklist_is_loaded_offline_and_cached():
    first = passwords.common_passwords()
    assert len(first) >= 19000
    assert "password" in first
    assert passwords.common_passwords() is first


def test_weak_existing_voter_is_sent_to_required_update(app, client):
    set_existing_password(app, "oldweak")
    response = client.post("/login", data={"username": "demo-voter1", "password": "oldweak"}, follow_redirects=True)
    assert response.status_code == 200 and response.request.path == "/password"
    assert b"Update password" in response.data and b"before continuing" in response.data
    with app.app_context():
        assessment = db.session.get(PasswordPolicyAssessment, account().id)
        assert assessment is not None and not assessment.compliant
        assert assessment.credential_digest == passwords.credential_digest(account())
        assert "oldweak" not in assessment.credential_digest


@pytest.mark.parametrize("path,method", [("/", "get"), ("/voter/", "get"), ("/voter/card", "get"),
                                         ("/voter/card", "post"), ("/voter/elections/1", "get"),
                                         ("/voter/elections/1", "post"), ("/register", "post"),
                                         ("/admin/voters/3/eligibility", "post")])
def test_weak_session_cannot_bypass_update_with_direct_requests(app, client, path, method):
    set_existing_password(app, "oldweak")
    client.post("/login", data={"username": "demo-voter1", "password": "oldweak"})
    response = getattr(client, method)(path, data={"candidate_id": "1", "password_compliant": "true"})
    assert response.status_code == 302 and response.headers["Location"] == "/password"
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 0


def test_weak_admin_must_complete_mfa_before_updating_password(app, client, login):
    set_existing_password(app, "oldweak", "demo-admin")
    response = client.post("/login", data={"username": "demo-admin", "password": "oldweak"})
    assert response.headers["Location"] == "/mfa"
    assert client.get("/password").headers["Location"] == "/login"
    response = login("demo-admin", "oldweak")
    assert response.request.path == "/password"
    with client.session_transaction() as session:
        assert session["mfa_verified"] is True
    assert client.get("/admin/").headers["Location"] == "/password"


def test_admin_password_update_requires_mfa_again_on_next_login(app, client, login, form_post):
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    assert update(form_post, current="TEST-ONLY-long-admin-pass").headers["Location"] == "/login"
    response = client.post("/login", data={"username": "demo-admin", "password": STRONG})
    assert response.headers["Location"] == "/mfa"
    assert client.get("/admin/").headers["Location"] == "/login"


def test_compliant_login_continues_without_forced_change(app, client, login):
    assert login().request.path == "/voter/"
    with app.app_context():
        assert not passwords.needs_password_change(account())
    response = client.get("/password")
    assert b"before continuing" not in response.data


def test_wrong_credentials_do_not_assess_or_update_existing_password(app, client):
    response = client.post("/login", data={"username": "demo-voter1", "password": "wrong"})
    assert b"Invalid username or password" in response.data
    with app.app_context():
        assert db.session.get(PasswordPolicyAssessment, account().id) is None
        assert account().check_password(CURRENT)


def test_forced_change_saves_hash_and_allows_relogin(app, client, form_post):
    set_existing_password(app, "oldweak")
    client.post("/login", data={"username": "demo-voter1", "password": "oldweak"})
    response = update(form_post, current="oldweak")
    assert response.headers["Location"] == "/login"
    with client.session_transaction() as session:
        assert "user_id" not in session
    with app.app_context():
        assert account().check_password(STRONG)
        assert not account().check_password("oldweak")
        assert account().password_hash.startswith("scrypt:")
        assert not passwords.needs_password_change(account())
        assert audit.verify_chain().ok
        entries = db.session.execute(db.text("SELECT * FROM audit_log")).all()
        text = str(entries)
        assert STRONG not in text and "oldweak" not in text and "scrypt:" not in text
        events = db.session.scalars(db.select(AuditLog).where(AuditLog.action == "auth.password_change")).all()
        assert len(events) == 1 and events[0].actor_id == account().id
    assert b"Invalid username or password" in client.post("/login", data={"username": "demo-voter1", "password": "oldweak"}).data
    assert client.post("/login", data={"username": "demo-voter1", "password": STRONG}).headers["Location"] == "/voter/"


@pytest.mark.parametrize("current,new,confirmation,message", [
    ("incorrect-current", STRONG, STRONG, b"current password is incorrect"),
    (CURRENT, "short", "short", b"15"),
    (CURRENT, "passwordpassword", "passwordpassword", b"less common"),
    (CURRENT, STRONG, "different", b"do not match"),
    (CURRENT, CURRENT, CURRENT, b"different from your current"),
    (CURRENT, "x" * 129, "x" * 129, b"128"),
])
def test_invalid_update_preserves_old_credential(app, client, login, form_post, current, new, confirmation, message):
    login()
    response = update(form_post, current, new, confirmation)
    assert response.status_code == 200 and message in response.data
    assert b'value="incorrect-current"' not in response.data
    assert STRONG.encode() not in response.data
    with app.app_context():
        assert account().check_password(CURRENT)
        assert db.session.scalar(db.select(db.func.count(AuditLog.id)).where(AuditLog.action == "auth.password_change")) == 0


@pytest.mark.parametrize("token", [None, "forged", "é", "x" * 129])
def test_password_update_requires_csrf(app, client, login, token):
    login()
    client.get("/password")
    data = {"current_password": CURRENT, "new_password": STRONG, "confirm_password": STRONG}
    if token is not None:
        data["csrf_token"] = token
    assert client.post("/password", data=data).status_code == 403
    with app.app_context():
        assert account().check_password(CURRENT)


def test_submitted_user_id_cannot_change_another_account(app, login, form_post):
    login()
    with app.app_context():
        other_id = account("demo-voter2").id
    assert update(form_post, user_id=str(other_id)).status_code == 302
    with app.app_context():
        assert account().check_password(STRONG)
        assert account("demo-voter2").check_password("TEST-ONLY-long-voter2-pass")


def test_old_browser_session_is_invalidated_after_password_change(app, client, login, form_post):
    login()
    second = app.test_client()
    second.post("/login", data={"username": "demo-voter1", "password": CURRENT})
    assert second.get("/voter/").status_code == 200
    update(form_post)
    assert second.get("/voter/").headers["Location"] == "/login"
    assert second.post("/voter/elections/1", data={"candidate_id": "1"}).headers["Location"] == "/login"


def test_pre_policy_session_must_reauthenticate(app, client):
    with app.app_context():
        user_id = account().id
    with client.session_transaction() as session:
        session["user_id"] = user_id
    assert client.get("/voter/").headers["Location"] == "/login"


def test_new_policy_version_cannot_be_bypassed_by_session_flags(app, client, login, monkeypatch):
    login()
    monkeypatch.setattr(passwords, "POLICY_VERSION", passwords.POLICY_VERSION + 1)
    with client.session_transaction() as session:
        session["password_compliant"] = True
    assert client.get("/voter/").headers["Location"] == "/password"


def test_old_session_cannot_reuse_assessment_after_password_replaced(app, client, login):
    login()
    set_existing_password(app, "newweak")
    assert client.get("/voter/").headers["Location"] == "/login"
    response = client.post("/login", data={"username": "demo-voter1", "password": "newweak"})
    assert response.headers["Location"] == "/password"


def test_weak_user_can_log_out_without_changing_password(app, client):
    set_existing_password(app, "oldweak")
    client.post("/login", data={"username": "demo-voter1", "password": "oldweak"})
    assert client.post("/logout").headers["Location"] == "/login"
    assert client.get("/voter/").headers["Location"] == "/login"


@pytest.mark.parametrize("value", ["short", "x" * 14, "x" * 129, "passwordpassword", "DEMO-ONLY-voter1"])
def test_registration_rejects_noncompliant_password_before_creating_user(app, submit_registration, value):
    response = submit_registration(data={"username": "policy-new-user", "password": value, "confirm_password": value})
    assert response.status_code == 200
    with app.app_context():
        assert account("policy-new-user") is None


def test_registration_records_compliance_and_accepts_unicode_passphrase(app, client, submit_registration):
    value = "静かな図書館の中で新しい物語を読む"
    assert submit_registration(data={"username": "unicode-voter", "password": value, "confirm_password": value}).status_code == 302
    with app.app_context():
        assert not passwords.needs_password_change(account("unicode-voter"))
    assert client.post("/login", data={"username": "unicode-voter", "password": value}).headers["Location"] == "/voter/"


def test_unicode_normalization_and_legacy_hash_compatibility(app):
    composed = "calm café meadows under moonlight"
    decomposed = composed.replace("é", "e\u0301")
    with app.app_context():
        user = account()
        user.set_password(composed)
        assert user.check_password(decomposed)
        user.password_hash = generate_password_hash(decomposed)
        assert user.check_password(decomposed)


def test_password_change_failure_rolls_back_hash_and_assessment(app, client, login, form_post, monkeypatch):
    login()
    def unavailable():
        raise OperationalError("commit", {}, Exception("simulated commit failure"))
    monkeypatch.setattr(db.session, "commit", unavailable)
    assert update(form_post).status_code == 503
    with app.app_context():
        assert account().check_password(CURRENT)
        assert not passwords.needs_password_change(account())
        assert db.session.scalar(db.select(db.func.count(AuditLog.id)).where(AuditLog.action == "auth.password_change")) == 0


@pytest.mark.parametrize("key", ["current_password", "new_password"])
def test_new_password_fields_cannot_enter_audit_details(app, key):
    with app.app_context():
        with pytest.raises(audit.AuditLogError):
            audit.record("auth.password_change", details={key: "must-not-log"})
