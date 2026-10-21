"""SEC12 tests for the admin audit log page and the audit-verify command."""
from evp.extensions import db
from evp.models import AuditLog

ADMIN = ("demo-admin", "TEST-ONLY-long-admin-pass")


def _tamper(app, statement):
    # Acts like an attacker editing the database file directly.
    with app.app_context():
        db.session.execute(db.text("DROP TRIGGER IF EXISTS audit_log_no_update"))
        db.session.execute(db.text("DROP TRIGGER IF EXISTS audit_log_no_delete"))
        db.session.execute(db.text(statement))
        db.session.commit()


def test_admin_sees_verified_audit_log(client, login):
    login("demo-voter1", "wrong")
    login(*ADMIN)
    client.post("/admin/elections/1/status", data={"status": "closed"})
    response = client.get("/admin/audit")
    assert response.status_code == 200
    assert b"Chain verified." in response.data
    assert b"election.status_change" in response.data
    assert b"from=open, to=closed" in response.data
    assert b"username=demo-voter1" in response.data
    assert b"Integrity check failed" not in response.data


def test_dashboard_links_to_audit_log(client, login):
    login(*ADMIN)
    assert b'href="/admin/audit"' in client.get("/admin/").data


def test_viewing_the_audit_log_is_itself_logged(app, client, login):
    login(*ADMIN)
    client.get("/admin/audit")
    with app.app_context():
        entry = db.session.scalar(db.select(AuditLog).where(AuditLog.action == "audit.view"))
        assert entry.actor_username == "demo-admin"


def test_voter_cannot_view_audit_log(client, login):
    login()
    assert client.get("/admin/audit").status_code == 403


def test_logged_out_user_is_sent_to_login(client):
    response = client.get("/admin/audit")
    assert response.status_code == 302
    assert response.headers["Location"] == "/login"


def test_page_shows_tampering(app, client, login):
    """AC4: a modified entry is reported on the admin page."""
    login(*ADMIN)
    client.post("/admin/elections/1/status", data={"status": "closed"})
    _tamper(app, "UPDATE audit_log SET details = '{\"from\":\"open\",\"to\":\"draft\"}' "
                 "WHERE action = 'election.status_change'")
    response = client.get("/admin/audit")
    assert b"Integrity check failed." in response.data
    assert b"data does not match its hash" in response.data


def test_page_shows_deleted_entries(app, client, login):
    """AC4: removing entries is reported on the admin page."""
    login(*ADMIN)
    client.post("/admin/elections/1/status", data={"status": "closed"})
    _tamper(app, "DELETE FROM audit_log WHERE action = 'election.status_change'")
    response = client.get("/admin/audit")
    assert b"Integrity check failed." in response.data
    assert b"recent entries were removed" in response.data


def test_audit_verify_command_passes_on_clean_log(app, login):
    login(*ADMIN)
    result = app.test_cli_runner().invoke(args=["audit-verify"])
    assert result.exit_code == 0
    # auth.password, auth.mfa_enrol and auth.login from the admin login (SEC03).
    assert "Audit log OK: 3 entries verified." in result.output


def test_audit_verify_command_fails_on_tampered_log(app, login):
    login(*ADMIN)
    login("demo-voter1", "wrong")
    _tamper(app, "UPDATE audit_log SET outcome = 'success' WHERE outcome = 'failure'")
    result = app.test_cli_runner().invoke(args=["audit-verify"])
    assert result.exit_code == 1
    assert "Audit log FAILED" in result.output
    assert "Entry #4: data does not match its hash" in result.output
