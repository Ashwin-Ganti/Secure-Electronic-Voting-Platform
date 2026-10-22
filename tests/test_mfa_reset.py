"""SEC03 tests for the mfa-reset command (lost phone or fresh demo)."""
import pyotp

from evp.extensions import db
from evp.models import AuditLog, MfaCredential, User


def _admin_secret(app):
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.username == "demo-admin"))
        credential = db.session.scalar(db.select(MfaCredential).where(MfaCredential.user_id == admin.id))
        return credential.secret if credential else None


def test_reset_removes_mfa_and_forces_new_setup(app, client, login):
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    client.post("/logout")
    old_secret = _admin_secret(app)
    result = app.test_cli_runner().invoke(args=["mfa-reset", "demo-admin", "--yes"])
    assert result.exit_code == 0 and "MFA removed for demo-admin" in result.output
    assert _admin_secret(app) is None
    response = client.post("/login", data={"username": "demo-admin", "password": "TEST-ONLY-long-admin-pass"},
                           follow_redirects=True)
    assert response.request.path == "/mfa/setup"
    new_secret = _admin_secret(app)
    assert new_secret != old_secret
    # The old authenticator entry no longer works.
    assert b"Incorrect or expired code" in client.post(
        "/mfa/setup", data={"code": pyotp.TOTP(old_secret).now()}, follow_redirects=True).data


def test_reset_is_audited(app, login):
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    app.test_cli_runner().invoke(args=["mfa-reset", "demo-admin", "--yes"])
    with app.app_context():
        entry = db.session.scalar(db.select(AuditLog).where(AuditLog.action == "mfa.reset"))
        assert entry.target_type == "user" and entry.actor_id is None
        assert '"source": "cli"' in entry.details


def test_reset_asks_for_confirmation(app, login):
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    result = app.test_cli_runner().invoke(args=["mfa-reset", "demo-admin"], input="n\n")
    assert result.exit_code != 0
    assert _admin_secret(app) is not None


def test_reset_unknown_user_or_no_mfa(app):
    runner = app.test_cli_runner()
    result = runner.invoke(args=["mfa-reset", "nobody", "--yes"])
    assert result.exit_code == 1 and "No user called nobody" in result.output
    result = runner.invoke(args=["mfa-reset", "demo-voter1", "--yes"])
    assert result.exit_code == 0 and "does not have MFA set up" in result.output
