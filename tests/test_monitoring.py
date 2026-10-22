"""SEC14 tests for the monitoring rules (evp/services/monitoring.py)."""
from datetime import timedelta

import pyotp

from evp.extensions import db
from evp.models import ApprovalRequest, MfaCredential, SecurityAlert, User
from evp.services import monitoring

ADMIN = ("demo-admin", "TEST-ONLY-long-admin-pass")
VOTER = ("demo-voter1", "TEST-ONLY-long-voter1-pass")


def _alerts(app):
    with app.app_context():
        alerts = db.session.scalars(db.select(SecurityAlert).order_by(SecurityAlert.id)).all()
        db.session.expunge_all()
        return alerts


def _fail_login(client, username, times):
    for _ in range(times):
        client.post("/login", data={"username": username, "password": "wrong-password"})


def _wrong_mfa_codes(app, client, login, times):
    """Set up MFA for demo-voter1, then enter the right password and wrong codes."""
    login(*VOTER)
    client.post("/logout")
    with app.app_context():
        user_id = db.session.scalar(db.select(User.id).where(User.username == VOTER[0]))
        secret = db.session.scalar(db.select(MfaCredential.secret).where(MfaCredential.user_id == user_id))
    wrong = str((int(pyotp.TOTP(secret).now()) + 1) % 1_000_000).zfill(6)
    client.post("/login", data={"username": VOTER[0], "password": VOTER[1]})
    for _ in range(times):
        client.post("/mfa", data={"code": wrong})


def test_failed_logins_for_one_username_raise_alert(app, client):
    """AC1 and AC3: a suspicious-login rule creates an alert."""
    _fail_login(client, "demo-voter1", 5)
    [alert] = _alerts(app)
    assert alert.rule == "failed_logins_user" and alert.severity == "medium"
    assert alert.username == "demo-voter1"
    assert "5 failed logins" in alert.message
    assert alert.acknowledged_at is None


def test_four_failed_logins_do_not_raise_alert(app, client):
    """AC4: a few typing mistakes are normal and do not raise an alert."""
    _fail_login(client, "demo-voter1", 4)
    assert _alerts(app) == []


def test_alert_is_not_repeated_within_the_window(app, client):
    _fail_login(client, "demo-voter1", 9)
    assert len(_alerts(app)) == 1


def test_old_failures_outside_the_window_do_not_count(app, client, monkeypatch):
    _fail_login(client, "demo-voter1", 4)
    real_now = monitoring._now
    monkeypatch.setattr(monitoring, "_now", lambda: real_now() + timedelta(minutes=11))
    _fail_login(client, "demo-voter1", 1)
    assert _alerts(app) == []


def test_many_usernames_from_one_ip_raise_alert(app, client):
    """One address trying many different accounts (password spraying)."""
    for number in range(10):
        _fail_login(client, f"guess-user-{number}", 1)
    [alert] = _alerts(app)
    assert alert.rule == "failed_logins_ip" and alert.severity == "high"
    assert alert.source_ip == "127.0.0.1" and alert.username is None


def test_repeated_wrong_mfa_codes_raise_alert(app, client, login):
    _wrong_mfa_codes(app, client, login, 3)
    [alert] = _alerts(app)
    assert alert.rule == "mfa_failures" and alert.severity == "high"
    assert alert.username == "demo-voter1"


def test_two_wrong_mfa_codes_do_not_raise_alert(app, client, login):
    _wrong_mfa_codes(app, client, login, 2)
    assert _alerts(app) == []


def test_repeated_access_denied_raises_alert(app, client, login):
    """AC2: privileged-area probing by a voter is detected."""
    login(*VOTER)
    for _ in range(5):
        assert client.get("/admin/").status_code == 403
    [alert] = _alerts(app)
    assert alert.rule == "access_denied" and alert.username == "demo-voter1"


def test_self_approval_attempt_raises_alert(app, client, login, second_admin):
    """AC2: a privileged-activity anomaly (admin approving their own request)."""
    login(*ADMIN)
    client.post("/admin/elections/1/status", data={"status": "closed"})
    with app.app_context():
        request_id = db.session.scalar(db.select(ApprovalRequest.id).where(ApprovalRequest.state == "pending"))
    client.post(f"/admin/approvals/{request_id}/approve")
    [alert] = _alerts(app)
    assert alert.rule == "self_approval" and alert.severity == "high"
    assert alert.username == "demo-admin"


def test_normal_activity_raises_no_alerts(app, client, login, change_status):
    """AC4: ordinary use, including one wrong password, does not trigger any rule."""
    _fail_login(client, "demo-voter1", 1)
    login(*VOTER)
    client.get("/voter/")
    client.post("/logout")
    change_status(1, "closed")
    client.get("/admin/audit")
    assert _alerts(app) == []
