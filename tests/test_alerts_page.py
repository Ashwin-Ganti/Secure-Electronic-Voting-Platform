"""SEC14 tests for the admin Security alerts page."""
from evp.extensions import db
from evp.models import AuditLog, SecurityAlert

ADMIN = ("demo-admin", "TEST-ONLY-long-admin-pass")
VOTER = ("demo-voter1", "TEST-ONLY-long-voter1-pass")


def _raise_failed_login_alert(client):
    for _ in range(5):
        client.post("/login", data={"username": "demo-voter2", "password": "wrong-password"})


def _alert(app):
    with app.app_context():
        alert = db.session.scalar(db.select(SecurityAlert))
        db.session.expunge_all()
        return alert


def test_admin_sees_open_alert_and_dashboard_badge(app, client, login):
    """AC3: a triggered rule is visible to administrators for investigation."""
    _raise_failed_login_alert(client)
    login(*ADMIN)
    dashboard = client.get("/admin/").data
    assert b'href="/admin/alerts"' in dashboard
    assert b'text-bg-danger">1<' in dashboard
    page = client.get("/admin/alerts").data
    assert b"failed_logins_user" in page
    assert b"5 failed logins for username &#39;demo-voter2&#39;" in page
    assert b">Acknowledge<" in page


def test_no_alerts_message(client, login):
    login(*ADMIN)
    assert b"No open alerts." in client.get("/admin/alerts").data
    assert b"text-bg-danger" not in client.get("/admin/").data


def test_acknowledge_records_who_and_when(app, client, login):
    _raise_failed_login_alert(client)
    login(*ADMIN)
    alert_id = _alert(app).id
    response = client.post(f"/admin/alerts/{alert_id}/acknowledge", follow_redirects=True)
    assert b"Alert acknowledged." in response.data
    assert b"No open alerts." in response.data
    alert = _alert(app)
    assert alert.acknowledged_at is not None
    with app.app_context():
        entry = db.session.scalar(db.select(AuditLog).where(AuditLog.action == "alert.acknowledge"))
        assert entry.actor_username == "demo-admin" and entry.target_id == alert_id
    again = client.post(f"/admin/alerts/{alert_id}/acknowledge", follow_redirects=True)
    assert b"already acknowledged" in again.data


def test_voter_cannot_see_or_acknowledge_alerts(app, client, login):
    _raise_failed_login_alert(client)
    alert_id = _alert(app).id
    login(*VOTER)
    assert client.get("/admin/alerts").status_code == 403
    assert client.post(f"/admin/alerts/{alert_id}/acknowledge").status_code == 403
    assert _alert(app).acknowledged_at is None


def test_unknown_alert_returns_404(client, login):
    login(*ADMIN)
    assert client.post("/admin/alerts/9999/acknowledge").status_code == 404
