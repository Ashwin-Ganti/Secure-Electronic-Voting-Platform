"""SEC13 tests for the approval pages and the create-admin command."""
from evp.extensions import db
from evp.models import ApprovalRequest, Election, User

ADMIN = ("demo-admin", "TEST-ONLY-long-admin-pass")


def _status(app, election_id=1):
    with app.app_context():
        return db.session.get(Election, election_id).status


def _pending_id(app):
    with app.app_context():
        return db.session.scalar(db.select(ApprovalRequest.id).where(ApprovalRequest.state == "pending"))


def _request_close(client, login):
    login(*ADMIN)
    return client.post("/admin/elections/1/status", data={"status": "closed"}, follow_redirects=True)


def test_status_form_only_creates_a_request(app, client, login, second_admin):
    """AC1: submitting the status form does not change the election by itself."""
    response = _request_close(client, login)
    assert b"Status change to closed requested" in response.data
    assert b"Pending request by demo-admin" in response.data
    assert b"Request status change" in response.data
    assert _status(app) == "open"
    assert b"Demo: Student Representative" in client.get("/admin/approvals").data


def test_requester_cannot_approve_from_the_page(app, client, login, second_admin):
    """AC2: the requester sees no approve button and a direct POST is refused."""
    _request_close(client, login)
    page = client.get("/admin/approvals").data
    assert b"Waiting for another administrator" in page
    assert b">Approve<" not in page
    response = client.post(f"/admin/approvals/{_pending_id(app)}/approve", follow_redirects=True)
    assert b"You cannot approve your own request" in response.data
    assert _status(app) == "open"


def test_second_admin_approves_from_the_page(app, client, login, second_admin):
    """AC3: a different admin approves and the change is applied."""
    _request_close(client, login)
    request_id = _pending_id(app)
    login(*second_admin)
    assert b">Approve<" in client.get("/admin/approvals").data
    response = client.post(f"/admin/approvals/{request_id}/approve", follow_redirects=True)
    assert b"Election status changed to closed." in response.data
    assert _status(app) == "closed"
    assert b"approved" in client.get("/admin/approvals").data


def test_second_admin_rejects_from_the_page(app, client, login, second_admin):
    _request_close(client, login)
    request_id = _pending_id(app)
    login(*second_admin)
    response = client.post(f"/admin/approvals/{request_id}/reject", follow_redirects=True)
    assert b"Request rejected" in response.data
    assert _status(app) == "open"


def test_requester_cancels_from_the_page(app, client, login, second_admin):
    _request_close(client, login)
    response = client.post(f"/admin/approvals/{_pending_id(app)}/cancel", follow_redirects=True)
    assert b"Request cancelled." in response.data
    assert _pending_id(app) is None and _status(app) == "open"


def test_unknown_action_and_request_return_404(app, client, login, second_admin):
    _request_close(client, login)
    assert client.post(f"/admin/approvals/{_pending_id(app)}/delete").status_code == 404
    assert client.post("/admin/approvals/9999/approve").status_code == 404


def test_voter_cannot_see_or_decide_approvals(app, client, login, second_admin):
    _request_close(client, login)
    request_id = _pending_id(app)
    login()
    assert client.get("/admin/approvals").status_code == 403
    assert client.post(f"/admin/approvals/{request_id}/approve").status_code == 403
    assert _status(app) == "open"


def test_dashboard_shows_pending_count(client, login, second_admin):
    _request_close(client, login)
    page = client.get("/admin/").data
    assert b'href="/admin/approvals"' in page
    assert b'text-bg-warning">1<' in page


def test_create_admin_command(app):
    runner = app.test_cli_runner()
    result = runner.invoke(args=["create-admin", "demo-admin2"], input="TEST-ONLY-long-admin2-pass\nTEST-ONLY-long-admin2-pass\n")
    assert result.exit_code == 0 and "Administrator demo-admin2 created" in result.output
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == "demo-admin2"))
        assert user.role == "admin" and user.check_password("TEST-ONLY-long-admin2-pass")
    # The new admin must use MFA like every other admin (SEC03).
    response = app.test_client().post("/login", data={"username": "demo-admin2", "password": "TEST-ONLY-long-admin2-pass"})
    assert response.headers["Location"] == "/mfa"


def test_create_admin_rejects_bad_input(app):
    runner = app.test_cli_runner()
    result = runner.invoke(args=["create-admin", "demo-voter1"], input="long-enough-pass\nlong-enough-pass\n")
    assert result.exit_code == 1 and "already exists" in result.output
    result = runner.invoke(args=["create-admin", "new-admin"], input="short\nshort\n")
    assert result.exit_code == 1 and "15–128 characters" in result.output
    with app.app_context():
        assert db.session.scalar(db.select(User).where(User.username == "new-admin")) is None
