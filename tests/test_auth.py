import pytest

from evp import create_app


def test_app_creates_and_login_loads(app, client):
    assert app.testing
    assert client.get("/").status_code == 302
    assert b"Log in" in client.get("/login").data


@pytest.mark.parametrize("username,password,dashboard", [
    ("demo-voter1", "TEST-ONLY-long-voter1-pass", b"Voter dashboard"),
    ("demo-admin", "TEST-ONLY-long-admin-pass", b"Admin dashboard"),
])
def test_demo_login(login, username, password, dashboard):
    response = login(username, password)
    assert response.status_code == 200
    assert dashboard in response.data


def test_invalid_login(client, login):
    assert b"Invalid username or password" in login(password="wrong").data
    with client.session_transaction() as session:
        assert "user_id" not in session


def test_logout(client, login):
    login()
    response = client.post("/logout", follow_redirects=True)
    assert b"Log in" in response.data
    assert client.get("/voter/").status_code == 302


def test_role_navigation(client, login):
    assert client.get("/admin/").status_code == 302
    login()
    assert client.get("/admin/").status_code == 403
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    assert client.get("/voter/").status_code == 403


def test_missing_secret_has_setup_message(monkeypatch):
    from evp.config import Config
    monkeypatch.setattr(Config, "SECRET_KEY", None)
    with pytest.raises(RuntimeError, match="Set SECRET_KEY"):
        create_app()
