import pytest

from evp import create_app
from evp.cli import seed_demo_data
from evp.extensions import db


@pytest.fixture
def app(tmp_path):
    app = create_app({"TESTING": True, "SECRET_KEY": "test-only-secret",
                      "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.sqlite'}"})
    with app.app_context():
        db.create_all()
        seed_demo_data()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def login(client):
    def do_login(username="demo-voter1", password="DEMO-ONLY-voter1"):
        return client.post("/login", data={"username": username, "password": password}, follow_redirects=True)
    return do_login
