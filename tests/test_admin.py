from evp.extensions import db
from evp.models import Candidate, Election


def test_admin_full_workflow(app, client, login, change_status):
    assert b"Admin dashboard" in login("demo-admin", "TEST-ONLY-long-admin-pass").data
    assert client.get("/admin/elections/new").status_code == 200
    response = client.post("/admin/elections/new", data={"title": "Class election", "description": "Choose a rep"}, follow_redirects=True)
    assert b"Election created" in response.data
    with app.app_context():
        election = db.session.scalar(db.select(Election).where(Election.title == "Class election"))
        election_id = election.id
        assert election.status == "draft"
        assert election.creator.username == "demo-admin"
    base = f"/admin/elections/{election_id}"
    assert client.get(base + "/candidates/new").status_code == 200
    response = client.post(base + "/candidates/new", data={"name": "Dana Demo", "description": "Example"}, follow_redirects=True)
    assert b"Candidate added" in response.data
    for status in ("open", "closed", "draft", "open"):
        # SEC13: status changes are requested by one admin and approved by another.
        response = change_status(election_id, status)
        assert f"Election status changed to {status}".encode() in response.data
        with app.app_context():
            assert db.session.get(Election, election_id).status == status
    response = client.get(base + "/results")
    assert response.status_code == 200
    assert b"Dana Demo" in response.data
    assert b"Total votes recorded: <strong>0</strong>" in response.data
    with app.app_context():
        assert db.session.scalar(db.select(Candidate).where(Candidate.election_id == election_id)).name == "Dana Demo"


def test_empty_forms_and_invalid_status(app, client, login):
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    assert b"Enter an election title" in client.post("/admin/elections/new", data={"title": " "}).data
    assert b"Enter a candidate name" in client.post("/admin/elections/1/candidates/new", data={"name": ""}).data
    assert b"Choose a valid election status" in client.post("/admin/elections/1/status", data={"status": "invalid"}, follow_redirects=True).data
    with app.app_context():
        assert db.session.get(Election, 1).status == "open"


def test_cannot_open_empty_election(app, client, login):
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    client.post("/admin/elections/new", data={"title": "Empty election"})
    with app.app_context():
        election_id = db.session.scalar(db.select(Election).where(Election.title == "Empty election")).id
    response = client.post(f"/admin/elections/{election_id}/status", data={"status": "open"}, follow_redirects=True)
    assert b"Add at least one candidate" in response.data
