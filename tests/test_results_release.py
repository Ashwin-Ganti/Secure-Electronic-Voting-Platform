import pytest
from evp.models import Election, User
from evp.extensions import db

def test_unreleased_results_block_voter(client, app, login):
    with app.app_context():
        # Get dynamic users and forcefully set passwords to avoid guessing
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        voter = db.session.scalar(db.select(User).where(User.role == "voter").limit(1))
        voter.set_password("TEST-ONLY-release-voter-pass")
        voter_username = voter.username
        
        election = Election(title="Test Unreleased", status="closed", created_by=admin.id)
        db.session.add(election)
        db.session.commit()
        election_id = election.id

    # AC1 & AC2: Unreleased results block public/voter access
    login(voter_username, "TEST-ONLY-release-voter-pass")
    resp = client.get(f"/voter/elections/{election_id}/results")
    assert resp.status_code == 302  # Should redirect away
    assert resp.headers["Location"] == "/voter/"

    # AC4: Unauthorised user (voter) cannot trigger release
    resp = client.post(f"/admin/elections/{election_id}/release")
    assert resp.status_code == 403  # Forbidden access

def test_admin_can_release_results(client, app, login):
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        admin.set_password("TEST-ONLY-release-admin-pass")
        admin_username = admin.username
        
        election = Election(title="Test Release", status="closed", created_by=admin.id)
        db.session.add(election)
        db.session.commit()
        election_id = election.id

    # AC3: Admin explicitly releases results
    login(admin_username, "TEST-ONLY-release-admin-pass")
    resp = client.post(f"/admin/elections/{election_id}/release", follow_redirects=True)
    
    # Guarantee we didn't silently fail and get bounced back to the login page
    assert "/login" not in resp.request.path
    assert resp.status_code == 200
    
    with app.app_context():
        e = db.session.get(Election, election_id)
        assert e.results_released is True

def test_voter_can_view_released_results(client, app, login):
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        voter = db.session.scalar(db.select(User).where(User.role == "voter").limit(1))
        voter.set_password("TEST-ONLY-release-voter-pass")
        voter_username = voter.username
        
        election = Election(title="Test Public Results", status="closed", created_by=admin.id, results_released=True)
        db.session.add(election)
        db.session.commit()
        election_id = election.id

    # Verify Voter can now see results
    login(voter_username, "TEST-ONLY-release-voter-pass")
    resp = client.get(f"/voter/elections/{election_id}/results")
    assert resp.status_code == 200
    assert b"Official Election Results" in resp.data