import pytest
from evp.models import Election, User
from evp.extensions import db

def test_controlled_result_release(client, app, login):
    #1. Setup: Create a closed election that is NOT released
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        election = Election(title="Test Release Election", status="closed", created_by=admin.id)
        db.session.add(election)
        db.session.commit()
        election_id = election.id

    #2. AC1 & AC2: Unreleased results block public/voter access
    login("demo-voter1", "DEMO-ONLY-voter1")
    resp = client.get(f"/voter/elections/{election_id}/results")
    assert resp.status_code == 302  # Should redirect away
    
    #3. AC4: Unauthorised user (voter) cannot trigger release
    resp = client.post(f"/admin/elections/{election_id}/release")
    assert resp.status_code == 403  # Forbidden access
    
    #Clear session to login as admin
    client.cookie_jar.clear()
    
    #4. AC3: Admin explicitly releases results
    login("demo-admin1", "DEMO-ONLY-admin1")
    resp = client.post(f"/admin/elections/{election_id}/release", follow_redirects=True)
    assert resp.status_code == 200
    
    with app.app_context():
        e = db.session.get(Election, election_id)
        assert e.results_released is True
        
    #5. Verify Voter can now see results
    client.cookie_jar.clear()
    login("demo-voter1", "DEMO-ONLY-voter1")
    resp = client.get(f"/voter/elections/{election_id}/results")
    assert resp.status_code == 200
    assert b"Official Election Results" in resp.data