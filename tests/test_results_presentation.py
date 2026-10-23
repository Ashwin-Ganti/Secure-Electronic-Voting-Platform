import pytest
from unittest.mock import patch
from evp.models import Election, User, Candidate
from evp.extensions import db


def test_results_page_renders_official_badge_and_metadata(client, app, login):
    """FEA-004: Published results page displays official certified badge, metadata cards, and print action."""
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        voter = db.session.scalar(db.select(User).where(User.role == "voter").limit(1))
        voter.set_password("TEST-ONLY-presentation-pass")
        voter_username = voter.username

        election = Election(title="FEA004 Metadata Election", status="closed", created_by=admin.id, results_released=True)
        db.session.add(election)
        db.session.commit()
        election_id = election.id

    login(voter_username, "TEST-ONLY-presentation-pass")
    resp = client.get(f"/voter/elections/{election_id}/results")
    assert resp.status_code == 200
    assert b"Official Election Results" in resp.data
    assert b"Certified &amp; Published" in resp.data
    assert b"Total Valid Ballots" in resp.data
    assert b"Instant-Runoff" in resp.data
    assert b"Print Official Results" in resp.data


def test_results_page_renders_winner_hero_card_and_progress_bars(client, app, login):
    """FEA-004: Winner hero card and dynamic progress bars render with candidate vote shares."""
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        voter = db.session.scalar(db.select(User).where(User.role == "voter").limit(1))
        voter.set_password("TEST-ONLY-presentation-pass")
        voter_username = voter.username

        election = Election(title="FEA004 Winner Election", status="closed", created_by=admin.id, results_released=True)
        db.session.add(election)
        db.session.flush()

        cand1 = Candidate(name="Alice Walker", election_id=election.id, display_order=1)
        cand2 = Candidate(name="Bob Martin", election_id=election.id, display_order=2)
        db.session.add_all([cand1, cand2])
        db.session.commit()
        election_id = election.id
        c1_id, c2_id = cand1.id, cand2.id

    mock_result = {
        "rounds": [
            {
                "counts": {c1_id: 12, c2_id: 8},
                "eliminated": c2_id,
                "tie_break": None,
            }
        ],
        "winner": c1_id,
        "tied": [],
        "total": 20,
    }

    login(voter_username, "TEST-ONLY-presentation-pass")
    with patch("evp.services.voting.election_result", return_value=mock_result), \
         patch("evp.voter.routes.get_election_tally", return_value=([(cand1, 12), (cand2, 8)], 20)):
        resp = client.get(f"/voter/elections/{election_id}/results")
        assert resp.status_code == 200
        assert b"Official Winner Declared" in resp.data
        assert b"Alice Walker" in resp.data
        assert b"progress-bar" in resp.data
        assert b"60.0%" in resp.data
        assert b"40.0%" in resp.data
        assert b"Eliminated:" in resp.data
        assert b"Bob Martin" in resp.data


def test_results_page_renders_unresolved_tie_properly(client, app, login):
    """FEA-004: Unresolved tie is cleanly displayed with candidate names."""
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        voter = db.session.scalar(db.select(User).where(User.role == "voter").limit(1))
        voter.set_password("TEST-ONLY-presentation-pass")
        voter_username = voter.username

        election = Election(title="FEA004 Tie Election", status="closed", created_by=admin.id, results_released=True)
        db.session.add(election)
        db.session.flush()

        cand1 = Candidate(name="Candidate One", election_id=election.id, display_order=1)
        cand2 = Candidate(name="Candidate Two", election_id=election.id, display_order=2)
        db.session.add_all([cand1, cand2])
        db.session.commit()
        election_id = election.id
        c1_id, c2_id = cand1.id, cand2.id

    mock_result = {
        "rounds": [],
        "winner": None,
        "tied": [c1_id, c2_id],
        "total": 10,
    }

    login(voter_username, "TEST-ONLY-presentation-pass")
    with patch("evp.services.voting.election_result", return_value=mock_result):
        resp = client.get(f"/voter/elections/{election_id}/results")
        assert resp.status_code == 200
        assert b"Unresolved Tie" in resp.data
        assert b"Candidate One" in resp.data
        assert b"Candidate Two" in resp.data


def test_results_page_handles_empty_election_safely(client, app, login):
    """FEA-004: Zero-ballot election loads safely without division-by-zero errors."""
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        voter = db.session.scalar(db.select(User).where(User.role == "voter").limit(1))
        voter.set_password("TEST-ONLY-presentation-pass")
        voter_username = voter.username

        election = Election(title="FEA004 Empty Election", status="closed", created_by=admin.id, results_released=True)
        db.session.add(election)
        db.session.commit()
        election_id = election.id

    login(voter_username, "TEST-ONLY-presentation-pass")
    resp = client.get(f"/voter/elections/{election_id}/results")
    assert resp.status_code == 200
    assert b"Total Valid Ballots" in resp.data

