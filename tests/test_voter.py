from tests.ballot_helpers import post_ballot
import re

from evp.extensions import db
from evp.models import Ballot, Candidate, Election, User, Vote, VoterParticipation


def test_voter_workflow_and_results(app, client, login, grant_eligibility):
    response = login()
    assert b"Voter dashboard" in response.data
    assert b"Demo: Student Representative" in response.data
    details = client.get("/voter/elections/1")
    assert details.status_code == 200
    assert b"Alex Example" in details.data
    assert b'name="rank_1"' in details.data
    assert b"Full preferential voting" in details.data
    response = post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"}, follow_redirects=True)
    assert response.status_code == 200
    assert response.request.path == "/voter/elections/1/confirmation"
    assert b"Vote recorded" in response.data
    assert b"Return to voter dashboard" in response.data
    assert b"You have voted" in client.get("/voter/").data
    with app.app_context():
        db.session.remove()
        vote = db.session.scalar(db.select(Ballot))
        voter = db.session.scalar(db.select(User).where(User.username == 'demo-voter1'))
        assert db.session.get(VoterParticipation, (voter.id, 1)) is not None
        assert not hasattr(vote, 'user_id')
        assert db.session.get(Candidate, vote.candidate_id).name == "Alex Example"
        assert db.session.scalar(db.select(Vote)) is None
    # SEC-01 — This tally regression requires two authorised voters. The seeded
    # ineligible scenario is retained and tested separately by the denial tests.
    grant_eligibility("demo-voter2")
    login("demo-voter2", "TEST-ONLY-long-voter2-pass")
    post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"})
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    results = client.get("/admin/elections/1/results").data
    assert b"Total votes recorded: <strong>2</strong>" in results
    assert re.search(rb"Alex Example</td>\s*<td>2</td>", results)
    assert re.search(rb"Blair Example</td>\s*<td>0</td>", results)


def test_repeat_submission_shows_existing_vote(app, client, login):
    login()
    post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"})
    response = post_ballot(client, "/voter/elections/1", data={"rank_1": "2", "rank_2": "1", "rank_3": "3"}, follow_redirects=True)
    assert b"already voted" in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Ballot.id))) == 1


def test_closed_election_and_missing_selection(app, client, login):
    login()
    assert b"Rank every candidate" in post_ballot(client, "/voter/elections/1", data={}).data
    assert b"Rank every candidate" in post_ballot(client, "/voter/elections/1", data={"candidate_id": "abc"}).data
    with app.app_context():
        db.session.get(Election, 1).status = "closed"
        db.session.commit()
    assert b"Demo: Student Representative" not in client.get("/voter/").data
    assert b"This election is not open" in post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"}).data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Ballot.id))) == 0


def test_candidate_must_belong_to_election(app, client, login):
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin"))
        other = Election(title="Other", creator=admin)
        candidate = Candidate(name="Other candidate", election=other)
        db.session.add_all([other, candidate])
        db.session.commit()
        candidate_id = candidate.id
    login()
    for value in (candidate_id, 99999):
        response = post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", f"rank_{value}": "3"})
        assert b"Rank every candidate" in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Ballot.id))) == 0


def test_missing_election_and_unrecorded_confirmation(client, login):
    login()
    assert client.get("/voter/elections/99999").status_code == 404
    assert client.get("/voter/elections/1/confirmation").status_code == 404
