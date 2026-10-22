from tests.ballot_helpers import post_ballot
"""SEC-01 checkpoint 3: eligibility enforcement in the ballot workflow."""

import pytest

from evp.extensions import db
from evp.models import Ballot, Election, ElectionEligibility, User, Vote, VoterParticipation
from evp.services.eligibility import EligibilityDenied
from tests.ballot_helpers import cast_vote


def test_eligible_voter_can_view_and_submit_ballot(app, client, login):
    login()
    ballot = client.get("/voter/elections/1")
    assert ballot.status_code == 200
    assert b'Alex Example' in ballot.data
    assert b'name="rank_1"' in ballot.data
    confirmation = post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"}, follow_redirects=True)
    assert confirmation.status_code == 200
    assert confirmation.request.path == "/voter/elections/1/confirmation"
    assert b"Vote recorded" in confirmation.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Ballot.id))) == 1


@pytest.mark.parametrize("username,message", [
    ("demo-voter2", b"You are not eligible for this election."),
    ("demo-voter3", b"Your account has no linked elector record."),
])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_denied_voter_never_receives_ballot_or_records_vote(app, client, login, username, message, method):
    # Both accounts authenticate successfully; authority independently denies access.
    assert b"Voter dashboard" in login(username, "TEST-ONLY-long-" + username.removeprefix("demo-") + "-pass").data
    response = client.open("/voter/elections/1", method=method, data={"rank_1": "1", "rank_2": "2", "rank_3": "3"})
    assert response.status_code == 403
    assert message in response.data
    assert b"Return to voter dashboard" in response.data
    assert b"Alex Example" not in response.data
    assert b'name="rank_1"' not in response.data
    with app.app_context():
        for model in (Ballot, Vote, VoterParticipation):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0


def test_eligibility_is_rechecked_on_submission_after_ballot_view(app, client, login):
    login()
    assert client.get("/voter/elections/1").status_code == 200
    with app.app_context():
        record = db.session.scalar(db.select(ElectionEligibility).where(
            ElectionEligibility.elector_reference == "DEMO-ELECTOR-001",
            ElectionEligibility.election_id == 1,
        ))
        record.eligible = False
        db.session.commit()
    response = post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"})
    assert response.status_code == 403
    assert b'name="rank_1"' not in response.data
    with app.app_context():
        for model in (Ballot, Vote, VoterParticipation):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0


def test_vote_service_rejects_ineligible_user_without_route(app):
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == "demo-voter2"))
        with pytest.raises(EligibilityDenied, match="not eligible"):
            cast_vote(user, db.session.get(Election, 1), [1, 2, 3])
        for model in (Ballot, Vote, VoterParticipation):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_unauthenticated_ballot_access_keeps_login_redirect(client, method):
    response = client.open("/voter/elections/1", method=method, data={"rank_1": "1", "rank_2": "2", "rank_3": "3"})
    assert response.status_code == 302
    assert response.headers["Location"] == "/login"
