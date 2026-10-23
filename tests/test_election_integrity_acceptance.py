from tests.ballot_helpers import ballot_post, prepare_ballot
"""SEC08: an election with invalid accepted ballots must not accept fresh votes."""
import json

import pytest

from evp.extensions import db
from evp.models import AuditLog, BallotIntegrity, BallotReview, Candidate, Election, User, Vote
from evp.services import audit, ballot_integrity as integrity
from evp.services.ballot_submission import ElectionIntegrityConflict, accept_ballot
from tests.ballot_helpers import post_ballot, review_fields

URL = '/voter/elections/1'
RANKS = {'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}


@pytest.fixture
def first_vote(app, client, login, grant_eligibility):
    login()
    assert post_ballot(client, URL, data=RANKS).status_code == 302
    grant_eligibility('demo-voter2')
    login('demo-voter2', 'TEST-ONLY-long-voter2-pass')
    with app.app_context():
        return db.session.scalar(db.select(User.id).where(User.username == 'demo-voter2'))


def corrupt(kind):
    statements = {
        'name': "UPDATE candidate SET name='Changed identity' WHERE id=1",
        'description': "UPDATE candidate SET description='Changed platform' WHERE id=1",
        'order': 'UPDATE candidate SET display_order=display_order+1 WHERE id=1',
        'evidence': "UPDATE ballot_integrity SET tag='invalid'",
    }
    db.session.execute(db.text(statements[kind]))
    db.session.commit()


@pytest.mark.parametrize('kind', ['name', 'description', 'order', 'evidence'])
@pytest.mark.parametrize('phase', ['prepare', 'confirm'])
def test_corrupt_election_blocks_new_review_and_confirmation(app, client, first_vote, kind, phase):
    ballot_fields = review_fields(client.get(URL))
    envelope = None
    if phase == 'confirm':
        envelope = review_fields(ballot_post(client, URL, data=RANKS))
        assert set(envelope) == {'payload', 'tag', 'csrf_token', 'authorisation_token'}
    with app.app_context():
        corrupt(kind)
    response = client.post(URL if phase == 'prepare' else URL + '/confirm',
                           data=RANKS | ballot_fields if phase == 'prepare' else envelope)
    assert response.status_code == 409
    assert b'Voting is unavailable' in response.data
    assert response.headers['Cache-Control'] == 'no-store'
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1
        assert db.session.scalar(db.select(db.func.count(BallotIntegrity.vote_id))) == 1
        review = db.session.get(BallotReview, (first_vote, 1))
        if phase == 'prepare':
            assert review is None
        else:
            assert not review.consumed
        event = db.session.scalar(db.select(AuditLog).where(
            AuditLog.action == 'integrity.submission_rejected').order_by(AuditLog.id.desc()))
        assert event.actor_id is None and event.source_ip is None
        assert event.target_type == 'election' and event.target_id == 1
        assert json.loads(event.details) == {'reason': 'election_integrity_failed'}
        assert audit.verify_chain().ok


def test_direct_service_cannot_prepare_review_for_changed_metadata(app, first_vote):
    with app.app_context():
        corrupt('name')
        with pytest.raises(ElectionIntegrityConflict):
            prepare_ballot(first_vote, 1, [1, 2, 3], integrity.new_nonce())
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1
        assert db.session.get(BallotReview, (first_vote, 1)) is None


def test_restored_original_metadata_allows_existing_unconsumed_review(app, client, first_vote):
    envelope = review_fields(ballot_post(client, URL, data=RANKS))
    with app.app_context():
        candidate = db.session.get(Candidate, 1)
        original = candidate.description
        corrupt('description')
    assert ballot_post(client, URL + '/confirm', data=envelope).status_code == 409
    with app.app_context():
        # Simulate recovery from independently known original data, not re-signing.
        db.session.execute(db.text('UPDATE candidate SET description=:original WHERE id=1'), {'original': original})
        db.session.commit()
    assert ballot_post(client, URL + '/confirm', data=envelope).status_code == 302
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 2


def test_no_previous_ballots_can_review_current_metadata(app, client, login):
    # There is no accepted historical snapshot to compare before the first vote.
    login()
    with app.app_context():
        corrupt('name')
    response = ballot_post(client, URL, data=RANKS)
    assert response.status_code == 200
    assert b'Changed identity' in response.data
    assert ballot_post(client, URL + '/confirm', data=review_fields(response)).status_code == 302
