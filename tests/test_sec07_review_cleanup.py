from tests.ballot_helpers import ballot_post
"""SEC07 transient review lifecycle; persistent ballot identity remains separate."""
import pytest

from evp.extensions import db
from evp.models import BallotIntegrity, BallotReview, Candidate, Election, User, Vote, VoterParticipation
from tests.ballot_helpers import review_fields

URL = '/voter/elections/1'
RANKS = {'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}


@pytest.fixture
def review(client, login):
    login()
    response = ballot_post(client, URL, data=RANKS)
    assert response.status_code == 200
    return review_fields(response)


def test_success_deletes_review_and_ballot_binding_but_preserves_login(app, client, review):
    with client.session_transaction() as state:
        before = {key: state[key] for key in ('user_id', 'mfa_verified',
                  'auth_session_token', 'credential_version')}
        assert 'ballot_binding' in state
    response = ballot_post(client, URL + '/confirm', data=review)
    assert response.status_code == 302
    assert response.headers['Cache-Control'] == 'no-store'
    with client.session_transaction() as state:
        assert 'ballot_binding' not in state
        assert {key: state[key] for key in before} == before
        assert not state.permanent
    # A normal session cookie remains; no persistent remember-me cookie is issued.
    for header in response.headers.getlist('Set-Cookie'):
        assert 'expires=' not in header.lower() and 'max-age=' not in header.lower()
    with app.app_context():
        assert db.session.scalar(db.select(BallotReview)) is None
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == 1
    assert client.get(URL + '/confirmation').status_code == 200
    assert client.get('/voter/').status_code == 200


def test_old_cookie_and_envelope_cannot_restore_accepted_review(app, client, review):
    cookie = client.get_cookie(app.config['SESSION_COOKIE_NAME'])
    assert cookie is not None
    assert ballot_post(client, URL + '/confirm', data=review).status_code == 302
    client.set_cookie(app.config['SESSION_COOKIE_NAME'], cookie.value)
    assert ballot_post(client, URL + '/confirm', data=review).status_code == 409
    with app.app_context():
        assert db.session.scalar(db.select(BallotReview)) is None
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 1
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == 1


def test_review_delete_failure_rolls_back_acceptance_and_preserves_retry(app, client, review):
    with client.session_transaction() as state:
        binding = state['ballot_binding']
    with app.app_context(), db.engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER sec07_cleanup_fail BEFORE DELETE ON ballot_review "
            "BEGIN SELECT RAISE(ABORT, 'synthetic review cleanup failure'); END")
    response = ballot_post(client, URL + '/confirm', data=review)
    assert response.status_code == 503
    assert b'synthetic review cleanup failure' not in response.data
    with client.session_transaction() as state:
        assert state['ballot_binding'] == binding
    with app.app_context():
        pending = db.session.scalar(db.select(BallotReview))
        assert pending is not None and pending.consumed is False
        for model in (Vote, VoterParticipation, BallotIntegrity):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0
        db.session.rollback()
        with db.engine.begin() as connection:
            connection.exec_driver_sql('DROP TRIGGER sec07_cleanup_fail')
    assert ballot_post(client, URL + '/confirm', data=review).status_code == 302


def test_failed_verification_keeps_pending_review_and_binding(app, client, review):
    with client.session_transaction() as state:
        binding = state['ballot_binding']
    assert ballot_post(client, URL + '/confirm', data=review | {'tag': '00' * 32}).status_code == 400
    with client.session_transaction() as state:
        assert state['ballot_binding'] == binding
    with app.app_context():
        assert db.session.scalar(db.select(BallotReview)).consumed is False
    assert ballot_post(client, URL + '/confirm', data=review).status_code == 302


def test_cleared_binding_requires_fresh_review_in_other_election(app, client, review, grant_eligibility):
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == 'admin'))
        election = Election(title='Other open election', creator=admin, status='open')
        election.candidates = [Candidate(name='Other candidate')]
        db.session.add(election)
        db.session.commit()
        other_id, candidate_id = election.id, election.candidates[0].id
    grant_eligibility('demo-voter1', other_id)
    other_url = f'/voter/elections/{other_id}'
    ranks = {f'rank_{candidate_id}': '1'}
    old = review_fields(ballot_post(client, other_url, data=ranks))
    assert ballot_post(client, URL + '/confirm', data=review).status_code == 302
    assert ballot_post(client, other_url + '/confirm', data=old).status_code == 400
    fresh = review_fields(ballot_post(client, other_url, data=ranks))
    assert ballot_post(client, other_url + '/confirm', data=fresh).status_code == 302
    with app.app_context():
        assert db.session.scalar(db.select(BallotReview)) is None
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 2


@pytest.mark.parametrize('path', ['/voter/', URL, URL + '/confirmation'])
def test_voter_responses_do_not_allow_cache_storage(client, login, path):
    login()
    response = client.get(path)
    assert response.headers['Cache-Control'] == 'no-store'


def test_validation_failure_and_review_are_not_cacheable(client, login):
    login()
    response = ballot_post(client, URL, data={})
    assert response.status_code == 200 and response.headers['Cache-Control'] == 'no-store'
    response = ballot_post(client, URL, data=RANKS)
    assert response.status_code == 200 and response.headers['Cache-Control'] == 'no-store'
    assert response.headers['Referrer-Policy'] == 'no-referrer'
