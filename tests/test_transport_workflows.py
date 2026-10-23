from tests.ballot_helpers import ballot_post
"""Existing security workflows under secured WSGI admission, not TLS evidence."""
from datetime import date

import pytest

from evp.extensions import db
from evp.models import ApprovalRequest, BallotIntegrity, Election, SyntheticCitizenProfile, User, Vote
from tests.ballot_helpers import post_ballot, review_fields
from tests.transport_helpers import ORIGIN, dispose, seeded_secured_app

URL = '/voter/elections/1'
RANKS = {'rank_1': '2', 'rank_2': '1', 'rank_3': '3'}


@pytest.fixture(params=['plaintext', 'sqlcipher'])
def app(tmp_path, test_account_hashes, request):
    app = seeded_secured_app(tmp_path, test_account_hashes, encrypted=request.param == 'sqlcipher')
    yield app
    dispose(app)


def assert_https(response):
    assert response.request.scheme == 'https'
    assert response.headers['Strict-Transport-Security'] == 'max-age=300'
    return response


def test_https_password_alone_does_not_authorize_voting(client, app):
    response = assert_https(client.post('/login', data={'username': 'demo-voter1',
                                                       'password': 'TEST-ONLY-long-voter1-pass'}))
    assert response.headers['Location'] == '/mfa'
    assert ballot_post(client, URL, data=RANKS).headers['Location'] == '/login'
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 0


@pytest.mark.parametrize('username', ['demo-voter2', 'demo-voter3'])
def test_https_does_not_grant_registry_or_application_eligibility(client, login, app, username):
    login(username, f'TEST-ONLY-long-{username.removeprefix("demo-")}-pass')
    for response in (client.get(URL), ballot_post(client, URL, data=RANKS),
                     ballot_post(client, URL + '/confirm', data={'payload': '{}', 'tag': '00' * 32})):
        assert assert_https(response).status_code == 403
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 0


def test_https_still_denies_underage_linked_voter(app, client, login):
    with app.app_context():
        profile = db.session.get(SyntheticCitizenProfile, 'DEMO-ELECTOR-001')
        profile.date_of_birth = date.today()
        db.session.commit()
    login()
    assert assert_https(client.get(URL)).status_code == 403


def test_https_csrf_password_change_and_fresh_mfa(app, client, login, form_post):
    login()
    values = {'current_password': 'TEST-ONLY-long-voter1-pass',
              'new_password': 'quiet silver rivers beyond distant mountains',
              'confirm_password': 'quiet silver rivers beyond distant mountains'}
    assert assert_https(client.post('/password', data=values)).status_code == 403
    response = assert_https(form_post('/password', data=values))
    assert response.headers['Location'] == '/login'
    assert client.get(URL).headers['Location'] == '/login'
    response = client.post('/login', data={'username': 'demo-voter1', 'password': values['new_password']})
    assert response.headers['Location'] == '/mfa'
    assert client.get(URL).headers['Location'] == '/login'


def test_https_signed_review_rejects_tampering_and_replay(app, client, login):
    login()
    fields = review_fields(assert_https(ballot_post(client, URL, data=RANKS)))
    assert set(fields) == {'payload', 'tag', 'csrf_token', 'authorisation_token'}
    assert assert_https(ballot_post(client, URL + '/confirm', data={**fields, 'tag': '00' * 32})).status_code == 400
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 0
    response = assert_https(ballot_post(client, URL + '/confirm', data=fields, follow_redirects=True))
    assert b'Vote recorded' in response.data
    assert ballot_post(client, URL + '/confirm', data=fields).status_code == 409
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1
        assert db.session.scalar(db.select(db.func.count(BallotIntegrity.vote_id))) == 1


def test_https_dual_approval_publication_and_verified_public_tally(app, client, login):
    login()
    assert post_ballot(client, URL, data=RANKS).status_code == 302
    assert client.get(URL + '/results').headers['Location'] == '/voter/'
    assert client.post('/admin/elections/1/release').status_code == 403
    login('demo-admin', 'TEST-ONLY-long-admin-pass')
    assert assert_https(client.post('/admin/elections/1/status', data={'status': 'closed'})).status_code == 302
    with app.app_context():
        approval_id = db.session.scalar(db.select(ApprovalRequest.id))
    client.post(f'/admin/approvals/{approval_id}/approve')
    with app.app_context():
        assert db.session.get(Election, 1).status == 'open'
    login('demo-admin2', 'TEST-ONLY-long-admin-pass')
    client.post(f'/admin/approvals/{approval_id}/approve')
    with app.app_context():
        assert db.session.get(Election, 1).status == 'closed'
        assert not db.session.get(Election, 1).results_released
    assert client.post('/admin/elections/1/release').status_code == 302
    login()
    response = assert_https(client.get(URL + '/results'))
    assert response.status_code == 200 and b'Official Election Results' in response.data
    with app.app_context():
        db.session.scalar(db.select(BallotIntegrity)).tag = 'tampered'
        db.session.commit()
    response = assert_https(client.get(URL + '/results'))
    assert response.status_code == 409
    assert b'Alex Example' not in response.data and b'Blair Example' not in response.data


def test_https_forms_and_redirects_keep_encrypted_origin(client, login):
    for path in ('/login', '/register'):
        response = assert_https(client.get(path))
        assert b'action="http://' not in response.data and b'src="http://' not in response.data
    response = assert_https(login())
    assert response.request.host_url.rstrip('/') == ORIGIN
    cookie = client.get_cookie('session', domain='evp.test')
    assert cookie.secure and cookie.http_only


def test_https_weak_password_gate_still_requires_update_before_ballot(app, client, login):
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == 'demo-voter1'))
        user.set_password('oldweak')
        db.session.commit()
    response = assert_https(login('demo-voter1', 'oldweak'))
    assert response.request.path == '/password'
    assert ballot_post(client, URL, data=RANKS).headers['Location'] == '/password'
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 0
