from tests.ballot_helpers import ballot_post
"""Post-vote election/confirmation pages must not show empty or unverified ballots."""
import pytest
from sqlalchemy.exc import SQLAlchemyError

from evp.extensions import db
from evp.models import Candidate, Vote
from tests.ballot_helpers import post_ballot

URL = '/voter/elections/1'


@pytest.fixture
def voted(client, login):
    login()
    response = post_ballot(client, URL, data={'rank_1': '2', 'rank_2': '1', 'rank_3': '3'})
    assert response.status_code == 302


def test_submitted_election_hides_controls_and_shows_verified_information(client, voted):
    response = client.get(URL)
    assert response.status_code == 200
    assert b'already voted' in response.data
    assert b'View confirmation' in response.data
    assert b'Candidate information' in response.data
    assert b'Alex Example' in response.data
    assert b'<select' not in response.data
    assert b'Choose rank' not in response.data
    assert b'name="rank_' not in response.data
    assert b'Full preferential voting:' not in response.data
    assert response.headers['Cache-Control'] == 'no-store'


@pytest.mark.parametrize('url', [URL, URL + '/confirmation'])
@pytest.mark.parametrize('damage', ['metadata', 'evidence'])
def test_post_vote_pages_hide_unverified_metadata_and_confirmation(app, client, voted, url, damage):
    with app.app_context():
        if damage == 'metadata':
            db.session.execute(db.text("UPDATE candidate SET name='Changed identity', description='[test change]' WHERE id=1"))
        else:
            db.session.execute(db.text("UPDATE ballot_integrity SET tag='bad'"))
        db.session.commit()
    response = client.get(url)
    assert response.status_code == 409
    assert b'integrity verification failed' in response.data
    for text in (b'[test change]', b'Changed identity', b'Alex Example', b'<select',
                 b'View confirmation', b'Vote recorded', b'alert-success'):
        assert text not in response.data
    assert response.headers['Cache-Control'] == 'no-store'


@pytest.mark.parametrize('url', [URL, URL + '/confirmation'])
def test_post_vote_page_key_failure_is_operational(app, client, voted, url):
    app.config['BALLOT_INTEGRITY_KEY'] = None
    assert client.get(url).status_code == 503


def test_repeat_post_does_not_show_form_or_create_another_vote(app, client, voted):
    response = ballot_post(client, URL, data={'rank_1': '1', 'rank_2': '2', 'rank_3': '3'})
    # SEC-02 — A repeat POST is rejected; ordinary post-vote GET stays 200.
    assert response.status_code == 409
    assert b'already voted' in response.data and b'<select' not in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1


def test_healthy_confirmation_still_works_without_preferences(client, voted):
    response = client.get(URL + '/confirmation')
    assert response.status_code == 200
    assert b'Vote recorded' in response.data
    assert b'Alex Example' not in response.data
    assert response.headers['Cache-Control'] == 'no-store'


def test_no_vote_remains_votable_and_no_confirmation(client, login):
    login()
    assert b'name="rank_1"' in client.get(URL).data
    assert client.get(URL + '/confirmation').status_code == 404


def test_post_vote_operational_failure_does_not_reread_database(app, client, voted, monkeypatch):
    def unavailable(*args):
        def forbidden(*args, **kwargs):
            raise AssertionError('Error response queried database again')
        monkeypatch.setattr(db.session, 'execute', forbidden)
        raise SQLAlchemyError('private driver detail')
    monkeypatch.setattr('evp.voter.routes.load_verified_election_ballots', unavailable)
    response = client.get(URL)
    assert response.status_code == 503
    assert b'private driver detail' not in response.data
