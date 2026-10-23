"""SEC-09 checkpoint 3: real rendered forms and atomic acceptance.

Use raw HTTP POSTs here so missing credentials cannot be supplied by baseline
browser helpers. Every database is an isolated fixture, including the registry.
"""
from datetime import datetime, timezone

import pytest
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.datastructures import MultiDict

from evp.extensions import db
from evp.models import (
    AuditLog, BallotIntegrity, BallotReview, Vote, VotePreference,
    VoterParticipation, VotingAuthorisation,
)
from evp.services import voting_authorisation as va
from evp.services.ballot_submission import accept_ballot, prepare_ballot
from evp.services.voting import count_preferences
from evp.services.ballot_verification import load_verified_election_ballots
from tests.ballot_helpers import review_fields

URL = '/voter/elections/1'
RANKS = {'rank_1': '2', 'rank_2': '1', 'rank_3': '3'}


@pytest.fixture
def ballot(client, login):
    login()
    page = client.get(URL)
    assert page.status_code == 200
    fields = review_fields(page)
    assert set(fields) == {'csrf_token', 'authorisation_token'}
    return fields


@pytest.fixture
def reviewed(client, ballot):
    response = client.post(URL, data=ballot | RANKS)
    assert response.status_code == 200
    fields = review_fields(response)
    assert set(fields) == {'payload', 'tag', 'csrf_token', 'authorisation_token'}
    assert fields['authorisation_token'] == ballot['authorisation_token']
    return fields


def assert_state(app, *, accepted, state, reviews):
    with app.app_context():
        for model, expected in ((Vote, accepted), (VotePreference, accepted * 3),
                                (VoterParticipation, accepted), (BallotIntegrity, accepted),
                                (BallotReview, reviews)):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == expected
        assert db.session.scalar(db.select(VotingAuthorisation.state)) == state


def test_fresh_form_review_confirm_and_replay(app, client, reviewed):
    response = client.post(URL + '/confirm', data=reviewed, follow_redirects=True)
    assert response.status_code == 200 and b'Vote recorded' in response.data
    assert_state(app, accepted=1, state='consumed', reviews=0)
    assert client.post(URL + '/confirm', data=reviewed).status_code == 409
    with app.app_context():
        candidates, ballots = load_verified_election_ballots(1)
        assert ballots == [[2, 1, 3]]
        assert count_preferences([row.id for row in candidates], ballots)['total'] == 1


@pytest.mark.parametrize('phase', ['review', 'confirm'])
@pytest.mark.parametrize('csrf', ['missing', 'wrong', 'duplicate'])
def test_separate_csrf_required(app, client, reviewed, phase, csrf):
    fields = reviewed if phase == 'confirm' else RANKS | {
        key: reviewed[key] for key in ('csrf_token', 'authorisation_token')}
    fields = MultiDict(fields)
    if csrf == 'missing':
        fields.pop('csrf_token')
    elif csrf == 'wrong':
        fields['csrf_token'] = 'TEST-ONLY-wrong-csrf'
    else:
        fields.add('csrf_token', fields['csrf_token'])
    response = client.post(URL + ('/confirm' if phase == 'confirm' else ''), data=fields)
    assert response.status_code == 403
    assert_state(app, accepted=0, state='active', reviews=1)


@pytest.mark.parametrize('phase', ['review', 'confirm'])
@pytest.mark.parametrize('change', ['missing', 'malformed', 'wrong'])
def test_direct_post_cannot_bypass_authorisation(app, client, reviewed, phase, change):
    fields = dict(reviewed) if phase == 'confirm' else RANKS | {
        key: reviewed[key] for key in ('csrf_token', 'authorisation_token')}
    if change == 'missing':
        fields.pop('authorisation_token')
    else:
        fields['authorisation_token'] = 'invalid' if change == 'malformed' else '0' * 64
    response = client.post(URL + ('/confirm' if phase == 'confirm' else ''), data=fields)
    assert response.status_code == 400
    assert_state(app, accepted=0, state='active', reviews=1)


def test_expired_permission_rejected_even_with_valid_review(app, client, reviewed, monkeypatch):
    with app.app_context():
        expires = db.session.scalar(db.select(VotingAuthorisation.expires_at))
    monkeypatch.setattr(va, 'utc_now', lambda: datetime.fromtimestamp(expires, timezone.utc))
    response = client.post(URL + '/confirm', data=reviewed)
    assert response.status_code == 400 and b'authorisation' in response.data
    assert_state(app, accepted=0, state='active', reviews=1)


def test_reopen_replaces_token_without_extending_deadline(app, client, reviewed):
    with app.app_context():
        expires = db.session.scalar(db.select(VotingAuthorisation.expires_at))
    fresh = review_fields(client.get(URL))
    assert fresh['authorisation_token'] != reviewed['authorisation_token']
    assert client.post(URL + '/confirm', data=reviewed).status_code == 400
    second_review = review_fields(client.post(URL, data=RANKS | fresh))
    assert client.post(URL + '/confirm', data=second_review).status_code == 302
    with app.app_context():
        assert db.session.scalar(db.select(VotingAuthorisation.expires_at)) == expires
    assert_state(app, accepted=1, state='consumed', reviews=0)


@pytest.mark.parametrize('table', ['vote', 'vote_preference', 'ballot_integrity', 'voter_participation'])
def test_persistence_failure_restores_permission_and_review(app, client, reviewed, table):
    with app.app_context():
        with db.engine.begin() as connection:
            connection.exec_driver_sql(f'CREATE TRIGGER sec09_failure BEFORE INSERT ON {table} '
                                       "BEGIN SELECT RAISE(ABORT, 'SEC09 injected failure'); END")
    assert client.post(URL + '/confirm', data=reviewed).status_code == 503
    assert_state(app, accepted=0, state='active', reviews=1)
    with app.app_context():
        with db.engine.begin() as connection:
            connection.exec_driver_sql('DROP TRIGGER sec09_failure')
    assert client.post(URL + '/confirm', data=reviewed).status_code == 302
    assert_state(app, accepted=1, state='consumed', reviews=0)


def test_failed_conditional_consumption_cannot_store_ballot(app, client, reviewed):
    with app.app_context():
        with db.engine.begin() as connection:
            connection.exec_driver_sql("CREATE TRIGGER sec09_ignore BEFORE UPDATE ON voting_authorisation "
                                       "BEGIN SELECT RAISE(IGNORE); END")
    assert client.post(URL + '/confirm', data=reviewed).status_code == 400
    assert_state(app, accepted=0, state='active', reviews=1)


def test_signed_review_cannot_bypass_service_authorisation(app, client, ballot):
    with client.session_transaction() as browser:
        user_id = browser['user_id']
        session_token = browser['auth_session_token']
    with app.app_context():
        envelope, _ = prepare_ballot(user_id, 1, [1, 2, 3], 'ab' * 32)
        with pytest.raises(va.AuthorisationDenied):
            accept_ballot(user_id, 1, **envelope, session_binding='ab' * 32,
                          session_token=session_token)
    assert_state(app, accepted=0, state='active', reviews=1)


def test_acceptance_commit_failure_restores_all_domains(app, client, reviewed, monkeypatch):
    def fail_commit():
        db.session.flush()
        raise SQLAlchemyError('TEST-ONLY SEC09 commit failure')
    with monkeypatch.context() as patch:
        patch.setattr(db.session, 'commit', fail_commit)
        assert client.post(URL + '/confirm', data=reviewed).status_code == 503
    assert_state(app, accepted=0, state='active', reviews=1)
    assert client.post(URL + '/confirm', data=reviewed).status_code == 302
    assert_state(app, accepted=1, state='consumed', reviews=0)


def test_secrets_do_not_enter_ballot_receipt_url_or_audit(app, client, reviewed, caplog):
    response = client.post(URL + '/confirm', data=reviewed)
    assert response.status_code == 302
    with app.app_context():
        saved = repr({model.__tablename__: db.session.execute(db.select(model.__table__)).all()
                      for model in (Vote, VotePreference, BallotIntegrity, VoterParticipation, AuditLog)})
        text = saved + response.headers['Location'] + caplog.text
        for secret in (reviewed['authorisation_token'], va.token_digest(reviewed['authorisation_token'])):
            assert secret not in text
        assert not hasattr(Vote, 'authorisation_id') and not hasattr(Vote, 'token_digest')


def test_head_does_not_issue_authorisation(app, client, login):
    login()
    assert client.head(URL).status_code == 200
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(VotingAuthorisation)) == 0


def test_load_snapshot_allows_rotation_but_detects_consumed_state_changes(app, client, ballot):
    from tools.load_fixtures import protected_snapshot
    before = protected_snapshot(app)
    assert client.get(URL).status_code == 200
    assert protected_snapshot(app) == before
    with app.app_context():
        db.session.scalar(db.select(VotingAuthorisation)).state = 'consumed'
        db.session.commit()
    assert protected_snapshot(app) != before
