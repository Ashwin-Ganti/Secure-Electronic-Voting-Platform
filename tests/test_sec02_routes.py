from tests.ballot_helpers import ballot_post
"""SEC-02 checkpoint 3: integrate acceptance outcomes with the voter workflow."""
import json

import pytest

from evp.extensions import db
from evp.models import AuditLog, BallotIntegrity, BallotReview, User, Vote, VotePreference, VoterElectionApproval
from evp.services import audit
from evp.services.ballot_submission import AlreadyVoted, BallotBusy
from tests.ballot_helpers import review_fields


URL = '/voter/elections/1'
RANKS = {'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}


@pytest.fixture
def reviewed(client, login):
    login()
    response = ballot_post(client, URL, data=RANKS)
    assert response.status_code == 200
    fields = review_fields(response)
    assert set(fields) == {'payload', 'tag', 'csrf_token', 'authorisation_token'}
    return fields


def assert_ballots(app, expected):
    with app.app_context():
        for model, count in ((Vote, expected), (VotePreference, 3 * expected),
                             (BallotIntegrity, expected)):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == count
        assert db.session.scalar(db.select(BallotReview.consumed)) is (None if expected else False)


@pytest.mark.parametrize('duplicate_path', [URL, URL + '/confirm'])
def test_sec02_first_vote_confirms_duplicate_post_rejects(app, client, reviewed, duplicate_path):
    first = ballot_post(client, URL + '/confirm', data=reviewed, follow_redirects=True)
    assert first.status_code == 200
    assert first.request.path == URL + '/confirmation'
    assert b'Vote recorded' in first.data
    assert_ballots(app, 1)
    duplicate = client.post(duplicate_path, data=reviewed if duplicate_path.endswith('/confirm') else RANKS)
    assert duplicate.status_code == 409
    assert b'You have already voted in this election.' in duplicate.data
    assert b'Vote recorded' not in duplicate.data
    assert duplicate.headers['Cache-Control'] == 'no-store'
    assert_ballots(app, 1)
    with app.app_context():
        [event] = db.session.scalars(db.select(AuditLog).where(
            AuditLog.action == 'voting.duplicate_rejected')).all()
        assert event.outcome == 'denied'
        assert event.actor_id is None and event.actor_username is None and event.actor_role is None
        assert event.source_ip is None
        assert event.target_type == 'election' and event.target_id == 1
        assert json.loads(event.details) == {'reason': 'already_voted'}
        assert reviewed['payload'] not in repr(event.__dict__)
        assert reviewed['tag'] not in repr(event.__dict__)
        assert audit.verify_chain().ok


def test_sec02_refresh_and_confirmation_remain_read_only(app, client, reviewed):
    assert ballot_post(client, URL + '/confirm', data=reviewed).status_code == 302
    with app.app_context():
        audit_count = db.session.scalar(db.select(db.func.count(AuditLog.id)))
    for _ in range(2):
        response = client.get(URL)
        assert response.status_code == 200
        assert b'already voted' in response.data
        assert b'name="rank_' not in response.data
        confirmation = client.get(URL + '/confirmation')
        assert confirmation.status_code == 200
        assert b'Vote recorded' in confirmation.data
    assert_ballots(app, 1)
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(AuditLog.id))) == audit_count


def test_sec02_reauthentication_does_not_restore_voting_opportunity(app, client, login, reviewed):
    assert ballot_post(client, URL + '/confirm', data=reviewed).status_code == 302
    assert client.post('/logout').status_code == 302
    login()
    assert ballot_post(client, URL, data=RANKS).status_code == 409
    assert ballot_post(client, URL + '/confirm', data=reviewed | {"csrf_token": review_fields(client.get("/password"))["csrf_token"]}).status_code == 409
    assert_ballots(app, 1)


@pytest.mark.parametrize('path', [URL, URL + '/confirm'])
def test_sec02_review_race_and_acceptance_duplicate_outcomes(app, client, reviewed, monkeypatch, path):
    def already_accepted(*args, **kwargs):
        raise AlreadyVoted()

    # Exercise the service outcome after the route's initial read says no vote.
    # The coordinated real request races are covered in checkpoint 4.
    target = 'prepare_ballot' if path == URL else 'cast_vote'
    monkeypatch.setattr('evp.voter.routes.' + target, already_accepted)
    response = ballot_post(client, path, data=(RANKS | {key: reviewed[key] for key in ("csrf_token", "authorisation_token")}) if path == URL else reviewed)
    assert response.status_code == 409
    assert b'already voted' in response.data
    assert_ballots(app, 0)


@pytest.mark.parametrize('path', [URL, URL + '/confirm'])
def test_sec02_busy_response_is_retryable_and_does_not_accept(app, client, reviewed, monkeypatch, path):
    def busy(*args, **kwargs):
        raise BallotBusy()

    target = 'prepare_ballot' if path == URL else 'cast_vote'
    with monkeypatch.context() as patch:
        patch.setattr('evp.voter.routes.' + target, busy)
        response = ballot_post(client, path, data=(RANKS | {key: reviewed[key] for key in ("csrf_token", "authorisation_token")}) if path == URL else reviewed)
    assert response.status_code == 503
    assert b'Voting is temporarily busy. Please try again later.' in response.data
    assert response.headers['Cache-Control'] == 'no-store'
    assert_ballots(app, 0)
    assert ballot_post(client, URL + '/confirm', data=reviewed).status_code == 302
    assert_ballots(app, 1)


def test_sec02_unrelated_constraint_failure_is_not_called_duplicate(app, client, reviewed):
    with app.app_context(), db.engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TRIGGER sec02_route_fail BEFORE INSERT ON ballot_integrity "
            "BEGIN SELECT RAISE(ABORT, 'private constraint detail'); END"
        )
    response = ballot_post(client, URL + '/confirm', data=reviewed)
    assert response.status_code == 503
    assert b'already voted' not in response.data
    assert b'private constraint detail' not in response.data
    assert_ballots(app, 0)
    with app.app_context(), db.engine.begin() as connection:
        connection.exec_driver_sql('DROP TRIGGER sec02_route_fail')
    assert ballot_post(client, URL + '/confirm', data=reviewed).status_code == 302
    assert_ballots(app, 1)


def test_sec02_duplicate_audit_failure_still_preserves_one_vote(app, client, reviewed, monkeypatch):
    assert ballot_post(client, URL + '/confirm', data=reviewed).status_code == 302

    def broken_audit(*args, **kwargs):
        raise audit.AuditLogError('private audit detail')

    monkeypatch.setattr(audit, 'record', broken_audit)
    response = ballot_post(client, URL + '/confirm', data=reviewed)
    assert response.status_code == 503
    assert b'private audit detail' not in response.data
    assert_ballots(app, 1)


@pytest.mark.parametrize('path', [URL, URL + '/confirm'])
def test_sec02_revoked_eligibility_precedes_duplicate_response(app, client, reviewed, path):
    assert ballot_post(client, URL + '/confirm', data=reviewed).status_code == 302
    with app.app_context():
        voter_id = db.session.scalar(db.select(User.id).where(User.username == 'demo-voter1'))
        db.session.get(VoterElectionApproval, (voter_id, 1)).approved = False
        db.session.commit()
    response = ballot_post(client, path, data=(RANKS | {key: reviewed[key] for key in ("csrf_token", "authorisation_token")}) if path == URL else reviewed)
    assert response.status_code == 403
    assert b'Administrator approval is required' in response.data
    assert_ballots(app, 1)


@pytest.mark.parametrize('session_change', ['logout', 'mfa', 'credential'])
def test_sec02_session_guard_prevents_acceptance(app, client, reviewed, session_change):
    if session_change == 'logout':
        assert client.post('/logout').status_code == 302
    else:
        with client.session_transaction() as browser:
            if session_change == 'mfa':
                browser.pop('mfa_verified')
            else:
                browser['credential_version'] = 'old-credential'
    response = ballot_post(client, URL + '/confirm', data=reviewed)
    assert response.status_code == 302
    assert response.headers['Location'] == '/login'
    assert_ballots(app, 0)
