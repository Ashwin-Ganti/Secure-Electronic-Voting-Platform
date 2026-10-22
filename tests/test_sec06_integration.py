"""SEC-06 checkpoint 3: identity-separated HTTP flow and verified results."""
import re

import pytest
from sqlalchemy import event

from evp.extensions import db
from evp.models import (
    AuditLog, Ballot, BallotEvidence, BallotIntegrity, BallotPreference, BallotReview,
    Candidate, Election, User, Vote, VoterParticipation,
)
from evp.services import audit
from evp.services.ballot_verification import StoredBallotIntegrityError, load_verified_election_ballots
from evp.services.voting import election_result, get_election_tally, has_participated
from tests.ballot_helpers import cast_vote as historical_vote, post_ballot, review_fields

URL = '/voter/elections/1'
RANKS = {'rank_1': '2', 'rank_2': '1', 'rank_3': '3'}
ADMIN = ('demo-admin', 'TEST-ONLY-long-admin-pass')


def user(name='demo-voter1'):
    return db.session.scalar(db.select(User).where(User.username == name))


@pytest.fixture
def accepted(client, login):
    assert login().status_code == 200
    review = review_fields(client.post(URL, data=RANKS))
    assert set(review) == {'payload', 'tag'}
    response = client.post(URL + '/confirm', data=review, follow_redirects=True)
    assert response.status_code == 200 and response.request.path == URL + '/confirmation'
    return review


def test_http_confirmation_and_dashboard_use_separate_participation_without_ballot_link(app, client, accepted):
    with app.app_context():
        identifier = user().id
        assert db.session.get(VoterParticipation, (identifier, 1)) is not None
        assert has_participated(identifier, 1)
        ballot = db.session.scalar(db.select(Ballot))
        assert ballot.candidate_id == 2
        ballot_id = ballot.id
        assert db.session.scalar(db.select(db.func.count()).select_from(BallotPreference)) == 3
        assert db.session.get(BallotEvidence, ballot_id) is not None
        for model in (Vote, BallotIntegrity, BallotReview):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0
        audit_text = str(db.session.execute(db.select(AuditLog.__table__)).all())
        assert all(value not in audit_text for value in (ballot_id, accepted['payload'], accepted['tag'], 'Blair Example'))
        assert audit.verify_chain().ok
    statements = []

    def observe(connection, cursor, statement, parameters, context, executemany):
        statements.append(statement.lower())

    with app.app_context():
        engine = db.engine
    event.listen(engine, 'before_cursor_execute', observe)
    try:
        page = client.get('/voter/')
    finally:
        event.remove(engine, 'before_cursor_execute', observe)
    assert b'You have voted.' in page.data
    assert all(not re.search(r'\b(?:from|join)\s+ballot\b', statement) for statement in statements)
    for path in (URL, URL + '/confirmation'):
        response = client.get(path)
        assert response.status_code == 200 and response.headers['Cache-Control'] == 'no-store'
        assert ballot_id.encode() not in response.data and accepted['payload'].encode() not in response.data
        assert b'name="rank_' not in response.data
    assert b'Vote recorded' in client.get(URL + '/confirmation').data


@pytest.mark.parametrize('path', [URL, URL + '/confirm'])
def test_http_repeat_posts_cannot_create_another_identity_separated_ballot(app, client, accepted, path):
    response = client.post(path, data=accepted if path.endswith('/confirm') else RANKS)
    assert response.status_code == 409 and b'already voted' in response.data
    with app.app_context():
        for model in (Ballot, BallotEvidence, VoterParticipation):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 1
        assert db.session.scalar(db.select(db.func.count()).select_from(BallotReview)) == 0


def test_other_voter_cannot_claim_confirmation_by_submitting_an_identifier(app, client, login, accepted):
    with app.app_context():
        owner_id = user().id
    login('demo-voter2', 'TEST-ONLY-long-voter2-pass')
    response = client.get(URL + '/confirmation', query_string={'user_id': owner_id})
    assert response.status_code == 404
    assert b'You have voted.' not in client.get('/voter/').data
    assert client.get(URL).status_code == 403  # SEC-01 still denies this voter.


def test_admin_cannot_access_voter_submission_or_confirmation(app, client, login):
    login(*ADMIN)
    assert client.get(URL).status_code == 403
    assert client.post(URL + '/confirm', data={'payload': 'forged', 'tag': 'forged'}).status_code == 403
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Ballot)) == 0
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == 0


def test_two_http_voters_count_and_release_results_without_identity_join(
        app, client, login, accepted, grant_eligibility, change_status):
    grant_eligibility('demo-voter2')
    login('demo-voter2', 'TEST-ONLY-long-voter2-pass')
    assert post_ballot(client, URL, data={'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}).status_code == 302
    login(*ADMIN)
    response = client.get('/admin/elections/1/results')
    assert response.status_code == 200 and b'Total votes recorded: <strong>2</strong>' in response.data
    with app.app_context():
        assert election_result(db.session.get(Election, 1))['total'] == 2
        db.session.rollback()
    change_status(1, 'closed')  # Existing SEC13 two-admin approval remains required.
    assert client.post('/admin/elections/1/release').status_code == 302
    login()
    response = client.get(URL + '/results')
    assert response.status_code == 200 and b'Official Election Results' in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 0
        assert db.session.scalar(db.select(db.func.count()).select_from(Ballot)) == 2
        assert sum(count for _, count in get_election_tally(db.session.get(Election, 1))[0]) == 2


def test_counting_does_not_read_voter_identity_or_participation_information(app, accepted):
    with app.app_context():
        # Isolated fixture only: counting is independent of ledger contents.
        db.session.execute(db.delete(VoterParticipation))
        db.session.commit()
        statements = []

        def observe(connection, cursor, statement, parameters, context, executemany):
            statements.append(statement.lower())

        event.listen(db.engine, 'before_cursor_execute', observe)
        try:
            result = election_result(db.session.get(Election, 1))
            assert result['total'] == 1 and result['first_choices'][2] == 1
        finally:
            event.remove(db.engine, 'before_cursor_execute', observe)
        assert all('user_id' not in statement and not re.search(
            r'\b(?:from|join)\s+"?(?:user|voter_participation|authenticated_session)"?\b', statement)
                   for statement in statements)
        db.session.rollback()


def test_candidate_metadata_freezes_after_identity_separated_http_vote(app, client, login, accepted):
    login(*ADMIN)
    response = client.post('/admin/elections/1/candidates/new', data={'name': 'Forbidden late choice'},
                           follow_redirects=True)
    assert b'Candidates cannot be added after voting has begun' in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Candidate)) == 3
        assert load_verified_election_ballots(1)[1] == [[2, 1, 3]]


@pytest.mark.parametrize('damage', ['tag', 'metadata', 'missing_evidence'])
def test_shared_admin_public_and_confirmation_gates_reject_target_tampering(app, client, login, accepted, damage):
    with app.app_context():
        ballot = db.session.scalar(db.select(Ballot))
        if damage == 'tag':
            db.session.get(BallotEvidence, ballot.id).tag = 'ff' * 32
        elif damage == 'metadata':
            db.session.get(Candidate, 1).description = 'Tampered test description'
        else:
            db.session.delete(db.session.get(BallotEvidence, ballot.id))
        election = db.session.get(Election, 1)
        election.status, election.results_released = 'closed', True
        db.session.commit()
    assert client.get(URL + '/confirmation').status_code == 409
    assert client.get(URL + '/results').status_code == 409
    login(*ADMIN)
    assert client.get('/admin/elections/1/results').status_code == 409


def test_historical_participation_results_and_confirmation_are_preserved_without_migration(
        app, client, login, grant_eligibility):
    with app.app_context():
        historical_vote(user(), db.session.get(Election, 1), [3, 1, 2])
    login()
    assert b'You have voted.' in client.get('/voter/').data
    assert client.get(URL + '/confirmation').status_code == 200
    login(*ADMIN)
    assert b'Total votes recorded: <strong>1</strong>' in client.get('/admin/elections/1/results').data
    grant_eligibility('demo-voter2')
    login('demo-voter2', 'TEST-ONLY-long-voter2-pass')
    response = client.get(URL)
    assert b'temporarily unavailable' in response.data and b'<fieldset disabled>' in response.data
    assert b'<button class="btn btn-primary my-3">Submit vote</button>' not in response.data
    assert client.post(URL, data=RANKS).status_code == 409
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 1
        assert db.session.scalar(db.select(db.func.count()).select_from(Ballot)) == 0


def test_mixed_legacy_and_separated_content_never_returns_partial_results(app, accepted):
    with app.app_context():
        db.session.add(Vote(user_id=user('demo-voter2').id, election_id=1, candidate_id=1))
        db.session.commit()
        with pytest.raises(StoredBallotIntegrityError):
            load_verified_election_ballots(1)
        db.session.rollback()
