"""SEC08 increment 2: HTTP review/confirm boundary and atomic accepted storage."""
import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.datastructures import MultiDict

from evp.extensions import db
from evp.models import (
    AuditLog, Ballot, BallotEvidence, BallotIntegrity, BallotPreference, BallotReview,
    Candidate, Election, User, Vote, VotePreference, VoterParticipation,
)
from evp.services import audit, ballot_integrity as integrity
from evp.services.ballot_submission import (
    BallotConflict, accept_identity_separated_ballot as accept_ballot,
    prepare_identity_separated_ballot as prepare_ballot,
)
from evp.services.voting import cast_vote
from tests.ballot_helpers import review_fields, current_candidate_digest

URL = '/voter/elections/1'
RANKS = {'rank_1': '2', 'rank_2': '1', 'rank_3': '3'}


@pytest.fixture
def reviewed(client, login):
    login()
    response = client.post(URL, data=RANKS)
    assert response.status_code == 200
    assert b'Review your ballot' in response.data
    return review_fields(response)


def assert_unaccepted(app):
    with app.app_context():
        for model in (Ballot, BallotPreference, BallotEvidence, VoterParticipation, Vote, VotePreference, BallotIntegrity):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0


def test_review_acceptance_and_storage_evidence(app, client, reviewed):
    assert_unaccepted(app)
    response = client.post(URL + '/confirm', data=reviewed, follow_redirects=True)
    assert response.request.path == URL + '/confirmation'
    with app.app_context():
        vote = db.session.scalar(db.select(Ballot))
        evidence = db.session.get(BallotEvidence, vote.id)
        assert db.session.scalar(db.select(BallotReview)) is None
        assert db.session.scalar(db.select(VoterParticipation)) is not None
        expected = dict(ballot_id=vote.id, election_id=vote.election_id,
            ranking=[p.candidate_id for p in vote.preferences], first_choice_id=vote.candidate_id,
            candidate_set_digest=current_candidate_digest(1))
        assert integrity.verify_identity_separated_storage(
            expected, version=evidence.version, key_id=evidence.key_id, tag=evidence.tag) == (2, 1, 3)
        assert db.session.scalar(db.select(db.func.count(BallotEvidence.ballot_id))) == 1


def test_review_shows_signed_order_and_no_cache(app, client, login):
    login()
    response = client.post(URL, data=RANKS)
    assert response.data.index(b'<li>Blair Example') < response.data.index(b'<li>Alex Example')
    assert response.headers['Cache-Control'] == 'no-store'
    assert response.headers['Referrer-Policy'] == 'no-referrer'
    assert_unaccepted(app)


@pytest.mark.parametrize('change', [
    {'ranking': [1, 2, 3]}, {'election_id': 2}, {'voter_id': 3},
    {'session_binding': 'ab' * 32}, {'nonce': 'cd' * 32},
    {'candidate_set_digest': 'ef' * 32}, {'version': 3}, {'key_id': 'unknown'},
])
def test_modified_envelope_not_accepted(app, client, reviewed, change):
    payload = json.loads(reviewed['payload']) | change
    modified = {**reviewed, 'payload': json.dumps(payload, sort_keys=True, separators=(',', ':'))}
    response = client.post(URL + '/confirm', data=modified)
    assert response.status_code == 400
    assert b'could not be verified' in response.data
    assert reviewed['tag'].encode() not in response.data
    assert_unaccepted(app)


@pytest.mark.parametrize('form', [{}, RANKS, {'payload': '{}'},
    {'payload': '{}', 'tag': '00' * 32, 'rank_1': '1'},
    MultiDict([('payload', '{}'), ('payload', '{}'), ('tag', '00' * 32)])])
def test_unsigned_or_ambiguous_confirmation_rejected(app, client, login, form):
    login()
    assert client.post(URL + '/confirm', data=form).status_code == 400
    assert_unaccepted(app)


def test_oversized_request_rejected_before_acceptance(app, client, login):
    login()
    response = client.post(URL + '/confirm', data='x' * 262145, content_type='application/x-www-form-urlencoded')
    assert response.status_code == 413
    assert_unaccepted(app)


def test_expiry_rejected_without_consuming_review(app, client, reviewed, monkeypatch):
    expires = json.loads(reviewed['payload'])['expires_at']
    monkeypatch.setattr('evp.services.ballot_submission.time.time', lambda: expires)
    assert client.post(URL + '/confirm', data=reviewed).status_code == 400
    assert_unaccepted(app)
    with app.app_context():
        assert not db.session.scalar(db.select(BallotReview)).consumed


def test_new_review_invalidates_old_even_with_old_cookie(app, client, reviewed):
    old_cookie = client.get_cookie('session').value
    current = review_fields(client.post(URL, data={'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}))
    client.set_cookie('session', old_cookie)
    assert client.post(URL + '/confirm', data=reviewed).status_code == 400
    assert_unaccepted(app)
    assert client.post(URL + '/confirm', data=current).status_code == 302


def test_replay_is_not_accepted_twice(app, client, reviewed):
    assert client.post(URL + '/confirm', data=reviewed).status_code == 302
    assert client.post(URL + '/confirm', data=reviewed).status_code == 409
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Ballot.id))) == 1
        assert db.session.scalar(db.select(db.func.count(BallotEvidence.ballot_id))) == 1


def test_cross_voter_or_new_session_rejected(app, client, login, reviewed, grant_eligibility):
    grant_eligibility('demo-voter2')
    login('demo-voter2', 'TEST-ONLY-long-voter2-pass')
    assert client.post(URL + '/confirm', data=reviewed).status_code == 400
    login()
    assert client.post(URL + '/confirm', data=reviewed).status_code == 400
    assert_unaccepted(app)


def test_cross_election_rejected(app, client, reviewed, grant_eligibility):
    with app.app_context():
        other = Election(title='Other', created_by=1, status='open')
        db.session.add(other)
        db.session.flush()
        db.session.add(Candidate(name='Other candidate', election=other))
        db.session.commit()
        other_id = other.id
    # SEC-01 permission must pass so this specifically exercises SEC08 context binding.
    grant_eligibility('demo-voter1', other_id)
    assert client.post(f'/voter/elections/{other_id}/confirm', data=reviewed).status_code == 400
    assert_unaccepted(app)


def test_closed_election_after_review_rejected(app, client, reviewed):
    with app.app_context():
        db.session.get(Election, 1).status = 'closed'
        db.session.commit()
    assert client.post(URL + '/confirm', data=reviewed).status_code == 409
    assert_unaccepted(app)


def test_candidate_change_invalidates_review(app, client, reviewed):
    with app.app_context():
        db.session.add(Candidate(name='New before first vote', election_id=1))
        db.session.commit()
    assert client.post(URL + '/confirm', data=reviewed).status_code == 400
    assert_unaccepted(app)


def test_no_server_review_or_direct_unsigned_service_bypass(app):
    with app.app_context():
        voter = db.session.get(User, 2)
        election = db.session.get(Election, 1)
        with pytest.raises(integrity.BallotIntegrityError):
            cast_vote(voter, election, [1, 2, 3])
        import time
        now = int(time.time())
        binding = integrity.new_nonce()
        envelope = integrity.seal_submission(dict(election_id=1, voter_id=voter.id,
            ranking=[1, 2, 3], candidate_set_digest=current_candidate_digest(1),
            issued_at=now, expires_at=now + 300, session_binding=binding, nonce=integrity.new_nonce()))
        with pytest.raises(integrity.BallotIntegrityError):
            cast_vote(voter, election, **envelope, session_binding=binding)
    assert_unaccepted(app)


def test_configuration_failure_is_operational_and_not_acceptance(app, client, reviewed):
    app.config['BALLOT_INTEGRITY_KEY'] = None
    assert client.post(URL + '/confirm', data=reviewed).status_code == 503
    assert_unaccepted(app)


def test_failed_commit_rolls_back_vote_evidence_and_nonce_then_retry_succeeds(app, client, reviewed, monkeypatch):
    with app.app_context():
        original = db.session.commit

        def broken_commit():
            db.session.flush()
            raise SQLAlchemyError('do not expose this database exception')

        monkeypatch.setattr(db.session, 'commit', broken_commit)
        response = client.post(URL + '/confirm', data=reviewed)
        assert response.status_code == 503
        assert b'database exception' not in response.data
        assert db.session.scalar(db.select(Ballot)) is None
        assert db.session.scalar(db.select(BallotEvidence)) is None
        assert not db.session.scalar(db.select(BallotReview)).consumed
        monkeypatch.setattr(db.session, 'commit', original)
    assert client.post(URL + '/confirm', data=reviewed).status_code == 302


def test_evidence_signing_failure_rolls_back_acceptance(app, client, reviewed, monkeypatch):
    def broken_signing(fields):
        raise integrity.BallotIntegrityConfigurationError()
    monkeypatch.setattr(integrity, 'seal_identity_separated_storage', broken_signing)
    assert client.post(URL + '/confirm', data=reviewed).status_code == 503
    assert_unaccepted(app)
    with app.app_context():
        assert not db.session.scalar(db.select(BallotReview)).consumed


def test_failed_verification_event_has_no_ballot_user_or_ip(app, client, reviewed):
    response = client.post(URL + '/confirm', data={**reviewed, 'tag': '00' * 32})
    assert response.status_code == 400
    with app.app_context():
        [entry] = db.session.scalars(db.select(AuditLog).where(
            AuditLog.action == 'integrity.submission_rejected')).all()
        assert entry.actor_id is None and entry.actor_username is None
        assert entry.source_ip is None
        assert entry.target_type == 'election' and entry.target_id == 1
        assert json.loads(entry.details) == {'reason': 'verification_failed'}
        assert audit.verify_chain().ok
        text = repr(db.session.execute(db.text('SELECT * FROM audit_log')).all())
        assert reviewed['tag'] not in text and reviewed['payload'] not in text


def test_audit_failure_cannot_allow_invalid_ballot(app, client, reviewed, monkeypatch):
    def broken_record(*args, **kwargs):
        raise audit.AuditLogError('failure')
    monkeypatch.setattr(audit, 'record', broken_record)
    assert client.post(URL + '/confirm', data={**reviewed, 'tag': '00' * 32}).status_code == 503
    assert_unaccepted(app)


def test_concurrent_confirmations_accept_once(app):
    with app.app_context():
        binding = integrity.new_nonce()
        voter = db.session.scalar(db.select(User).where(User.username == 'demo-voter1'))
        user_id = voter.id
        envelope, _ = prepare_ballot(user_id, 1, [1, 2, 3], binding)

    def accept():
        with app.app_context():
            try:
                accept_ballot(user_id, 1, **envelope, session_binding=binding)
                return 'accepted'
            except BallotConflict:
                return 'conflict'
            finally:
                db.session.remove()

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert sorted(workers.map(lambda _: accept(), range(2))) == ['accepted', 'conflict']
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Ballot.id))) == 1
        assert db.session.scalar(db.select(db.func.count(BallotEvidence.ballot_id))) == 1


def test_independently_resigned_payload_must_match_current_review(app, client, reviewed):
    # Even a correctly signed payload is not sufficient without matching the
    # exact review issued by the preparation service (defence against bypasses).
    with app.app_context():
        fields = json.loads(reviewed['payload'])
        fields.pop('version')
        fields.pop('key_id')
        fields['ranking'] = [1, 2, 3]
        replacement = integrity.seal_submission(fields)
    assert client.post(URL + '/confirm', data=replacement).status_code == 400
    assert_unaccepted(app)


def test_acceptance_survives_app_restart_with_same_key(app, client, reviewed):
    from evp import create_app
    assert client.post(URL + '/confirm', data=reviewed).status_code == 302
    restarted = create_app({'TESTING': True, 'SECRET_KEY': 'test-only-secret',
        'BALLOT_INTEGRITY_KEY': '11' * 32, 'BALLOT_INTEGRITY_KEY_ID': 'v1',
        'BALLOT_INTEGRITY_VERIFICATION_KEYS': None,
        'SQLALCHEMY_DATABASE_URI': app.config['SQLALCHEMY_DATABASE_URI'],
        'SQLALCHEMY_BINDS': app.config['SQLALCHEMY_BINDS']})
    with restarted.app_context():
        vote = db.session.scalar(db.select(Ballot))
        evidence = db.session.get(BallotEvidence, vote.id)
        expected = dict(ballot_id=vote.id, election_id=vote.election_id,
            ranking=[p.candidate_id for p in vote.preferences], first_choice_id=vote.candidate_id,
            candidate_set_digest=evidence.candidate_set_digest)
        assert integrity.verify_identity_separated_storage(
            expected, version=evidence.version, key_id=evidence.key_id, tag=evidence.tag) == (2, 1, 3)
        assert db.session.scalar(db.select(BallotReview)) is None
        db.session.remove()
        db.engine.dispose()


def test_additive_initialization_preserves_unsigned_data_but_prevents_mixing(app, client, login, grant_eligibility):
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.username == 'demo-voter1'))
        vote = Vote(user_id=voter.id, election_id=1, candidate_id=1)
        vote.preferences = [VotePreference(candidate_id=candidate, rank=candidate) for candidate in (1, 2, 3)]
        db.session.add(vote)
        db.session.commit()
        BallotIntegrity.__table__.drop(db.engine)
        BallotReview.__table__.drop(db.engine)
    assert app.test_cli_runner().invoke(args=['init-db']).exit_code == 0
    grant_eligibility('demo-voter2')
    login('demo-voter2', 'TEST-ONLY-long-voter2-pass')
    response = client.post(URL, data=RANKS)
    assert response.status_code == 409
    assert b'temporarily unavailable' in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1
        assert db.session.scalar(db.select(db.func.count(BallotIntegrity.vote_id))) == 0
        assert db.session.scalar(db.select(db.func.count(BallotReview.user_id))) == 0


def test_confirm_enforces_authentication_and_role(app, client, login, reviewed):
    client.post('/logout')
    assert client.post(URL + '/confirm', data=reviewed).status_code == 302
    login('demo-admin', 'TEST-ONLY-long-admin-pass')
    assert client.post(URL + '/confirm', data=reviewed).status_code == 403
    assert_unaccepted(app)


@pytest.mark.parametrize('field,value', [('nonce_digest', '\u00e9' * 64),
    ('payload_digest', 'invalid'), ('session_binding', '\u20ac' * 64), ('expires_at', 'invalid')])
def test_corrupt_server_review_fails_safely(app, client, reviewed, field, value):
    with app.app_context():
        # Fixed allowlisted identifiers only; values remain bound parameters.
        db.session.execute(db.text(f'UPDATE ballot_review SET {field}=:value'), {'value': value})
        db.session.commit()
    assert client.post(URL + '/confirm', data=reviewed).status_code == 400
    assert_unaccepted(app)


@pytest.mark.parametrize('url', [URL, URL + '/confirm'])
def test_submission_database_outage_does_not_reread_expired_orm(app, client, reviewed, monkeypatch, url):
    def unavailable(*args, **kwargs):
        def must_not_reread(*args, **kwargs):
            raise AssertionError('Error layout attempted another DB query')
        monkeypatch.setattr(db.session, 'execute', must_not_reread)
        raise SQLAlchemyError('private database outage detail')
    if url == URL:
        monkeypatch.setattr('evp.voter.routes.prepare_ballot', unavailable)
        form = RANKS
    else:
        monkeypatch.setattr('evp.voter.routes.cast_vote', unavailable)
        form = reviewed
    response = client.post(url, data=form)
    assert response.status_code == 503
    assert b'private database outage detail' not in response.data
    assert response.headers['Cache-Control'] == 'no-store'


def test_parallel_distinct_reviews_only_current_envelope_is_accepted(app):
    with app.app_context():
        voter_id = db.session.scalar(db.select(User.id).where(User.username == 'demo-voter1'))
    binding = integrity.new_nonce()

    def prepare(ranking):
        with app.app_context():
            try:
                return prepare_ballot(voter_id, 1, ranking, binding)[0]
            finally:
                db.session.remove()

    with ThreadPoolExecutor(max_workers=2) as workers:
        envelopes = list(workers.map(prepare, [[1, 2, 3], [2, 1, 3]]))
    with app.app_context():
        import hashlib
        review = db.session.get(BallotReview, (voter_id, 1))
        current_digest = review.payload_digest
        current = next(item for item in envelopes if hashlib.sha256(item['payload'].encode()).hexdigest() == current_digest)
        old = next(item for item in envelopes if item != current)
        with pytest.raises(integrity.BallotIntegrityError):
            accept_ballot(voter_id, 1, **old, session_binding=binding)
        assert db.session.scalar(db.select(Ballot)) is None
        accept_ballot(voter_id, 1, **current, session_binding=binding)
        assert db.session.scalar(db.select(db.func.count(Ballot.id))) == 1


def test_failed_verification_exposes_no_payload_or_secret_in_response_logs_event(app, client, reviewed, caplog):
    data = json.loads(reviewed['payload'])
    response = client.post(URL + '/confirm', data={**reviewed, 'tag': '00' * 32})
    assert response.status_code == 400
    with app.app_context():
        event = db.session.scalar(db.select(AuditLog).where(AuditLog.action == 'integrity.submission_rejected'))
        fields = {column.name: getattr(event, column.name) for column in AuditLog.__table__.columns}
        text = response.data.decode() + caplog.text + json.dumps(fields)
        for secret in (reviewed['payload'], reviewed['tag'], data['nonce'], data['session_binding'],
                       app.config['BALLOT_INTEGRITY_KEY'], 'Alex Example', 'Blair Example', 'Casey Example'):
            assert secret not in text
        assert fields['actor_id'] is None and fields['source_ip'] is None
