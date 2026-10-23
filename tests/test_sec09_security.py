"""SEC-09 adversarial HTTP evidence, independent connections and verified tallies.

Use actual login/MFA and rendered forms. Raw POSTs preserve missing, repeated
and malicious fields. Races meet before SQLite's first write lock, never after
one worker owns it; no sleeps or shared DBAPI connections coordinate acceptance.
"""
from datetime import date, datetime, timedelta, timezone
import json

import pytest
from sqlalchemy import inspect
from werkzeug.datastructures import MultiDict

from evp.extensions import db
from evp.models import (
    AuditLog, AuthenticatedSession, BallotIntegrity, BallotReview, Candidate,
    Election, ElectionEligibility, SyntheticCitizenProfile, SyntheticElector,
    User, Vote, VotePreference, VoterElectionApproval, VoterParticipation,
    VoterRegistryLink, VotingAuthorisation,
)
from evp.services import audit, sessions, voting_authorisation as va
from evp.services.ballot_submission import AlreadyVoted, accept_ballot, prepare_ballot
from evp.services.ballot_verification import load_verified_election_ballots
from evp.services.voting import election_result
from tests.ballot_helpers import review_fields
from tests.conftest import complete_mfa
from tests.test_sec02_security import coordinated_acceptance, run_workers
# Explicitly reuse real-form fixtures, not a client that fills credentials in.
from tests.test_sec09_integration import URL, RANKS, ballot, reviewed


def identity(browser):
    with browser.session_transaction() as state:
        return dict(user_id=state['user_id'], election_id=1,
                    session_token=state['auth_session_token'])


def login_browser(app, username='demo-voter2'):
    browser = app.test_client()
    response = browser.post('/login', data={
        'username': username,
        'password': f'TEST-ONLY-long-{username.removeprefix("demo-")}-pass',
    }, follow_redirects=True)
    assert response.request.path in ('/mfa', '/mfa/setup')
    # As with the existing login fixture, reset only test MFA replay state so
    # repeated real logins need not wait for another TOTP time step.
    response = complete_mfa(app, browser, username)
    assert response.status_code == 200 and response.request.path == '/voter/'
    return browser


def review(browser, url=URL, ranks=None):
    page = browser.get(url)
    assert page.status_code == 200
    fields = review_fields(page)
    assert set(fields) == {'csrf_token', 'authorisation_token'}
    response = browser.post(url, data=fields | (ranks or RANKS))
    assert response.status_code == 200
    result = review_fields(response)
    assert set(result) == {'csrf_token', 'authorisation_token', 'payload', 'tag'}
    return result


def assert_storage(app, accepted, *, reviews=None, states=None):
    # Inspect a fresh connection: failed HTTP requests must already have rolled
    # back; successful responses must already have committed every domain.
    with app.app_context():
        with db.engine.connect() as connection:
            for model, expected in ((Vote, accepted), (VotePreference, 3 * accepted),
                                    (BallotIntegrity, accepted), (VoterParticipation, accepted)):
                assert connection.scalar(db.select(db.func.count()).select_from(model)) == expected
            if reviews is not None:
                assert connection.scalar(db.select(db.func.count()).select_from(BallotReview)) == reviews
            if states is not None:
                assert sorted(connection.scalars(db.select(VotingAuthorisation.state))) == sorted(states)
            assert connection.exec_driver_sql('PRAGMA integrity_check').scalar_one() == 'ok'
            assert connection.exec_driver_sql('PRAGMA foreign_key_check').all() == []


def assert_verified_tally(app, rankings):
    with app.app_context():
        _, stored = load_verified_election_ballots(1)
        assert sorted(stored) == sorted(rankings)
        result = election_result(db.session.get(Election, 1))
        assert result['total'] == len(rankings)
        assert result['first_choices'] == {
            candidate: sum(ranking[0] == candidate for ranking in rankings)
            for candidate in (1, 2, 3)
        }
        assert audit.verify_chain().ok


def test_sequential_replay_and_restored_cookie_count_once(app, client, reviewed):
    cookie = client.get_cookie('session').value
    assert client.post(URL + '/confirm', data=reviewed).status_code == 302
    for browser in (client, app.test_client()):
        browser.set_cookie('session', cookie)
        for _ in range(3):
            assert browser.post(URL + '/confirm', data=reviewed).status_code == 409
    assert_storage(app, 1, reviews=0, states=['consumed'])
    assert_verified_tally(app, [[2, 1, 3]])


def test_relogin_does_not_restore_consumed_permission(app, client, login, reviewed):
    assert client.post(URL + '/confirm', data=reviewed).status_code == 302
    client.post('/logout')
    login()
    fresh_csrf = review_fields(client.get('/password'))['csrf_token']
    assert client.post(URL + '/confirm', data=reviewed | {'csrf_token': fresh_csrf}).status_code == 409
    assert 'authorisation_token' not in review_fields(client.get(URL))
    assert_storage(app, 1, reviews=0, states=['consumed'])
    assert_verified_tally(app, [[2, 1, 3]])


def test_consumed_permission_is_independent_of_friendly_duplicate_check(app, client, reviewed, monkeypatch):
    owner = identity(client)
    with client.session_transaction() as state:
        binding = state['ballot_binding']
    assert client.post(URL + '/confirm', data=reviewed).status_code == 302
    with app.app_context():
        # Fault injection isolates SEC-09 from SEC-02's Python lookup. A fresh
        # valid SEC08 review cannot revive an already consumed authorisation.
        monkeypatch.setattr('evp.services.ballot_submission.has_participated', lambda *_: False)
        envelope, _ = prepare_ballot(owner['user_id'], 1, [1, 2, 3], binding)
        with pytest.raises(va.AuthorisationDenied):
            accept_ballot(owner['user_id'], 1, **envelope, session_binding=binding,
                          session_token=owner['session_token'],
                          authorisation_token=reviewed['authorisation_token'])
    assert_storage(app, 1, reviews=1, states=['consumed'])
    assert_verified_tally(app, [[2, 1, 3]])


@pytest.mark.parametrize('retirement', ['expired', 'revoked'])
def test_retired_permission_rejected_then_replaced_without_extra_vote(app, client, reviewed, monkeypatch, retirement):
    owner = identity(client)
    with app.app_context():
        deadline = db.session.scalar(db.select(VotingAuthorisation.expires_at))
        if retirement == 'revoked':
            va.revoke_authorisation(**owner, token=reviewed['authorisation_token'])
    if retirement == 'expired':
        # Isolate SEC-09 expiry while the SEC08 review and SEC-05 session clocks
        # remain valid. No real waiting or client-controlled timestamp is used.
        monkeypatch.setattr(va, 'utc_now', lambda: datetime.fromtimestamp(deadline, timezone.utc))
    response = client.post(URL + '/confirm', data=reviewed)
    assert response.status_code == 400 and b'authorisation' in response.data
    assert_storage(app, 0, reviews=1, states=['active' if retirement == 'expired' else 'revoked'])
    fresh = review(client)
    assert fresh['authorisation_token'] != reviewed['authorisation_token']
    assert client.post(URL + '/confirm', data=reviewed).status_code == 400
    assert client.post(URL + '/confirm', data=fresh).status_code == 302
    assert client.post(URL + '/confirm', data=fresh).status_code == 409
    assert_storage(app, 1, reviews=0, states=['consumed'])
    assert_verified_tally(app, [[2, 1, 3]])


def test_wrong_election_token_fails_with_correct_election_review(app, client, reviewed, grant_eligibility):
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == 'admin'))
        election = Election(title='SEC09 synthetic scope check', status='open', creator=admin)
        election.candidates = [Candidate(name='Fictional other choice')]
        db.session.add(election)
        db.session.commit()
        election_id, candidate_id = election.id, election.candidates[0].id
    grant_eligibility('demo-voter1', election_id)
    url = f'/voter/elections/{election_id}'
    correct = review(client, url, {f'rank_{candidate_id}': '1'})
    wrong = correct | {'authorisation_token': reviewed['authorisation_token']}
    assert client.post(url + '/confirm', data=wrong).status_code == 400
    # Both scoped permissions remain active; only the correct one is accepted.
    with app.app_context():
        assert list(db.session.scalars(db.select(Vote.id))) == []
        assert list(db.session.scalars(db.select(VotingAuthorisation.state))) == ['active', 'active']
    assert client.post(url + '/confirm', data=correct).status_code == 302
    # SEC07 cleared the transient review binding. Reopen/review election 1.
    fresh_first = review(client)
    assert client.post(URL + '/confirm', data=fresh_first).status_code == 302
    with app.app_context():
        assert load_verified_election_ballots(election_id)[1] == [[candidate_id]]
    assert_verified_tally(app, [[2, 1, 3]])


@pytest.mark.parametrize('claim_channel', ['none', 'form', 'query', 'header', 'cookie'])
def test_other_voter_token_and_client_claims_cannot_override_owner(app, client, reviewed, grant_eligibility, claim_channel):
    grant_eligibility('demo-voter2')
    other = login_browser(app)
    own = review(other, ranks={'rank_1': '1', 'rank_2': '2', 'rank_3': '3'})
    claims = {'user_id': str(identity(client)['user_id']), 'elector_reference': 'DEMO-ELECTOR-001'}
    wrong = own | {'authorisation_token': reviewed['authorisation_token']}
    kwargs = {}
    if claim_channel == 'form':
        wrong |= claims
    elif claim_channel == 'query':
        kwargs['query_string'] = claims
    elif claim_channel == 'header':
        kwargs['headers'] = {'X-User-ID': claims['user_id'], 'X-Elector-Reference': claims['elector_reference']}
    elif claim_channel == 'cookie':
        for key, value in claims.items():
            other.set_cookie(key, value)
    assert other.post(URL + '/confirm', data=wrong, **kwargs).status_code == 400
    assert_storage(app, 0, reviews=2, states=['active', 'active'])
    assert other.post(URL + '/confirm', data=own).status_code == 302
    assert client.post(URL + '/confirm', data=reviewed).status_code == 302
    assert_storage(app, 2, reviews=0, states=['consumed', 'consumed'])
    assert_verified_tally(app, [[1, 2, 3], [2, 1, 3]])


def test_other_session_permission_fails_even_with_valid_own_sec08_review(app, client, reviewed):
    owner = identity(client)
    other = login_browser(app, 'demo-voter1')
    current = review(other)
    with client.session_transaction() as state:
        binding = state['ballot_binding']
    with app.app_context():
        envelope, _ = prepare_ballot(owner['user_id'], 1, [2, 1, 3], binding)
    # The MAC, CSRF and voter identity match browser 1; only the SEC-09 session
    # binding is wrong. Browser 2's current permission must remain usable.
    wrong = reviewed | envelope | {'authorisation_token': current['authorisation_token']}
    assert client.post(URL + '/confirm', data=wrong).status_code == 400
    assert_storage(app, 0, reviews=1, states=['active'])
    page = other.post(URL, data=RANKS | {key: current[key] for key in ('csrf_token', 'authorisation_token')})
    fresh = review_fields(page)
    assert other.post(URL + '/confirm', data=fresh).status_code == 302
    assert_storage(app, 1, reviews=0, states=['consumed'])


@pytest.mark.parametrize('phase', ['review', 'confirm'])
@pytest.mark.parametrize('damage', ['duplicate_same', 'duplicate_different', 'unicode', 'oversized', 'trailing_newline'])
def test_ambiguous_and_malformed_bearers_never_consume_permission(app, client, reviewed, phase, damage):
    fields = MultiDict(reviewed if phase == 'confirm' else RANKS | {
        key: reviewed[key] for key in ('csrf_token', 'authorisation_token')})
    if damage.startswith('duplicate'):
        fields.add('authorisation_token', reviewed['authorisation_token'] if damage == 'duplicate_same' else '0' * 64)
    else:
        fields['authorisation_token'] = {'unicode': 'é' * 64, 'oversized': 'a' * 2048,
                                        'trailing_newline': reviewed['authorisation_token'] + '\n'}[damage]
    assert client.post(URL + ('/confirm' if phase == 'confirm' else ''), data=fields).status_code == 400
    assert_storage(app, 0, reviews=1, states=['active'])
    assert client.post(URL + '/confirm', data=reviewed).status_code == 302
    assert_verified_tally(app, [[2, 1, 3]])


@pytest.mark.parametrize('revocation', ['approval', 'registry', 'active', 'enrolled', 'citizenship', 'age', 'link'])
def test_eligibility_revalidated_at_http_confirmation(app, client, reviewed, revocation):
    owner = identity(client)
    with app.app_context():
        if revocation == 'approval':
            db.session.get(VoterElectionApproval, (owner['user_id'], 1)).approved = False
        elif revocation == 'registry':
            db.session.scalar(db.select(ElectionEligibility).where(
                ElectionEligibility.elector_reference == 'DEMO-ELECTOR-001',
                ElectionEligibility.election_id == 1)).eligible = False
        elif revocation in ('active', 'enrolled'):
            setattr(db.session.get(SyntheticElector, 'DEMO-ELECTOR-001'), revocation, False)
        elif revocation in ('citizenship', 'age'):
            profile = db.session.get(SyntheticCitizenProfile, 'DEMO-ELECTOR-001')
            if revocation == 'citizenship':
                profile.is_citizen = False
            else:
                profile.date_of_birth = date(2020, 1, 1)
        else:
            db.session.delete(db.session.get(VoterRegistryLink, owner['user_id']))
        db.session.commit()
    assert client.post(URL + '/confirm', data=reviewed).status_code == 403
    assert client.get(URL).status_code == 403
    assert_storage(app, 0, reviews=1, states=['active'])


def test_expired_session_cannot_use_still_valid_permission(app, client, login, monkeypatch):
    app.config['VOTING_AUTHORISATION_TTL_SECONDS'] = 900
    login()
    fields = review(client)
    owner = identity(client)
    with app.app_context():
        session_row = db.session.scalar(db.select(AuthenticatedSession).where(
            AuthenticatedSession.user_id == owner['user_id']))
        deadline = sessions._utc(session_row.last_activity_at) + timedelta(seconds=600)
        assert db.session.scalar(db.select(VotingAuthorisation.expires_at)) > int(deadline.timestamp())
    monkeypatch.setattr(sessions, 'utc_now', lambda: deadline)
    response = client.post(URL + '/confirm', data=fields)
    assert response.status_code == 302 and response.headers['Location'] == '/login'
    assert_storage(app, 0, reviews=1, states=['active'])


def test_trusted_role_change_denies_previous_voter_form(app, client, reviewed):
    owner = identity(client)
    with app.app_context():
        db.session.get(User, owner['user_id']).role = 'admin'
        db.session.commit()
    assert client.post(URL + '/confirm', data=reviewed).status_code == 403
    assert client.get(URL).status_code == 403
    assert_storage(app, 0, reviews=1, states=['active'])


@pytest.mark.parametrize('workers', [2, 4])
def test_concurrent_same_permission_counts_exactly_once(app, client, reviewed, workers):
    cookie = client.get_cookie('session').value
    browsers = [app.test_client() for _ in range(workers)]
    for browser in browsers:
        browser.set_cookie('session', cookie)
    with coordinated_acceptance(app, workers):
        results = run_workers(lambda index: browsers[index].post(URL + '/confirm', data=reviewed).status_code, workers)
    assert sorted(results) == [302] + [409] * (workers - 1)
    assert_storage(app, 1, reviews=0, states=['consumed'])
    assert_verified_tally(app, [[2, 1, 3]])


@pytest.mark.parametrize('retirement', ['expired', 'revoked', 'replaced'])
def test_concurrent_retired_permission_never_accepts(app, client, reviewed, monkeypatch, retirement):
    owner = identity(client)
    if retirement == 'replaced':
        client.get(URL)
    else:
        with app.app_context():
            if retirement == 'revoked':
                va.revoke_authorisation(**owner, token=reviewed['authorisation_token'])
            else:
                deadline = db.session.scalar(db.select(VotingAuthorisation.expires_at))
                monkeypatch.setattr(va, 'utc_now', lambda: datetime.fromtimestamp(deadline, timezone.utc))
    cookie = client.get_cookie('session').value
    browsers = [app.test_client(), app.test_client()]
    for browser in browsers:
        browser.set_cookie('session', cookie)
    with coordinated_acceptance(app, 2):
        outcomes = run_workers(lambda index: browsers[index].post(URL + '/confirm', data=reviewed).status_code, 2)
    assert outcomes == [400, 400]
    assert_storage(app, 0, reviews=1, states=['revoked' if retirement == 'revoked' else 'active'])
    assert_verified_tally(app, [])


def test_distinct_eligible_voters_can_accept_concurrently(app, client, reviewed, grant_eligibility):
    grant_eligibility('demo-voter2')
    other = login_browser(app)
    second = review(other, ranks={'rank_1': '1', 'rank_2': '2', 'rank_3': '3'})
    browsers, envelopes = [client, other], [reviewed, second]
    with coordinated_acceptance(app, 2):
        results = run_workers(lambda index: browsers[index].post(URL + '/confirm', data=envelopes[index]).status_code, 2)
    assert results == [302, 302]
    assert_storage(app, 2, reviews=0, states=['consumed', 'consumed'])
    assert_verified_tally(app, [[1, 2, 3], [2, 1, 3]])


@pytest.mark.parametrize('competing_operation', ['revoke', 'replace'])
def test_retirement_acceptance_race_has_one_atomic_outcome(app, client, reviewed, competing_operation):
    owner = identity(client)
    def compete(index):
        if index == 0:
            return client.post(URL + '/confirm', data=reviewed).status_code
        with app.app_context():
            try:
                if competing_operation == 'revoke':
                    va.revoke_authorisation(**owner, token=reviewed['authorisation_token'])
                    return 'revoked'
                return va.issue_authorisation(**owner)
            except (AlreadyVoted, va.AuthorisationDenied):
                return 'retirement_denied'
    with coordinated_acceptance(app, 2):
        accepted, retirement = run_workers(compete, 2)
    if accepted == 302:
        assert retirement == 'retirement_denied'
        assert_storage(app, 1, reviews=0, states=['consumed'])
    else:
        assert accepted == 400
        assert_storage(app, 0, reviews=1, states=['revoked' if competing_operation == 'revoke' else 'active'])
        if competing_operation == 'revoke':
            assert retirement == 'revoked'
        else:
            assert isinstance(retirement, va.IssuedAuthorisation)
            assert client.post(URL + '/confirm', data=reviewed | {'authorisation_token': retirement.token}).status_code == 302
            assert_storage(app, 1, reviews=0, states=['consumed'])


@pytest.mark.parametrize('operation,table', [('UPDATE', 'voting_authorisation'),
                                            ('UPDATE', 'ballot_review'), ('DELETE', 'ballot_review')])
def test_acceptance_write_failures_restore_all_domains(app, client, reviewed, operation, table):
    with app.app_context():
        with db.engine.begin() as connection:
            connection.exec_driver_sql(f'CREATE TRIGGER sec09_atomic_failure BEFORE {operation} ON {table} '
                                       "BEGIN SELECT RAISE(ABORT, 'SEC09 synthetic failure'); END")
    assert client.post(URL + '/confirm', data=reviewed).status_code == 503
    assert_storage(app, 0, reviews=1, states=['active'])
    with app.app_context():
        with db.engine.begin() as connection:
            connection.exec_driver_sql('DROP TRIGGER sec09_atomic_failure')
    assert client.post(URL + '/confirm', data=reviewed).status_code == 302
    assert_storage(app, 1, reviews=0, states=['consumed'])
    assert_verified_tally(app, [[2, 1, 3]])


def test_rejected_and_accepted_requests_expose_no_authorisation_bridge(app, client, reviewed, caplog):
    token = reviewed['authorisation_token']
    digest = va.token_digest(token)
    rejected = client.post(URL + '/confirm', data=reviewed | {'authorisation_token': '0' * 64})
    assert rejected.status_code == 400
    accepted = client.post(URL + '/confirm', data=reviewed)
    assert accepted.status_code == 302
    with app.app_context():
        ballot_text = repr([db.session.execute(db.select(model.__table__)).all()
                           for model in (Vote, VotePreference, BallotIntegrity)])
        identity_text = repr([db.session.execute(db.select(model.__table__)).all()
                             for model in (VoterParticipation, VotingAuthorisation, AuditLog)])
        vote = db.session.scalar(db.select(Vote))
        assert vote.id not in identity_text and vote.receipt_id not in identity_text
        events = db.session.scalars(db.select(AuditLog).where(
            AuditLog.action == 'voting.authorisation_rejected')).all()
        assert len(events) == 1
        assert events[0].actor_id is None and events[0].source_ip is None
        assert json.loads(events[0].details) == {'reason': 'invalid_or_expired_authorisation'}
        audit_text = repr([db.session.execute(db.select(AuditLog.__table__)).all()])
        schema = inspect(db.engine)
        for model in (Vote, VotePreference, BallotIntegrity):
            assert not {fk['referred_table'] for fk in schema.get_foreign_keys(model.__tablename__)} & {
                'user', 'authenticated_session', 'voting_authorisation', 'voter_participation'}
        assert audit.verify_chain().ok
    serializer = app.session_interface.get_signing_serializer(app)
    cookie = json.dumps(serializer.loads(client.get_cookie('session').value))
    public = repr(dict(accepted.headers)) + rejected.get_data(as_text=True) + cookie + caplog.text
    for secret in (token, digest):
        assert secret not in ballot_text + audit_text + public
    for name in ('Alex Example', 'Blair Example', 'Casey Example'):
        assert name not in audit_text + caplog.text + rejected.get_data(as_text=True)


@pytest.mark.parametrize('key', ['authorisation_token', 'token_digest', 'session_digest', 'authorisation_digest'])
def test_audit_refuses_authorisation_secret_fields(app, key):
    with app.app_context():
        before = audit.verify_chain().head_sequence
        with pytest.raises(audit.AuditLogError):
            audit.record('voting.authorisation_rejected', 'denied', details={key: 'TEST-ONLY-secret-value'})
        db.session.rollback()
        assert audit.verify_chain().head_sequence == before


def test_audit_outage_rejects_safely_and_keeps_permission_retryable(app, client, reviewed, monkeypatch):
    def unavailable(*args, **kwargs):
        raise audit.AuditLogError('TEST-ONLY internal audit error')
    with monkeypatch.context() as patch:
        patch.setattr(audit, 'record', unavailable)
        response = client.post(URL + '/confirm', data=reviewed | {'authorisation_token': '0' * 64})
    assert response.status_code == 503
    assert b'internal audit error' not in response.data
    assert_storage(app, 0, reviews=1, states=['active'])
    assert client.post(URL + '/confirm', data=reviewed).status_code == 302
    assert_verified_tally(app, [[2, 1, 3]])
