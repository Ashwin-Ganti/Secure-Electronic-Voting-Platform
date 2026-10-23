"""SEC-09 checkpoint 2: trusted lifecycle, real storage and controlled time.

Consumed state is staged only to test terminal-state handling here. HTTP
integration and atomic ballot/token consumption belong to later checkpoints.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
from threading import Barrier, Lock

import pytest
from sqlalchemy import event
from sqlalchemy.exc import SQLAlchemyError

from evp.extensions import db
from evp.models import (
    AuthenticatedSession, BallotIntegrity, BallotReview, Election, User, Vote,
    VoterElectionApproval, VoterParticipation, VotingAuthorisation,
)
from evp.services import audit, passwords, sessions, voting_authorisation as va
from evp.services.ballot_submission import AlreadyVoted, BallotConflict
from evp.services.eligibility import EligibilityDenied


@pytest.fixture
def clock(monkeypatch):
    state = {'now': datetime(2026, 10, 23, tzinfo=timezone.utc)}
    monkeypatch.setattr(va, 'utc_now', lambda: state['now'])
    monkeypatch.setattr(sessions, 'utc_now', lambda: state['now'])
    return state


@pytest.fixture
def identity(app, client, login, clock):
    login()
    with client.session_transaction() as browser:
        result = dict(user_id=browser['user_id'], election_id=1,
                      session_token=browser['auth_session_token'])
    return result


def validate(identity, issued):
    return va.validate_authorisation(**identity, token=issued.token)


def record(identity):
    return db.session.get(VotingAuthorisation, (identity['user_id'], identity['election_id']),
                          populate_existing=True)


def counts():
    return tuple(db.session.scalar(db.select(db.func.count()).select_from(model))
                 for model in (VotingAuthorisation, VoterParticipation, Vote, BallotIntegrity, BallotReview))


def test_fresh_authorisation_committed_as_digest_only(app, identity, clock):
    with app.app_context():
        issued = va.issue_authorisation(**identity)
        assert len(issued.token) == 64 and all(c in '0123456789abcdef' for c in issued.token)
        assert issued.issued_at == int(clock['now'].timestamp())
        assert issued.expires_at - issued.issued_at == 300
        assert issued.token not in repr(issued)
        # A separate connection sees the committed row; neither bearer was stored.
        with db.engine.connect() as connection:
            saved = connection.execute(db.select(VotingAuthorisation.__table__)).mappings().one()
            assert saved['token_digest'] == va.token_digest(issued.token)
            assert saved['session_digest'] == hashlib.sha256(identity['session_token'].encode()).hexdigest()
            assert issued.token not in repr(saved) and identity['session_token'] not in repr(saved)
        assert validate(identity, issued).state == 'active'
        assert counts() == (1, 0, 0, 0, 0)


def test_generation_requests_32_secure_random_bytes(app, identity, monkeypatch):
    original = va.secrets.token_hex
    sizes = []
    def observed(size):
        sizes.append(size)
        return original(size)
    monkeypatch.setattr(va.secrets, 'token_hex', observed)
    with app.app_context():
        first = va.issue_authorisation(**identity)
        second = va.issue_authorisation(**identity)
        assert sizes == [32, 32]
        assert first.token != second.token
        assert va.token_digest(first.token) != hashlib.sha256(first.token.encode()).hexdigest()


@pytest.mark.parametrize('offset,allowed', [(299, True), (300, False), (301, False)])
def test_server_expiry_boundary(app, identity, clock, offset, allowed):
    with app.app_context():
        issued = va.issue_authorisation(**identity)
        clock['now'] += timedelta(seconds=offset)
        if allowed:
            assert validate(identity, issued).state == 'active'
        else:
            with pytest.raises(va.AuthorisationDenied):
                validate(identity, issued)
        assert counts() == (1, 0, 0, 0, 0)


def test_ttl_override_sets_server_deadline(app, identity):
    app.config['VOTING_AUTHORISATION_TTL_SECONDS'] = 45
    with app.app_context():
        issued = va.issue_authorisation(**identity)
        assert issued.expires_at - issued.issued_at == 45


def test_refresh_invalidates_previous_without_extending_window_or_session(app, identity, clock):
    with app.app_context():
        first = va.issue_authorisation(**identity)
        session_id = hashlib.sha256(identity['session_token'].encode()).hexdigest()
        last_activity = db.session.get(AuthenticatedSession, session_id).last_activity_at
        clock['now'] += timedelta(seconds=120)
        app.config['VOTING_AUTHORISATION_TTL_SECONDS'] = 900
        second = va.issue_authorisation(**identity)
        assert (second.issued_at, second.expires_at) == (first.issued_at, first.expires_at)
        with pytest.raises(va.AuthorisationDenied):
            validate(identity, first)
        db.session.rollback()
        assert validate(identity, second).state == 'active'
        assert db.session.get(AuthenticatedSession, session_id).last_activity_at == last_activity
        assert counts() == (1, 0, 0, 0, 0)


@pytest.mark.parametrize('retirement', ['expiry', 'revocation'])
def test_expired_or_revoked_token_can_be_replaced_safely(app, identity, clock, retirement):
    with app.app_context():
        first = va.issue_authorisation(**identity)
        if retirement == 'expiry':
            clock['now'] += timedelta(seconds=300)
        else:
            va.revoke_authorisation(**identity, token=first.token)
            assert record(identity).state == 'revoked'
            clock['now'] += timedelta(seconds=10)
        with pytest.raises(va.AuthorisationDenied):
            validate(identity, first)
        db.session.rollback()
        second = va.issue_authorisation(**identity)
        assert second.token != first.token
        assert second.issued_at == int(clock['now'].timestamp())
        assert second.expires_at == second.issued_at + 300
        with pytest.raises(va.AuthorisationDenied):
            validate(identity, first)
        db.session.rollback()
        assert validate(identity, second).state == 'active'
        assert counts() == (1, 0, 0, 0, 0)


@pytest.mark.parametrize('token', [None, '', 'a' * 63, 'a' * 65, 'A' * 64, 'g' * 64,
                                   'a' * 64 + '\n', 'é' * 64, b'a' * 64, [], 'a' * 100000])
def test_missing_malformed_and_oversized_tokens_rejected(app, identity, token):
    with app.app_context():
        issued = va.issue_authorisation(**identity)
        with pytest.raises(va.AuthorisationDenied):
            va.validate_authorisation(**identity, token=token)
        db.session.rollback()
        assert validate(identity, issued).state == 'active'
        assert counts() == (1, 0, 0, 0, 0)


@pytest.mark.parametrize('change', [dict(election_id=9999), dict(user_id=9999),
                                    dict(user_id=None), dict(user_id=True),
                                    dict(session_token=None), dict(session_token='a' * 64)])
def test_untrusted_scope_cannot_obtain_authorisation(app, identity, change):
    with app.app_context():
        with pytest.raises((va.AuthorisationDenied, BallotConflict)):
            va.issue_authorisation(**(identity | change))
        assert counts() == (0, 0, 0, 0, 0)


@pytest.mark.parametrize('username,password', [('demo-admin', 'TEST-ONLY-long-admin-pass'),
                                               ('demo-voter2', 'TEST-ONLY-long-voter2-pass'),
                                               ('demo-voter3', 'TEST-ONLY-long-voter3-pass')])
def test_admin_ineligible_and_unmapped_accounts_denied(app, client, login, clock, username, password):
    login(username, password)
    with client.session_transaction() as browser:
        identity = dict(user_id=browser['user_id'], election_id=1, session_token=browser['auth_session_token'])
    with app.app_context():
        with pytest.raises((va.AuthorisationDenied, BallotConflict, EligibilityDenied)):
            va.issue_authorisation(**identity)
        assert counts() == (0, 0, 0, 0, 0)


@pytest.mark.parametrize('change', ['closed', 'revoked_eligibility', 'participated', 'expired_session',
                                    'revoked_session', 'old_credential', 'password_update_required'])
def test_current_authority_is_required_for_issuance_and_validation(app, identity, clock, change):
    with app.app_context():
        if change == 'expired_session':
            # Keep the authorisation unexpired while its SEC-05 session expires.
            app.config['VOTING_AUTHORISATION_TTL_SECONDS'] = 900
        issued = va.issue_authorisation(**identity)
        if change == 'closed':
            db.session.get(Election, 1).status = 'closed'
        elif change == 'revoked_eligibility':
            db.session.get(VoterElectionApproval, (identity['user_id'], 1)).approved = False
        elif change == 'participated':
            from evp.services.ballot_submission import prepare_ballot, accept_ballot
            envelope, _ = prepare_ballot(identity['user_id'], 1, [1, 2, 3], 'ab' * 32)
            accept_ballot(identity['user_id'], 1, **envelope, session_binding='ab' * 32,
                          session_token=identity['session_token'], authorisation_token=issued.token)
        elif change == 'expired_session':
            clock['now'] += timedelta(seconds=600)
        elif change == 'revoked_session':
            sessions.revoke_session(identity['session_token'], identity['user_id'])
        elif change == 'old_credential':
            db.session.get(User, identity['user_id']).password_hash = 'TEST-ONLY-changed-hash'
        else:
            user = db.session.get(User, identity['user_id'])
            passwords.assess_password(user, 'DEMO-ONLY-weak')
        db.session.commit()
        before = counts()
        for action in (lambda: va.issue_authorisation(**identity), lambda: validate(identity, issued)):
            with pytest.raises((va.AuthorisationDenied, BallotConflict, EligibilityDenied)):
                action()
            db.session.rollback()
            assert counts() == before
        assert record(identity).token_digest == va.token_digest(issued.token)


def test_consumed_state_never_reopens_even_without_participation(app, identity):
    with app.app_context():
        issued = va.issue_authorisation(**identity)
        record(identity).state = 'consumed'
        db.session.commit()
        with pytest.raises(va.AuthorisationDenied):
            validate(identity, issued)
        db.session.rollback()
        with pytest.raises(va.AuthorisationDenied):
            va.issue_authorisation(**identity)
        assert record(identity).state == 'consumed'
        assert counts() == (1, 0, 0, 0, 0)


def test_wrong_voter_election_and_session_rejected(app, identity, grant_eligibility):
    grant_eligibility('demo-voter2')
    with app.app_context():
        issued = va.issue_authorisation(**identity)
        other = db.session.scalar(db.select(User).where(User.username == 'demo-voter2'))
        # Stage trusted login-equivalent state; HTTP/MFA regression lives elsewhere.
        passwords.assess_password(other, 'TEST-ONLY-long-voter2-pass')
        other_session = sessions.start_session(other.id)
        same_user_session = sessions.start_session(identity['user_id'])
        admin = db.session.scalar(db.select(User.id).where(User.role == 'admin'))
        election = Election(title='Other election', status='open', created_by=admin)
        db.session.add(election)
        db.session.commit()
        election_id = election.id
        other_id = other.id
        db.session.rollback()
    grant_eligibility('demo-voter1', election_id)
    with app.app_context():
        for changed in (dict(user_id=other_id, session_token=other_session),
                        dict(election_id=election_id), dict(session_token=same_user_session)):
            with pytest.raises(va.AuthorisationDenied):
                va.validate_authorisation(**(identity | changed), token=issued.token)
            db.session.rollback()
        assert validate(identity, issued).state == 'active'


def test_new_session_replaces_bearer_without_extending_deadline(app, identity, clock):
    with app.app_context():
        first = va.issue_authorisation(**identity)
        clock['now'] += timedelta(seconds=60)
        new_session = sessions.start_session(identity['user_id'])
        db.session.commit()
        new_identity = identity | {'session_token': new_session}
        second = va.issue_authorisation(**new_identity)
        assert second.expires_at == first.expires_at
        with pytest.raises(va.AuthorisationDenied):
            validate(identity, first)
        db.session.rollback()
        with pytest.raises(va.AuthorisationDenied):
            validate(identity, second)
        db.session.rollback()
        assert validate(new_identity, second).state == 'active'


def test_stale_token_cannot_revoke_replacement(app, identity):
    with app.app_context():
        first = va.issue_authorisation(**identity)
        second = va.issue_authorisation(**identity)
        with pytest.raises(va.AuthorisationDenied):
            va.revoke_authorisation(**identity, token=first.token)
        assert validate(identity, second).state == 'active'


def test_revocation_allowed_after_eligibility_is_removed(app, identity):
    with app.app_context():
        issued = va.issue_authorisation(**identity)
        db.session.get(VoterElectionApproval, (identity['user_id'], 1)).approved = False
        db.session.commit()
        va.revoke_authorisation(**identity, token=issued.token)
        assert record(identity).state == 'revoked'
        assert counts() == (1, 0, 0, 0, 0)


@pytest.mark.parametrize('operation', ['issue', 'replace', 'revoke'])
def test_commit_failure_rolls_back_lifecycle_state(app, identity, monkeypatch, operation):
    with app.app_context():
        issued = va.issue_authorisation(**identity) if operation != 'issue' else None
        def fail_commit():
            db.session.flush()
            raise SQLAlchemyError('TEST-ONLY commit failure')
        with monkeypatch.context() as patch:
            patch.setattr(db.session, 'commit', fail_commit)
            with pytest.raises(SQLAlchemyError):
                if operation == 'revoke':
                    va.revoke_authorisation(**identity, token=issued.token)
                else:
                    va.issue_authorisation(**identity)
        db.session.remove()
        assert counts() == ((0 if operation == 'issue' else 1), 0, 0, 0, 0)
        if issued:
            assert validate(identity, issued).state == 'active'


def test_lifecycle_does_not_emit_secrets_or_touch_audit(app, identity, caplog):
    with app.app_context():
        head = audit.verify_chain().head_sequence
        issued = va.issue_authorisation(**identity)
        digest = record(identity).token_digest
        va.revoke_authorisation(**identity, token=issued.token)
        with pytest.raises(va.AuthorisationDenied) as error:
            validate(identity, issued)
        db.session.rollback()
        text = caplog.text + str(error.value) + repr(issued)
        for value in (issued.token, digest, identity['session_token']):
            assert value not in text
        assert audit.verify_chain().ok
        assert audit.verify_chain().head_sequence == head


def test_concurrent_issuance_keeps_only_last_bearer_on_distinct_connections(app, identity):
    barrier, guard = Barrier(2, timeout=10), Lock()
    connections, threads = set(), set()
    from threading import get_ident
    with app.app_context():
        engine = db.engine
    def before_write(connection, cursor, statement, parameters, context, executemany):
        if not statement.startswith('UPDATE election SET status=election.status'):
            return
        with guard:
            thread = get_ident()
            if thread in threads:
                return
            threads.add(thread)
            connections.add(id(connection.connection.driver_connection))
        barrier.wait()
    def issue():
        with app.app_context():
            return va.issue_authorisation(**identity)
    event.listen(engine, 'before_cursor_execute', before_write)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(issue) for _ in range(2)]
            issued = [future.result(timeout=20) for future in futures]
    finally:
        event.remove(engine, 'before_cursor_execute', before_write)
    assert len(connections) == 2
    with app.app_context():
        valid = 0
        for bearer in issued:
            try:
                validate(identity, bearer)
                valid += 1
            except va.AuthorisationDenied:
                pass
            finally:
                db.session.rollback()
        assert valid == 1
        assert issued[0].expires_at == issued[1].expires_at
        assert counts() == (1, 0, 0, 0, 0)
