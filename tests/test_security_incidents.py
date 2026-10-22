"""Detected failures persist safely, without authenticating or exposing ballots."""
from datetime import datetime, timezone
import json
import logging

import pytest
from sqlalchemy.exc import SQLAlchemyError

from evp.extensions import db
from evp.models import AuditLog, Vote
from evp.security.events import emit
from evp.services import audit
from tests.ballot_helpers import post_ballot

URL = '/voter/elections/1'


def events(caplog):
    return [json.loads(record.message) for record in caplog.records
            if record.name == 'evp.security.events']


@pytest.fixture
def accepted(client, login):
    login()
    assert post_ballot(client, URL, data={'rank_1': '2', 'rank_2': '1', 'rank_3': '3'}).status_code == 302


@pytest.mark.parametrize('statement', [
    "UPDATE candidate SET name='TAMPERED-PRIVATE-CANARY' WHERE id=1",
    "UPDATE ballot_integrity SET tag='TAMPERED-PRIVATE-CANARY'",
    'UPDATE vote SET candidate_id=3',
    'DELETE FROM vote_preference WHERE rank=3',
    'DELETE FROM ballot_integrity',
])
@pytest.mark.parametrize('suffix', ['', '/confirmation'])
def test_post_vote_tampering_creates_private_timestamped_audit(app, client, accepted, caplog, statement, suffix):
    before = datetime.now(timezone.utc)
    with app.app_context():
        db.session.execute(db.text(statement))
        db.session.commit()
    response = client.get(URL + suffix)
    assert response.status_code == 409
    with app.app_context():
        entry = db.session.scalar(db.select(AuditLog).where(AuditLog.action == 'integrity.stored_ballot_failed'))
        assert entry is not None
        assert before <= datetime.fromisoformat(entry.created_at) <= datetime.now(timezone.utc)
        assert entry.actor_id is None and entry.actor_username is None and entry.source_ip is None
        assert entry.target_type == 'election' and entry.target_id == 1
        assert json.loads(entry.details) == {'reason': 'verification_failed'}
        assert audit.verify_chain().ok
        assert 'TAMPERED-PRIVATE-CANARY' not in entry.details
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1
    [event] = [item for item in events(caplog) if item['action'] == 'integrity.stored_ballot_failed']
    assert event['election_id'] == 1 and event['status'] == 409
    assert datetime.fromisoformat(event['detected_at']).utcoffset().total_seconds() == 0
    assert 'TAMPERED-PRIVATE-CANARY' not in json.dumps(events(caplog))


def test_failed_audit_keeps_incident_in_server_log_and_blocks_success(app, client, accepted, monkeypatch, caplog):
    with app.app_context():
        db.session.execute(db.text("UPDATE ballot_integrity SET tag='bad'"))
        db.session.commit()
    def broken(*args, **kwargs):
        raise SQLAlchemyError('DO-NOT-LOG-private-driver-details')
    monkeypatch.setattr(audit, 'record', broken)
    response = client.get(URL)
    assert response.status_code == 503 and b'already voted' not in response.data
    actions = [item['action'] for item in events(caplog)]
    assert actions == ['integrity.stored_ballot_failed', 'audit.persistence_failed']
    assert 'DO-NOT-LOG' not in json.dumps(events(caplog))


def test_incident_rolls_back_unrelated_pending_changes(app, caplog):
    with app.app_context():
        from evp.models import Election
        election = db.session.get(Election, 1)
        original = election.title
        election.title = 'MUST-NOT-COMMIT'
        assert audit.security_failure('integrity.tally_blocked', 'verification_failed', election_id=1)
        assert db.session.get(Election, 1).title == original
        assert audit.verify_chain().ok


def test_csrf_rejection_is_audited_without_token(app, client, caplog):
    response = client.post('/register', data={'csrf_token': 'PRIVATE-TOKEN-CANARY'})
    assert response.status_code == 403
    with app.app_context():
        entry = db.session.scalar(db.select(AuditLog).where(AuditLog.action == 'security.csrf_rejected'))
        assert entry is not None and entry.actor_id is None and entry.source_ip is None
        assert 'PRIVATE-TOKEN' not in entry.details
    assert 'PRIVATE-TOKEN' not in json.dumps(events(caplog))


def test_security_event_interface_refuses_arbitrary_detail_values():
    with pytest.raises(ValueError):
        emit('integrity.tally_blocked', 'a secret payload', 409, 1)
    with pytest.raises(ValueError):
        emit('integrity.tally_blocked', 'verification_failed', 409, 'private-user-id')


def test_verify_ballots_command_audits_tamper_and_returns_failure(app, client, accepted, caplog):
    runner = app.test_cli_runner()
    healthy = runner.invoke(args=['verify-ballots', '--election-id', '1'])
    assert healthy.exit_code == 0 and 'verification passed' in healthy.output
    with app.app_context():
        count_before = db.session.scalar(db.select(db.func.count(AuditLog.id)))
        db.session.execute(db.text("UPDATE candidate SET description='PRIVATE-CHANGED-METADATA' WHERE id=1"))
        db.session.commit()
    failed = runner.invoke(args=['verify-ballots'])
    assert failed.exit_code == 1 and 'integrity failure detected' in failed.output
    assert 'PRIVATE-CHANGED-METADATA' not in failed.output
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(AuditLog.id))) == count_before + 1
        assert audit.verify_chain().ok


def test_normal_post_vote_view_does_not_create_incident(app, client, accepted, caplog):
    with app.app_context():
        before = db.session.scalar(db.select(db.func.count(AuditLog.id)))
    assert client.get(URL).status_code == 200
    assert not events(caplog)
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(AuditLog.id))) == before


def test_unexpected_error_records_sanitized_incident(app, client, caplog, monkeypatch):
    app.config['PROPAGATE_EXCEPTIONS'] = False
    @app.get('/test-only-error')
    def fail():
        raise RuntimeError('PRIVATE-EXCEPTION-CANARY')
    # SEC-04 — Explicitly classify only this test route so the request reaches
    # its deliberate exception. Keep production default-deny enforcement active.
    from evp.security import permissions
    from evp.security.permissions import Access, RoutePolicy
    public = RoutePolicy(access=Access.PUBLIC)
    monkeypatch.setattr(permissions, 'ROUTE_POLICIES', {
        **permissions.ROUTE_POLICIES,
        'fail': {'GET': public, 'HEAD': public,
                 'OPTIONS': RoutePolicy(access=Access.AUTOMATIC_OPTIONS)},
    })
    response = client.get('/test-only-error')
    assert response.status_code == 500 and b'PRIVATE-EXCEPTION' not in response.data
    with app.app_context():
        entry = db.session.scalar(db.select(AuditLog).where(AuditLog.action == 'application.error'))
        assert entry is not None and json.loads(entry.details) == {'reason': 'unhandled_error'}
    assert 'PRIVATE-EXCEPTION' not in json.dumps(events(caplog))


@pytest.mark.parametrize('reason,path,base', [('invalid_host', '/probe', 'https://evil.test'),
    ('plaintext_write', '/probe?private-query', 'http://evp.test:5080')])
def test_transport_rejection_logs_without_flask_or_database(reason, path, base, caplog):
    from tests.test_transport import make_policy_app
    policy_app, reached = make_policy_app()
    response = policy_app.test_client().post(path, base_url=base, data='PRIVATE-BODY-CANARY')
    assert response.status_code in (400, 403) and reached == []
    [event] = events(caplog)
    assert event['action'] == 'transport.request_rejected' and event['reason'] == reason
    text = json.dumps(event)
    assert 'PRIVATE-BODY' not in text and 'private-query' not in text and 'evil.test' not in text


def test_audit_page_can_filter_incidents_without_weakening_chain_verification(app, client, login):
    client.post('/register', data={'csrf_token': 'invalid'})
    login('demo-admin', 'TEST-ONLY-long-admin-pass')
    response = client.get('/admin/audit?outcome=failure')
    assert response.status_code == 200 and b'security.csrf_rejected' in response.data
    assert b'Chain verified.' in response.data
    assert b'<code>auth.login</code>' not in response.data
    assert client.get('/admin/audit?outcome=invalid').status_code == 400


def test_audit_chain_tampering_has_independent_detection_event(app, client, login, caplog):
    login('demo-admin', 'TEST-ONLY-long-admin-pass')
    with app.app_context():
        db.session.execute(db.text("UPDATE audit_chain_head SET head_mac='bad'"))
        db.session.commit()
    response = client.get('/admin/audit')
    assert response.status_code == 200 and b'Integrity check failed.' in response.data
    assert any(event['action'] == 'audit.chain_verification_failed' for event in events(caplog))
