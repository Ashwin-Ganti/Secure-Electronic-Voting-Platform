from tests.ballot_helpers import ballot_post
"""Confirmation conflict handling stays compatible with typed foundation errors."""
import json

import pytest
from sqlalchemy.exc import IntegrityError

from evp.extensions import db
from evp.models import AuditLog, Vote
from evp.services import audit
from evp.services.ballot_submission import BallotConflict, ElectionIntegrityConflict
from tests.ballot_helpers import review_fields

URL = '/voter/elections/1'


@pytest.fixture
def reviewed(client, login):
    login()
    return review_fields(ballot_post(client, URL, data={'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}))


@pytest.mark.parametrize('constraint', [False, True])
def test_confirmation_conflicts_and_storage_failures_stay_distinct(app, client, reviewed, monkeypatch, caplog, constraint):
    def conflict(*args, **kwargs):
        if constraint:
            raise IntegrityError('PRIVATE-SQL-CANARY', {}, Exception('PRIVATE-DRIVER-CANARY'))
        raise BallotConflict('This ballot cannot be accepted again.')
    monkeypatch.setattr('evp.voter.routes.cast_vote', conflict)
    response = ballot_post(client, URL + '/confirm', data=reviewed)
    assert response.status_code == (503 if constraint else 409)
    assert b'PRIVATE-' not in response.data
    with app.app_context():
        entries = db.session.scalars(db.select(AuditLog).where(AuditLog.action == 'integrity.submission_conflict')).all()
        if constraint:
            assert entries == []  # No database retry after a storage failure.
            actions = [json.loads(record.message)['action'] for record in caplog.records
                       if record.name == 'evp.security.events']
            assert actions == ['integrity.verification_unavailable']
        else:
            [event] = entries
            assert event.actor_id is None and event.source_ip is None
            assert json.loads(event.details) == {'reason': 'submission_conflict'}
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 0
        assert audit.verify_chain().ok


def test_confirmation_audit_outage_is_not_reclassified_or_retried(app, client, reviewed, monkeypatch, caplog):
    def conflict(*args, **kwargs):
        raise BallotConflict('This ballot cannot be accepted again.')
    def broken(*args, **kwargs):
        raise audit.AuditLogError('PRIVATE-AUDIT-CANARY')
    monkeypatch.setattr('evp.voter.routes.cast_vote', conflict)
    monkeypatch.setattr(audit, 'record', broken)
    response = ballot_post(client, URL + '/confirm', data=reviewed)
    assert response.status_code == 503 and b'PRIVATE-' not in response.data
    actions = [json.loads(record.message)['action'] for record in caplog.records
               if record.name == 'evp.security.events']
    assert actions == ['integrity.submission_conflict', 'audit.persistence_failed']


def test_typed_integrity_conflict_keeps_its_specific_handler(client, reviewed, monkeypatch, caplog):
    def conflict(*args, **kwargs):
        raise ElectionIntegrityConflict()
    monkeypatch.setattr('evp.voter.routes.cast_vote', conflict)
    assert ballot_post(client, URL + '/confirm', data=reviewed).status_code == 409
    actions = [json.loads(record.message)['action'] for record in caplog.records
               if record.name == 'evp.security.events']
    assert actions == ['integrity.submission_rejected']
