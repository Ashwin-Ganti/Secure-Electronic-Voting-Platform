import json

import pytest
from evp.models import Election, User, AuditLog
from evp.extensions import db
from evp.services import voting


def test_tally_validation_success_and_audited_on_release(client, app, login):
    """AC1, AC2, AC4: Matching calculation validates, records success audit, and permits release."""
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        admin.set_password("TEST-ONLY-tally-admin-pass")
        admin_username = admin.username
        admin_id = admin.id  # Save integer ID before session closes

        election = Election(title="Test Tally Validation Success", status="closed", created_by=admin_id)
        db.session.add(election)
        db.session.commit()
        election_id = election.id

    # Admin releases results -> triggers SEC15 independent validation
    login(admin_username, "TEST-ONLY-tally-admin-pass")
    resp = client.post(f"/admin/elections/{election_id}/release", follow_redirects=True)
    assert resp.status_code == 200

    with app.app_context():
        e = db.session.get(Election, election_id)
        assert e.results_released is True

        # AC4: Verify audit entry is recorded with outcome=success and admin attribution
        audit_entry = db.session.scalar(
            db.select(AuditLog)
            .where(AuditLog.action == "integrity.tally_validation", AuditLog.target_id == election_id)
            .order_by(AuditLog.id.desc())
        )
        assert audit_entry is not None
        assert audit_entry.outcome == "success"
        assert audit_entry.actor_id == admin_id
        assert json.loads(audit_entry.details).get("match") is True


def test_tally_validation_mismatch_blocks_release(client, app, login, monkeypatch):
    """AC3, AC4: Discrepancy during recalculation aborts release and records failure audit."""
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        admin.set_password("TEST-ONLY-tally-admin-pass")
        admin_username = admin.username
        admin_id = admin.id  # Save integer ID before session closes

        election = Election(title="Test Tally Mismatch", status="closed", created_by=admin_id)
        db.session.add(election)
        db.session.commit()
        election_id = election.id

    # Simulate an engine discrepancy: primary calculation reports a different winner
    real_election_result = voting.election_result

    def mock_mismatched_primary(election):
        res = real_election_result(election)
        return {**res, "winner": 999999}

    monkeypatch.setattr(voting, "election_result", mock_mismatched_primary)

    login(admin_username, "TEST-ONLY-tally-admin-pass")
    resp = client.post(f"/admin/elections/{election_id}/release", follow_redirects=True)

    # AC3: Verification failure prevents results release
    with app.app_context():
        e = db.session.get(Election, election_id)
        assert e.results_released is False

        # AC4: Failure outcome is recorded in audit chain
        audit_entry = db.session.scalar(
            db.select(AuditLog)
            .where(AuditLog.action == "integrity.tally_validation", AuditLog.target_id == election_id)
            .order_by(AuditLog.id.desc())
        )
        assert audit_entry is not None
        assert audit_entry.outcome == "failure"
        assert json.loads(audit_entry.details).get("match") is False
        assert json.loads(audit_entry.details).get("match") is False
