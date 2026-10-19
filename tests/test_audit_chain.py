"""SEC12 unit tests for the audit log hash chain (evp/services/audit.py)."""
import hashlib
import json
import threading

import pytest
from sqlalchemy.exc import IntegrityError

from evp.extensions import db
from evp.models import AuditChainHead, AuditLog, User
from evp.services import audit


def _raw(app, *statements):
    # Acts like an attacker editing the database file directly (skips the app).
    with app.app_context():
        for statement in statements:
            db.session.execute(db.text(statement))
        db.session.commit()


def _drop_triggers(app):
    _raw(app, "DROP TRIGGER audit_log_no_update", "DROP TRIGGER audit_log_no_delete")


def _record_three(app):
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.username == "demo-admin"))
        for number in range(1, 4):
            audit.record("test.event", actor=admin, target_type="election", target_id=number,
                         details={"step": number}, commit=True)


def _verify(app):
    with app.app_context():
        return audit.verify_chain()


def test_entries_are_chained_and_verify(app):
    _record_three(app)
    with app.app_context():
        entries = db.session.scalars(db.select(AuditLog).order_by(AuditLog.sequence)).all()
        assert [e.sequence for e in entries] == [1, 2, 3]
        assert entries[0].prev_hash == audit.GENESIS_HASH
        for previous, current in zip(entries, entries[1:]):
            assert current.prev_hash == previous.entry_hash
        head = db.session.get(AuditChainHead, 1)
        assert (head.sequence, head.entry_hash) == (3, entries[-1].entry_hash)
    result = _verify(app)
    assert result.ok and result.checked == 3 and result.problems == []


def test_entry_records_actor_action_timestamp_and_outcome(app):
    """AC2: actor, action, timestamp and outcome are recorded."""
    _record_three(app)
    with app.app_context():
        entry = db.session.scalar(db.select(AuditLog).where(AuditLog.sequence == 1))
        assert entry.actor_username == "demo-admin" and entry.actor_role == "admin"
        assert entry.actor_id is not None
        assert entry.action == "test.event" and entry.outcome == "success"
        assert entry.created_at.endswith("+00:00")
        assert json.loads(entry.details) == {"step": 1}


def test_empty_log_verifies(app):
    result = _verify(app)
    assert result.ok and result.checked == 0 and result.head_sequence == 0


@pytest.mark.parametrize("details", [
    {"candidate_id": 1}, {"Candidate": "Alex Example"}, {"vote": "x"},
    {"preferences": "1,2,3"}, {"password": "secret"}, {"totp": "123456"},
])
def test_ballot_content_and_secrets_are_refused(app, details):
    """AC3: ballot choices (and secrets) can never be written into the audit log."""
    with app.app_context():
        with pytest.raises(audit.AuditLogError):
            audit.record("vote.cast", details=details, commit=True)
        db.session.rollback()
        assert db.session.scalar(db.select(db.func.count(AuditLog.id))) == 0


def test_invalid_records_are_refused(app):
    with app.app_context():
        for kwargs in ({"outcome": "maybe"}, {"details": {"nested": {"a": 1}}}):
            with pytest.raises(audit.AuditLogError):
                audit.record("test.event", **kwargs)
        with pytest.raises(audit.AuditLogError):
            audit.record("", commit=True)


def test_database_triggers_block_update_and_delete(app):
    """The database triggers reject UPDATE and DELETE on audit rows."""
    _record_three(app)
    for statement in ("UPDATE audit_log SET outcome = 'failure' WHERE sequence = 1",
                      "DELETE FROM audit_log WHERE sequence = 1"):
        with pytest.raises(IntegrityError, match="append-only"):
            _raw(app, statement)
        with app.app_context():
            db.session.rollback()
    assert _verify(app).ok


def test_modified_entry_is_detected(app):
    """AC4: changing a stored entry is detected and the entry is identified."""
    _record_three(app)
    _drop_triggers(app)
    _raw(app, "UPDATE audit_log SET outcome = 'failure' WHERE sequence = 2")
    result = _verify(app)
    assert not result.ok
    assert any(p.startswith("Entry #2: data does not match") for p in result.problems)


def test_recomputing_hash_without_key_is_detected(app):
    """Editing a row and recalculating a normal SHA-256 hash is still detected (no key)."""
    _record_three(app)
    _drop_triggers(app)
    with app.app_context():
        entry = db.session.scalar(db.select(AuditLog).where(AuditLog.sequence == 3))
        entry.action = "forged.event"
        forged = hashlib.sha256(audit._entry_data(entry)).hexdigest()
        db.session.rollback()
    _raw(app, f"UPDATE audit_log SET action = 'forged.event', entry_hash = '{forged}' WHERE sequence = 3")
    result = _verify(app)
    assert not result.ok
    assert any(p.startswith("Entry #3") for p in result.problems)


def test_deleted_middle_entry_is_detected(app):
    """AC4: removing an entry from the middle breaks sequence and linkage."""
    _record_three(app)
    _drop_triggers(app)
    _raw(app, "DELETE FROM audit_log WHERE sequence = 2")
    result = _verify(app)
    assert not result.ok
    assert any("expected #2, entries are missing" in p for p in result.problems)
    assert any("link to the previous entry is broken" in p for p in result.problems)


def test_deleted_newest_entries_are_detected(app):
    """AC4: deleting the newest entry is caught by the chain head."""
    _record_three(app)
    _drop_triggers(app)
    _raw(app, "DELETE FROM audit_log WHERE sequence = 3")
    result = _verify(app)
    assert not result.ok
    assert any("Chain head expects entry #3" in p for p in result.problems)


def test_forged_chain_head_is_detected(app):
    _record_three(app)
    _drop_triggers(app)
    _raw(app, "DELETE FROM audit_log WHERE sequence = 3",
         "UPDATE audit_chain_head SET sequence = 2, "
         "entry_hash = (SELECT entry_hash FROM audit_log WHERE sequence = 2)")
    result = _verify(app)
    assert not result.ok
    assert "Chain head record was modified." in result.problems


def test_wrong_key_fails_verification(app):
    _record_three(app)
    with app.app_context():
        result = audit.verify_chain(key=b"not-the-real-key")
    assert not result.ok


def test_audit_key_setting_is_used(app):
    with app.app_context():
        derived = audit.audit_key()
        assert derived != app.config["SECRET_KEY"].encode()
        app.config["AUDIT_HMAC_KEY"] = "separate-audit-key"
        assert audit.audit_key() == b"separate-audit-key"


def test_concurrent_appends_keep_a_single_valid_chain(app):
    """Several requests writing at the same time still produce one valid chain."""
    errors = []

    def worker(number):
        with app.app_context():
            for step in range(10):
                try:
                    audit.record("test.concurrent", actor=None, details={"w": number, "s": step}, commit=True)
                except Exception as error:
                    errors.append(repr(error))
                    db.session.rollback()

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    result = _verify(app)
    assert result.ok and result.checked == 40 and result.head_sequence == 40
