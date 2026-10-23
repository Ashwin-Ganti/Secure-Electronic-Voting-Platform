from tests.ballot_helpers import ballot_post, prepare_ballot
"""SEC-06 regression evidence for the shared foundations offline migration."""
from collections import Counter
import json

import pytest
from sqlalchemy import event, inspect
from sqlalchemy.exc import IntegrityError

from evp.extensions import db
from evp.models import BallotIntegrity, BallotReview, Election, User, Vote, VotePreference, VoterParticipation
from evp.services import audit, ballot_integrity as integrity
from evp.services.identity_separation import (
    SeparationMigrationConflict, inspect_legacy_separation, migrate_verified_legacy_ballots,
)
from evp.services.ballot_verification import load_verified_election_ballots
from evp.services.ballot_submission import AlreadyVoted, accept_ballot
from evp.services.voting import election_result
from tests.ballot_helpers import post_ballot
from tests.conftest import complete_mfa
from tests.test_sec06_migration_preflight import copied_legacy
from tests.test_sec07_migration import legacy, snapshot


def test_migration_on_copy_preserves_source_pairs_rankings_and_unrelated_state(app, copied_legacy):
    original, before = snapshot(app), snapshot(copied_legacy)[1]
    with app.app_context():
        source_pairs = set(db.session.execute(db.text('SELECT user_id,election_id FROM vote')).all())
    with copied_legacy.app_context():
        result = migrate_verified_legacy_ballots(db.engine)
        assert (result.ballots, result.elections, result.state) == (2, 1, 'applied')
        rankings = load_verified_election_ballots(1)[1]
        assert Counter(map(tuple, rankings)) == Counter([(1, 2, 3), (2, 3, 1)])
        assert election_result(db.session.get(Election, 1))['total'] == 2
        assert db.session.scalar(db.select(BallotReview)) is None
        assert all(not hasattr(vote, 'user_id') for vote in db.session.scalars(db.select(Vote)))
        assert all(json.loads(proof.payload)['version'] == 3 for proof in db.session.scalars(db.select(BallotIntegrity)))
        assert db.session.execute(db.text('PRAGMA foreign_key_check')).all() == []
        assert db.session.execute(db.text('PRAGMA integrity_check')).scalar_one() == 'ok'
        assert audit.verify_chain().ok
        db.session.rollback()
    after = snapshot(copied_legacy)[1]
    # Source pairs, including the one predating the old participation ledger.
    with copied_legacy.app_context():
        assert set(db.session.execute(db.select(VoterParticipation.user_id, VoterParticipation.election_id))) == source_pairs
    for table in before.keys() - {'vote', 'vote_preference', 'ballot_integrity', 'voter_participation',
                                'ballot_review', 'audit_log', 'audit_chain_head'}:
        assert before[table] == after[table], table
    assert snapshot(app) == original


def test_migrated_http_status_duplicate_new_acceptance_receipt_and_restart(copied_legacy):
    with copied_legacy.app_context():
        migrate_verified_legacy_ballots(db.engine)
        db.session.get(Election, 1).status = 'open'
        db.session.commit()
    browser = copied_legacy.test_client()

    def login(name):
        browser.post('/login', data={'username': name, 'password': 'TEST-ONLY-long-' + name.removeprefix('demo-') + '-pass'})
        complete_mfa(copied_legacy, browser, name)

    login('demo-voter1')
    assert b'You have voted.' in browser.get('/voter/').data
    assert browser.get('/voter/elections/1/confirmation').status_code == 200
    assert ballot_post(browser, '/voter/elections/1', data={'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}).status_code == 409
    login('demo-voter3')
    assert browser.get('/voter/elections/1/confirmation').status_code == 404
    response = post_ballot(browser, '/voter/elections/1', data={'rank_1': '3', 'rank_2': '1', 'rank_3': '2'})
    assert response.status_code == 302 and '#receipt=' in response.headers['Location']
    with copied_legacy.app_context():
        db.session.remove()
        assert len(load_verified_election_ballots(1)[1]) == 3
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == 3
        assert db.session.scalar(db.select(BallotReview)) is None
        db.session.rollback()
    for command in (['init-db'], ['seed-demo'], ['verify-ballots']):
        result = copied_legacy.test_cli_runner().invoke(args=command)
        assert result.exit_code == 0, result.output


@pytest.mark.parametrize('failure', [
    'DROP TABLE ballot_integrity', 'DROP TABLE vote_preference', 'DROP TABLE vote',
    'DROP TABLE voter_participation', 'CREATE TABLE vote ', 'CREATE TABLE voter_participation',
    'INSERT INTO voter_participation', 'INSERT INTO vote ', 'INSERT INTO vote_preference',
    'INSERT INTO ballot_integrity', 'DELETE FROM ballot_review', 'INSERT INTO audit_log',
    'commit', 'signing',
])
def test_each_migration_failure_restores_schema_history_audit_and_allows_retry(copied_legacy, monkeypatch, failure):
    before = snapshot(copied_legacy)
    with copied_legacy.app_context():
        engine = db.engine

        def fail(*args, **kwargs):
            raise RuntimeError('SEC06 injected migration failure')

        def observe(connection, cursor, statement, parameters, context, executemany):
            if statement.lstrip().startswith(failure):
                fail()

        event.listen(engine, 'before_cursor_execute', observe)
        if failure == 'commit':
            event.listen(engine, 'commit', fail)
        if failure == 'signing':
            monkeypatch.setattr(integrity, 'seal_storage', fail)
        try:
            with pytest.raises(RuntimeError, match='injected'):
                migrate_verified_legacy_ballots(engine)
        finally:
            event.remove(engine, 'before_cursor_execute', observe)
            if failure == 'commit':
                event.remove(engine, 'commit', fail)
            monkeypatch.undo()
    assert snapshot(copied_legacy) == before
    with copied_legacy.app_context():
        assert migrate_verified_legacy_ballots(db.engine).state == 'applied'


def test_identifier_collision_does_not_commit_partial_migration(copied_legacy, monkeypatch):
    before = snapshot(copied_legacy)
    with copied_legacy.app_context():
        monkeypatch.setattr(integrity, 'new_nonce', lambda: 'a' * 64)
        with pytest.raises(IntegrityError):
            migrate_verified_legacy_ballots(db.engine)
    assert snapshot(copied_legacy) == before


def test_migration_rekeys_only_after_original_mac_verification(copied_legacy):
    copied_legacy.config.update(BALLOT_INTEGRITY_KEY='22' * 32, BALLOT_INTEGRITY_KEY_ID='rotated',
        BALLOT_INTEGRITY_VERIFICATION_KEYS={'v1': '11' * 32})
    with copied_legacy.app_context():
        migrate_verified_legacy_ballots(db.engine)
        assert set(db.session.scalars(db.select(BallotIntegrity.key_id))) == {'rotated'}
        assert len(load_verified_election_ballots(1)[1]) == 2


def test_repeated_migration_checks_current_schema_without_rewriting(copied_legacy):
    with copied_legacy.app_context():
        migrate_verified_legacy_ballots(db.engine)
    before = snapshot(copied_legacy)
    with copied_legacy.app_context():
        assert inspect_legacy_separation(db.engine).state == 'already-current'
        assert migrate_verified_legacy_ballots(db.engine).state == 'already-current'
    assert snapshot(copied_legacy) == before


@pytest.mark.parametrize('parallel_table', ['ballot', 'ballot_preference', 'ballot_evidence', 'ballot_storage_version'])
def test_apply_refuses_old_sec06_layout_instead_of_discarding_it(copied_legacy, parallel_table):
    with copied_legacy.app_context():
        with db.engine.begin() as connection:
            connection.exec_driver_sql('CREATE TABLE ' + parallel_table + '(id TEXT PRIMARY KEY)')
            connection.exec_driver_sql('INSERT INTO ' + parallel_table + " VALUES('preserve-this-record')")
        before = snapshot(copied_legacy)
        with pytest.raises(SeparationMigrationConflict, match='separately reviewed conversion'):
            migrate_verified_legacy_ballots(db.engine)
        assert snapshot(copied_legacy) == before
