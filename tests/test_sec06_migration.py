"""SEC-06 reviewed cutover: only generated history and disposable SQLite copies."""
from collections import Counter
from dataclasses import asdict
from pathlib import Path
import json
import sqlite3

import pytest
from sqlalchemy import create_engine, event, inspect
from sqlalchemy.exc import IntegrityError

from evp import create_app
from evp.extensions import db
from evp.models import (
    Ballot, BallotEvidence, BallotPreference, BallotReview, BallotStorageVersion,
    Candidate, Election, ElectionTieDraw, User, Vote, VotePreference, VoterParticipation,
)
from evp.services import ballot_integrity as integrity, identity_separation as separation
from evp.services.ballot_submission import (
    AlreadyVoted, BallotConflict, accept_identity_separated_ballot,
    prepare_ballot, prepare_identity_separated_ballot,
)
from evp.services.ballot_verification import load_verified_election_ballots
from evp.services.voting import election_result
from tests.ballot_helpers import cast_vote as historical_vote, post_ballot, review_fields
from tests.conftest import complete_mfa
from tests.test_sec06_migration_preflight import historical_copy, snapshot, voter

TARGETS = (VoterParticipation, Ballot, BallotPreference, BallotEvidence)


def restart(app, engine):
    return create_app({'TESTING': True, 'SECRET_KEY': 'test-only-secret',
        'BALLOT_INTEGRITY_KEY': '11' * 32, 'BALLOT_INTEGRITY_KEY_ID': 'v1',
        'BALLOT_INTEGRITY_VERIFICATION_KEYS': None,
        'SQLALCHEMY_DATABASE_URI': str(engine.url),
        'SQLALCHEMY_BINDS': app.config['SQLALCHEMY_BINDS']})


def close_app(app):
    with app.app_context():
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()


def logical_snapshot(engine):
    # Write-transaction rollback restores live data/schema, not a promise about
    # unchanged free pages. Read-only preflight has separate byte-level tests.
    with engine.connect() as connection:
        return tuple(connection.connection.driver_connection.iterdump())


def login(app, client, username='demo-voter1'):
    password = 'TEST-ONLY-long-' + username.removeprefix('demo-') + '-pass'
    client.post('/login', data={'username': username, 'password': password})
    return complete_mfa(app, client, username)


def test_verified_copy_preserves_rankings_participation_and_source_file(app, historical_copy):
    with app.app_context():
        source_before = snapshot(db.engine)
        with historical_copy.connect() as connection:
            old_payloads = list(connection.exec_driver_sql('SELECT payload,nonce_digest,tag FROM ballot_integrity'))
            pairs = set(connection.exec_driver_sql('SELECT user_id,election_id FROM vote'))
        report = separation.migrate_verified_legacy_ballots(historical_copy)
        assert report.ballots == report.participation_pairs == 2 and report.verified_source
        assert report.outstanding_review_rows == 2
        assert all(field not in str(asdict(report)) for field in ('user_id', 'vote_id', 'nonce', 'payload', 'ballot_id'))
        assert snapshot(db.engine) == source_before
    migrated = restart(app, historical_copy)
    try:
        with migrated.app_context():
            assert set(db.session.execute(db.select(VoterParticipation.user_id, VoterParticipation.election_id))) == pairs
            assert Counter(map(tuple, load_verified_election_ballots(1)[1])) == Counter([(2, 1, 3), (3, 2, 1)])
            assert election_result(db.session.get(Election, 1))['total'] == 2
            assert db.session.get(BallotStorageVersion, 1).version == 1
            for table in ('vote', 'vote_preference', 'ballot_integrity', 'ballot_review'):
                assert db.session.execute(db.text('SELECT count(*) FROM ' + table)).scalar_one() == 0
            # Logical records only: free pages/WAL/backups are explicitly not erased.
            dump = '\n'.join(str(db.session.execute(db.select(table)).all())
                for table in db.metadata.sorted_tables)
            assert all(secret not in dump for row in old_payloads for secret in row)
            assert db.session.execute(db.text('PRAGMA foreign_key_check')).all() == []
            assert db.session.execute(db.text('PRAGMA integrity_check')).scalar_one() == 'ok'
    finally:
        close_app(migrated)


def test_migrated_copy_http_status_duplicate_new_vote_and_integrity(app, historical_copy, grant_eligibility):
    # Third voter is explicitly provisioned before testing a fresh post-cutover ballot.
    grant_eligibility('demo-voter3')
    with app.app_context():
        # Include this explicit application approval/link in the disposable copy.
        db.session.remove()
        historical_copy.dispose()
        with sqlite3.connect('file:' + db.engine.url.database + '?mode=ro', uri=True) as source:
            with sqlite3.connect(historical_copy.url.database) as target:
                source.backup(target)
        separation.migrate_verified_legacy_ballots(historical_copy)
    migrated = restart(app, historical_copy)
    browser = migrated.test_client()
    try:
        login(migrated, browser)
        assert b'You have voted.' in browser.get('/voter/').data
        assert b'Vote recorded' in browser.get('/voter/elections/1/confirmation').data
        assert browser.post('/voter/elections/1', data={'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}).status_code == 409
        login(migrated, browser, 'demo-voter3')
        assert browser.get('/voter/elections/1/confirmation').status_code == 404
        assert post_ballot(browser, '/voter/elections/1',
                           data={'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}).status_code == 302
        assert b'Vote recorded' in browser.get('/voter/elections/1/confirmation').data
        with migrated.app_context():
            result = election_result(db.session.get(Election, 1))
            assert result['total'] == 3 and result['first_choices'] == {1: 1, 2: 1, 3: 1}
            assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 0
            assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == 3
            assert db.session.scalar(db.select(db.func.count()).select_from(BallotReview)) == 0
    finally:
        close_app(migrated)


@pytest.mark.parametrize('missing_targets', [False, True])
def test_empty_cutover_and_schema_creation_are_supported(app, missing_targets):
    with app.app_context():
        if missing_targets:
            with db.engine.begin() as connection:
                for model in reversed(TARGETS):
                    model.__table__.drop(connection)
                BallotStorageVersion.__table__.drop(connection)
        report = separation.migrate_verified_legacy_ballots(db.engine)
        assert report.ballots == report.participation_pairs == 0
        assert set(model.__tablename__ for model in TARGETS) <= set(inspect(db.engine).get_table_names())
        assert db.session.get(BallotStorageVersion, 1).version == 1
        user_id = voter('demo-voter1').id
        with pytest.raises(BallotConflict, match='requires identity-separated'):
            prepare_ballot(user_id, 1, [1, 2, 3], integrity.new_nonce())
        envelope, _ = prepare_identity_separated_ballot(user_id, 1, [1, 2, 3], integrity.new_nonce())
        assert set(envelope) == {'payload', 'tag'}


@pytest.mark.parametrize('table,sql', [
    ('vote', 'INSERT INTO vote(user_id,election_id,candidate_id,created_at) VALUES(2,1,1,CURRENT_TIMESTAMP)'),
    ('vote_preference', 'INSERT INTO vote_preference(vote_id,candidate_id,rank) VALUES(1,1,1)'),
    ('ballot_integrity', 'INSERT INTO ballot_integrity DEFAULT VALUES'),
])
def test_cutover_blocks_old_sql_writers_even_in_empty_elections(app, table, sql):
    with app.app_context():
        separation.migrate_verified_legacy_ballots(db.engine)
        with db.engine.connect() as connection:
            with pytest.raises(IntegrityError, match='Legacy ballot storage retired'):
                connection.exec_driver_sql(sql)
            connection.rollback()
            assert connection.exec_driver_sql('SELECT count(*) FROM ' + table).scalar_one() == 0


def test_repeat_migration_is_rejected_without_modification(app, historical_copy):
    with app.app_context():
        separation.migrate_verified_legacy_ballots(historical_copy)
        before = snapshot(historical_copy)
        with pytest.raises(separation.SeparationMigrationConflict, match='already recorded'):
            separation.migrate_verified_legacy_ballots(historical_copy)
        assert snapshot(historical_copy) == before


@pytest.mark.parametrize('ranked', [False, True])
def test_unsigned_history_is_not_resigned_deleted_or_changed(app, ranked):
    with app.app_context():
        vote = Vote(user_id=voter('demo-voter1').id, election_id=1, candidate_id=1)
        if ranked:
            vote.preferences = [VotePreference(rank=rank, candidate_id=rank) for rank in (1, 2, 3)]
        db.session.add(vote)
        db.session.commit()
        before = snapshot(db.engine)
        with pytest.raises(separation.SeparationMigrationConflict, match='cannot be certified'):
            separation.migrate_verified_legacy_ballots(db.engine)
        assert snapshot(db.engine) == before


@pytest.mark.parametrize('damage', ['tag', 'metadata', 'ranking', 'duplicate', 'orphan', 'partial_target', 'wrong_key'])
def test_migration_rejects_invalid_history_without_changes(app, historical_copy, damage):
    with historical_copy.begin() as connection:
        if damage == 'tag':
            connection.exec_driver_sql("UPDATE ballot_integrity SET tag='invalid'")
        elif damage == 'metadata':
            connection.exec_driver_sql("UPDATE candidate SET name='Altered'")
        elif damage == 'ranking':
            connection.exec_driver_sql('DELETE FROM vote_preference WHERE rank=3')
        elif damage == 'duplicate':
            connection.exec_driver_sql('DROP INDEX uq_vote_user_election')
            connection.exec_driver_sql('INSERT INTO vote(user_id,election_id,candidate_id,created_at) SELECT user_id,election_id,candidate_id,created_at FROM vote LIMIT 1')
        elif damage == 'orphan':
            connection.exec_driver_sql('INSERT INTO vote_preference(vote_id,candidate_id,rank) VALUES(999,1,1)')
        elif damage == 'partial_target':
            connection.exec_driver_sql('DROP TABLE ballot_evidence')
    before = snapshot(historical_copy)
    if damage == 'wrong_key':
        app.config['BALLOT_INTEGRITY_KEY'] = '22' * 32
    with app.app_context(), pytest.raises(separation.SeparationMigrationConflict):
        separation.migrate_verified_legacy_ballots(historical_copy)
    assert snapshot(historical_copy) == before


@pytest.mark.parametrize('failure', [
    'INSERT INTO voter_participation', 'INSERT INTO ballot ', 'INSERT INTO ballot_preference',
    'INSERT INTO ballot_evidence', 'DELETE FROM ballot_review', 'DELETE FROM ballot_integrity',
    'DELETE FROM vote_preference', 'DELETE FROM vote', 'CREATE TRIGGER', 'INSERT INTO ballot_storage_version',
    'commit', 'signing',
])
def test_every_cutover_failure_rolls_back_history_ddl_and_targets(app, historical_copy, monkeypatch, failure):
    # Begin without the additive targets to prove SQLite DDL is transactional too.
    with historical_copy.begin() as connection:
        for model in reversed(TARGETS):
            model.__table__.drop(connection)
        BallotStorageVersion.__table__.drop(connection)
    before = logical_snapshot(historical_copy)

    def fail_statement(connection, cursor, statement, parameters, context, executemany):
        if statement.startswith(failure):
            raise RuntimeError('injected migration failure')

    def fail(*args, **kwargs):
        raise RuntimeError('injected migration failure')

    event.listen(historical_copy, 'before_cursor_execute', fail_statement)
    if failure == 'commit':
        event.listen(historical_copy, 'commit', fail)
    if failure == 'signing':
        monkeypatch.setattr(integrity, 'seal_identity_separated_storage', fail)
    try:
        with app.app_context(), pytest.raises(RuntimeError, match='injected'):
            separation.migrate_verified_legacy_ballots(historical_copy)
    finally:
        event.remove(historical_copy, 'before_cursor_execute', fail_statement)
        if failure == 'commit':
            event.remove(historical_copy, 'commit', fail)
        monkeypatch.undo()
    assert logical_snapshot(historical_copy) == before
    assert not ({model.__tablename__ for model in (*TARGETS, BallotStorageVersion)}
                & set(inspect(historical_copy).get_table_names()))
    with app.app_context():
        assert separation.migrate_verified_legacy_ballots(historical_copy).ballots == 2


@pytest.mark.parametrize('damage', ['missing_proof', 'different_valid_ranking', 'participation', 'rank'])
def test_post_copy_verification_rolls_back_incomplete_or_wrong_transformation(app, historical_copy, monkeypatch, damage):
    original = separation._write_migrated_content

    def wrong(connection, election_id, ranking, candidates):
        if damage == 'different_valid_ranking':
            ranking = tuple(reversed(ranking))
        original(connection, election_id, ranking, candidates)
        if damage == 'missing_proof':
            connection.execute(db.delete(BallotEvidence))
        elif damage == 'participation':
            connection.execute(db.delete(VoterParticipation))
        elif damage == 'rank':
            connection.execute(db.delete(BallotPreference).where(BallotPreference.rank == 3))

    before = snapshot(historical_copy)
    monkeypatch.setattr(separation, '_write_migrated_content', wrong)
    with app.app_context(), pytest.raises(separation.SeparationMigrationConflict):
        separation.migrate_verified_legacy_ballots(historical_copy)
    assert snapshot(historical_copy) == before


def test_multiple_elections_saved_tie_draw_publication_and_restart_are_preserved(app, grant_eligibility, tmp_path):
    grant_eligibility('demo-voter2')
    grant_eligibility('demo-voter3')
    with app.app_context():
        election = db.session.get(Election, 1)
        for name, ranking in [('demo-voter1', [1, 2, 3]), ('demo-voter2', [2, 3, 1]), ('demo-voter3', [3, 1, 2])]:
            historical_vote(voter(name), election, ranking)
        other = Election(title='Second isolated election', status='open', created_by=1)
        db.session.add(other)
        db.session.flush()
        option = Candidate(name='Only option', election_id=other.id)
        db.session.add(option)
        db.session.commit()
        other_id, option_id = other.id, option.id
    grant_eligibility('demo-voter1', other_id)
    with app.app_context():
        historical_vote(voter('demo-voter1'), db.session.get(Election, other_id), [option_id])
        election = db.session.get(Election, 1)
        election.status, election.results_released = 'closed', True
        db.session.add(ElectionTieDraw(election_id=1, candidate_order=[3, 2, 1]))
        db.session.commit()
        before = {identifier: election_result(db.session.get(Election, identifier)) for identifier in (1, other_id)}
        db.session.commit()
        original = snapshot(db.engine)
        path = tmp_path / 'multi-election-copy.sqlite'
        with sqlite3.connect('file:' + db.engine.url.database + '?mode=ro', uri=True) as source:
            with sqlite3.connect(path) as destination:
                source.backup(destination)
        copied = create_engine(f'sqlite:///{path}')
        try:
            assert separation.migrate_verified_legacy_ballots(copied).ballots == 4
            assert snapshot(db.engine) == original
        except Exception:
            copied.dispose()
            raise
    migrated = restart(app, copied)
    try:
        with migrated.app_context():
            after = {identifier: election_result(db.session.get(Election, identifier)) for identifier in (1, other_id)}
            assert after == before
            assert db.session.get(ElectionTieDraw, 1).candidate_order == [3, 2, 1]
            assert db.session.get(Election, 1).results_released
            assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == 4
            db.session.rollback()
        client = migrated.test_client()
        login(migrated, client)
        assert client.get('/voter/elections/1/results').status_code == 200
        assert client.get(f'/voter/elections/{other_id}/confirmation').status_code == 200
        # Normal initialization/seeding must preserve cutover, not enable legacy writes.
        for command in ('init-db', 'seed-demo'):
            result = migrated.test_cli_runner().invoke(args=[command])
            assert result.exit_code == 0, result.output
        verified = migrated.test_cli_runner().invoke(args=['verify-ballots'])
        assert verified.exit_code == 0, verified.output
        with migrated.app_context():
            assert db.session.get(BallotStorageVersion, 1).version == 1
            assert db.session.scalar(db.select(db.func.count()).select_from(Ballot)) == 4
            assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 0
    finally:
        close_app(migrated)
        copied.dispose()


@pytest.mark.parametrize('table,definition', [
    ('voter_participation', 'user_id INTEGER NOT NULL, election_id INTEGER NOT NULL'),
    ('ballot', 'id TEXT PRIMARY KEY, election_id INTEGER NOT NULL, candidate_id INTEGER NOT NULL'),
    ('ballot_preference', 'ballot_id TEXT NOT NULL, rank INTEGER NOT NULL, candidate_id INTEGER NOT NULL, PRIMARY KEY(ballot_id,rank)'),
    ('ballot_evidence', 'ballot_id TEXT PRIMARY KEY, election_id INTEGER NOT NULL, candidate_set_digest TEXT NOT NULL, version INTEGER NOT NULL, key_id TEXT NOT NULL, tag TEXT NOT NULL'),
])
def test_missing_target_constraints_cannot_be_approved(app, historical_copy, table, definition):
    with historical_copy.begin() as connection:
        connection.exec_driver_sql('DROP TABLE ' + table)
        connection.exec_driver_sql('CREATE TABLE ' + table + '(' + definition + ')')
    before = logical_snapshot(historical_copy)
    with app.app_context(), pytest.raises(separation.SeparationMigrationConflict, match='Target constraints|primary key'):
        separation.migrate_verified_legacy_ballots(historical_copy)
    assert logical_snapshot(historical_copy) == before


def test_missing_key_and_identifier_collision_roll_back_without_certification(app, historical_copy, monkeypatch):
    before = snapshot(historical_copy)
    app.config['BALLOT_INTEGRITY_KEY'] = None
    with app.app_context(), pytest.raises(integrity.BallotIntegrityConfigurationError):
        separation.migrate_verified_legacy_ballots(historical_copy)
    assert snapshot(historical_copy) == before
    app.config['BALLOT_INTEGRITY_KEY'] = '11' * 32
    monkeypatch.setattr(separation.secrets, 'token_hex', lambda size: 'a' * 64)
    with app.app_context(), pytest.raises(IntegrityError):
        separation.migrate_verified_legacy_ballots(historical_copy)
    assert snapshot(historical_copy) == before


@pytest.mark.parametrize('distinct', [False, True])
def test_post_cutover_concurrent_acceptance_keeps_participation_and_ballots_atomic(app, grant_eligibility, distinct):
    from tests.test_sec02_security import coordinated_acceptance, run_workers
    grant_eligibility('demo-voter2')
    with app.app_context():
        separation.migrate_verified_legacy_ballots(db.engine)
        binding = integrity.new_nonce()
        ids = [voter(name).id for name in ('demo-voter1', 'demo-voter2')]
        jobs = []
        for index in range(2 if distinct else 1):
            envelope, _ = prepare_identity_separated_ballot(ids[index], 1, [1, 2, 3], binding)
            jobs.append((ids[index], envelope))
        if not distinct:
            jobs *= 2

    def accept(index):
        with app.app_context():
            user_id, envelope = jobs[index]
            try:
                result = accept_identity_separated_ballot(user_id, 1, **envelope, session_binding=binding)
                assert asdict(result) == {'election_id': 1}
                return 'accepted'
            except AlreadyVoted:
                return 'duplicate'
            finally:
                db.session.remove()

    with coordinated_acceptance(app, 2):
        results = run_workers(accept, 2)
    expected = 2 if distinct else 1
    assert results.count('accepted') == expected
    assert results.count('duplicate') == 2 - expected
    with app.app_context():
        assert len(load_verified_election_ballots(1)[1]) == expected
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == expected
        assert db.session.scalar(db.select(db.func.count()).select_from(BallotReview)) == 0
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 0


def test_outstanding_historical_authorization_cannot_survive_cutover(app, grant_eligibility):
    grant_eligibility('demo-voter2')
    with app.app_context():
        historical_vote(voter('demo-voter1'), db.session.get(Election, 1), [3, 1, 2])
        user_id = voter('demo-voter2').id
        binding = integrity.new_nonce()
        old, _ = prepare_ballot(user_id, 1, [1, 2, 3], binding)
        report = separation.migrate_verified_legacy_ballots(db.engine)
        assert report.ballots == 1 and report.outstanding_review_rows == 2
        with pytest.raises(integrity.BallotIntegrityError):
            accept_identity_separated_ballot(user_id, 1, **old, session_binding=binding)
        assert db.session.get(VoterParticipation, (user_id, 1)) is None
        assert len(load_verified_election_ballots(1)[1]) == 1
        db.session.rollback()
        fresh, _ = prepare_identity_separated_ballot(user_id, 1, [2, 3, 1], binding)
        accept_identity_separated_ballot(user_id, 1, **fresh, session_binding=binding)
        assert len(load_verified_election_ballots(1)[1]) == 2


def test_migration_rekeys_verified_history_without_recertifying_wrong_keys(app, historical_copy):
    app.config['BALLOT_INTEGRITY_KEY'] = '22' * 32
    app.config['BALLOT_INTEGRITY_KEY_ID'] = 'rotated'
    app.config['BALLOT_INTEGRITY_VERIFICATION_KEYS'] = json.dumps({'v1': '11' * 32})
    with app.app_context():
        separation.migrate_verified_legacy_ballots(historical_copy)
    with historical_copy.connect() as connection:
        assert set(connection.scalars(db.select(BallotEvidence.key_id))) == {'rotated'}
    migrated = restart(app, historical_copy)
    migrated.config.update(BALLOT_INTEGRITY_KEY='22' * 32, BALLOT_INTEGRITY_KEY_ID='rotated')
    try:
        with migrated.app_context():
            assert len(load_verified_election_ballots(1)[1]) == 2
    finally:
        close_app(migrated)
