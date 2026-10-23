from tests.ballot_helpers import ballot_post
"""Offline SEC07 migration with independently signed disposable v2 fixtures."""
import hashlib
import hmac
import json
from pathlib import Path

import pytest
from sqlalchemy import inspect, text

from evp.extensions import db
from evp.models import AuditLog, BallotIntegrity, BallotReview, Election, User, Vote, VoterParticipation
from evp.services import audit, ballot_integrity as integrity
from evp.services.ballot_verification import load_verified_election_ballots
from evp.services.voting import count_preferences, election_result

SOURCE_KEY = '11' * 32
RANKINGS = [[1, 2, 3], [2, 3, 1]]


def signature(fields):
    payload = json.dumps(fields, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    label = b'evp-sec08:storage:v2'
    subkey = hmac.digest(bytes.fromhex(SOURCE_KEY), label + b':key', 'sha256')
    return payload, hmac.new(subkey, label + b'\0' + payload.encode(), hashlib.sha256).hexdigest()


@pytest.fixture
def legacy(app):
    with app.app_context():
        voters = list(db.session.scalars(db.select(User.id).where(User.role == 'voter').order_by(User.id)))
        snapshot = [candidate.integrity_data() for candidate in db.session.get(Election, 1).candidates]
        audit.record('migration.fixture', actor=None, details={'source': 'test'})
        db.session.commit()
        db.session.remove()
        registry = Path(db.engines['registry'].url.database)
        registry_before = registry.read_bytes()
        with db.engine.begin() as connection:
            connection.exec_driver_sql('PRAGMA foreign_keys=ON')
            for table in ('ballot_integrity', 'vote_preference', 'vote', 'voter_participation'):
                connection.exec_driver_sql(f'DROP TABLE {table}')
            statements = [
                'CREATE TABLE vote (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES user(id), '
                'election_id INTEGER NOT NULL REFERENCES election(id), candidate_id INTEGER NOT NULL REFERENCES candidate(id), '
                'created_at DATETIME NOT NULL)',
                'CREATE UNIQUE INDEX uq_vote_user_election ON vote(user_id,election_id)',
                'CREATE TABLE vote_preference (id INTEGER PRIMARY KEY, vote_id INTEGER NOT NULL REFERENCES vote(id), '
                'candidate_id INTEGER NOT NULL REFERENCES candidate(id), rank INTEGER NOT NULL CHECK(rank>0), '
                'UNIQUE(vote_id,candidate_id), UNIQUE(vote_id,rank))',
                'CREATE TABLE ballot_integrity (vote_id INTEGER PRIMARY KEY REFERENCES vote(id), '
                'user_id INTEGER NOT NULL REFERENCES user(id), election_id INTEGER NOT NULL REFERENCES election(id), '
                'nonce_digest TEXT NOT NULL UNIQUE, candidate_set_digest TEXT NOT NULL, accepted_at BIGINT NOT NULL, '
                'version INTEGER NOT NULL, key_id TEXT NOT NULL, payload TEXT NOT NULL, tag TEXT NOT NULL, '
                'UNIQUE(user_id,election_id))',
                'CREATE TABLE voter_participation (user_id INTEGER NOT NULL REFERENCES user(id), '
                'election_id INTEGER NOT NULL REFERENCES election(id), PRIMARY KEY(user_id,election_id))',
            ]
            for statement in statements:
                connection.exec_driver_sql(statement)
            digest = integrity.candidate_set_digest(1, snapshot)
            for identifier, (user, ranking) in enumerate(zip(voters, RANKINGS), 1):
                fields = dict(version=2, key_id='v1', vote_id=identifier, voter_id=user,
                    election_id=1, first_choice_id=ranking[0], ranking=ranking,
                    nonce_digest=f'{identifier:064x}', candidate_set_digest=digest, accepted_at=2_000_000_000)
                payload, tag = signature(fields)
                connection.execute(text('INSERT INTO vote VALUES (:id,:user,1,:candidate,:time)'),
                    dict(id=identifier, user=user, candidate=ranking[0], time='2026-01-01 00:00:00'))
                for rank, candidate in enumerate(ranking, 1):
                    connection.execute(text('INSERT INTO vote_preference(vote_id,candidate_id,rank) VALUES (:id,:candidate,:rank)'),
                                       dict(id=identifier, candidate=candidate, rank=rank))
                connection.execute(text('INSERT INTO ballot_integrity VALUES '
                    '(:id,:user,1,:nonce,:digest,2000000000,2,\'v1\',:payload,:tag)'),
                    dict(id=identifier, user=user, nonce=fields['nonce_digest'], digest=digest, payload=payload, tag=tag))
            # Mixed history: the first vote predates the participation foundation.
            connection.execute(text('INSERT INTO voter_participation VALUES (:user,1)'), {'user': voters[1]})
            connection.execute(BallotReview.__table__.insert().values(user_id=voters[0], election_id=1,
                nonce_digest='aa' * 32, session_binding='bb' * 32, payload_digest='cc' * 32,
                expires_at=2_000_000_300, consumed=True))
            connection.execute(text("UPDATE election SET status='closed' WHERE id=1"))
    yield dict(app=app, voters=voters[:2], registry=registry, registry_before=registry_before)


def snapshot(app):
    with app.app_context(), db.engine.connect() as connection:
        schema = list(connection.exec_driver_sql(
            "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").all())
        tables = inspect(connection).get_table_names()
        rows = {table: sorted(map(repr, connection.exec_driver_sql(f'SELECT * FROM "{table}"').all()))
                for table in tables}
        return schema, rows


def command(legacy, *args):
    return legacy['app'].test_cli_runner().invoke(args=['migrate-sec07', *args])


def test_default_is_verification_only_and_does_not_change_either_store(legacy):
    before = snapshot(legacy['app'])
    result = command(legacy)
    assert result.exit_code == 0, result.output
    assert 'Verified 2 legacy ballots' in result.output and 'No changes made' in result.output
    assert snapshot(legacy['app']) == before
    assert legacy['registry'].read_bytes() == legacy['registry_before']


def test_apply_preserves_rankings_participation_audit_and_registry(legacy):
    app = legacy['app']
    before = snapshot(app)[1]
    result = command(legacy, '--apply')
    assert result.exit_code == 0, result.output
    assert 'Migrated and verified 2 ballots' in result.output
    with app.app_context():
        _, ballots = load_verified_election_ballots(1)
        assert sorted(ballots) == sorted(RANKINGS)
        db.session.rollback()
        assert set(db.session.execute(db.select(VoterParticipation.user_id, VoterParticipation.election_id)).all()) == {
            (user, 1) for user in legacy['voters']}
        assert db.session.scalar(db.select(BallotReview)) is None
        assert all(integrity.HEX_256.fullmatch(identifier) for identifier in db.session.scalars(db.select(Vote.id)))
        assert set(db.session.scalars(db.select(BallotIntegrity.version))) == {3}
        assert audit.verify_chain().ok
        entry = db.session.scalar(db.select(AuditLog).where(AuditLog.action == 'integrity.storage_migrated'))
        assert entry.actor_id is None and entry.source_ip is None and entry.target_id is None
        assert json.loads(entry.details) == {'source_version': 2, 'storage_version': 3, 'source': 'cli'}
    after = snapshot(app)[1]
    for table in before.keys() - {'vote', 'vote_preference', 'ballot_integrity', 'voter_participation',
                                  'ballot_review', 'audit_log', 'audit_chain_head'}:
        assert after[table] == before[table]
    assert set(before['audit_log']).issubset(set(after['audit_log']))
    assert legacy['registry'].read_bytes() == legacy['registry_before']
    assert app.test_cli_runner().invoke(args=['init-db']).exit_code == 0
    assert app.test_cli_runner().invoke(args=['verify-ballots']).exit_code == 0


def test_apply_is_idempotent_without_reauthenticating_again(legacy):
    assert command(legacy, '--apply').exit_code == 0
    before = snapshot(legacy['app'])
    for args in ((), ('--apply',)):
        result = command(legacy, *args)
        assert result.exit_code == 0 and 'already current' in result.output
        assert snapshot(legacy['app']) == before


@pytest.mark.parametrize('sql', [
    "UPDATE ballot_integrity SET tag='bad' WHERE vote_id=1",
    "UPDATE ballot_integrity SET payload='{}' WHERE vote_id=1",
    'UPDATE ballot_integrity SET version=1 WHERE vote_id=1',
    "UPDATE ballot_integrity SET key_id='unknown' WHERE vote_id=1",
    "UPDATE candidate SET name='Tampered metadata' WHERE id=1",
    'UPDATE vote SET candidate_id=3 WHERE id=1',
    'UPDATE vote_preference SET rank=8 WHERE vote_id=1 AND rank=3',
    'DELETE FROM ballot_integrity WHERE vote_id=1',
    'DELETE FROM vote_preference WHERE vote_id=1 AND rank=3',
    'INSERT INTO voter_participation SELECT id,1 FROM user WHERE username=\'demo-voter3\'',
])
def test_corrupt_or_incomplete_source_blocks_check_and_apply_unchanged(legacy, sql):
    with legacy['app'].app_context(), db.engine.begin() as connection:
        connection.execute(text(sql))
    before = snapshot(legacy['app'])
    for args in ((), ('--apply',)):
        result = command(legacy, *args)
        assert result.exit_code != 0
        assert 'Tampered metadata' not in result.output
        assert snapshot(legacy['app']) == before


@pytest.mark.parametrize('stage', ['signing', 'post_verification', 'audit', 'commit'])
def test_failure_after_table_rebuild_rolls_back_data_schema_and_audit(legacy, monkeypatch, stage):
    from evp.services import ballot_migration
    before = snapshot(legacy['app'])

    def fail(*args, **kwargs):
        raise ValueError('PRIVATE migration fault canary')

    if stage == 'signing':
        monkeypatch.setattr(ballot_migration.integrity, 'seal_storage', fail)
    elif stage == 'post_verification':
        monkeypatch.setattr(ballot_migration, 'verify_stored_ballot', fail)
    elif stage == 'audit':
        monkeypatch.setattr(ballot_migration.audit, 'record', fail)
    else:
        monkeypatch.setattr(db.session, 'commit', fail)
    result = command(legacy, '--apply')
    assert result.exit_code != 0 and 'PRIVATE' not in result.output
    assert snapshot(legacy['app']) == before
    assert legacy['registry'].read_bytes() == legacy['registry_before']


def test_retired_key_verifies_source_and_active_key_signs_new_evidence(legacy):
    app = legacy['app']
    app.config.update(BALLOT_INTEGRITY_KEY='22' * 32, BALLOT_INTEGRITY_KEY_ID='next',
                      BALLOT_INTEGRITY_VERIFICATION_KEYS={'v1': SOURCE_KEY})
    result = command(legacy, '--apply')
    assert result.exit_code == 0, result.output
    with app.app_context():
        assert set(db.session.scalars(db.select(BallotIntegrity.key_id))) == {'next'}
        assert sorted(load_verified_election_ballots(1)[1]) == sorted(RANKINGS)


def test_missing_source_key_cannot_be_bypassed_by_new_signing_key(legacy):
    app = legacy['app']
    app.config.update(BALLOT_INTEGRITY_KEY='22' * 32, BALLOT_INTEGRITY_KEY_ID='next',
                      BALLOT_INTEGRITY_VERIFICATION_KEYS=None)
    before = snapshot(app)
    assert command(legacy, '--apply').exit_code != 0
    assert snapshot(app) == before


@pytest.mark.parametrize('definition', [
    'CREATE VIEW private_ballot_view AS SELECT id FROM vote',
    'CREATE INDEX custom_ballot_index ON vote(candidate_id)',
    'CREATE TRIGGER custom_vote_rule BEFORE DELETE ON vote BEGIN SELECT 1; END',
    'CREATE TABLE external_receipt (ballot INTEGER REFERENCES vote(id))',
    "CREATE TRIGGER external_audit_rule AFTER INSERT ON audit_log BEGIN UPDATE candidate SET name='Unexpected' WHERE id=1; END",
])
def test_custom_schema_dependencies_are_not_silently_dropped(legacy, definition):
    with legacy['app'].app_context(), db.engine.begin() as connection:
        connection.execute(text(definition))
    before = snapshot(legacy['app'])
    assert command(legacy, '--apply').exit_code != 0
    assert snapshot(legacy['app']) == before


def test_empty_legacy_storage_can_upgrade_without_fabricating_participation(legacy):
    with legacy['app'].app_context(), db.engine.begin() as connection:
        for table in ('ballot_integrity', 'vote_preference', 'vote', 'voter_participation'):
            connection.execute(text(f'DELETE FROM {table}'))
    result = command(legacy, '--apply')
    assert result.exit_code == 0, result.output
    assert '0 ballots' in result.output
    with legacy['app'].app_context():
        assert db.session.scalar(db.select(VoterParticipation)) is None
        assert db.session.scalar(db.select(BallotReview)) is None


def test_saved_tie_draw_and_count_rounds_are_preserved(legacy):
    from evp.models import ElectionTieDraw
    rankings = [RANKINGS[0], [2, 1, 3]]
    with legacy['app'].app_context():
        # A valid independently signed source whose final tie actually uses the draw.
        db.session.execute(text('DELETE FROM vote_preference WHERE vote_id=2'))
        for rank, candidate in enumerate(rankings[1], 1):
            db.session.execute(text('INSERT INTO vote_preference(vote_id,candidate_id,rank) VALUES (2,:candidate,:rank)'),
                               dict(candidate=candidate, rank=rank))
        fields = json.loads(db.session.execute(text(
            'SELECT payload FROM ballot_integrity WHERE vote_id=2')).scalar_one())
        fields['ranking'] = rankings[1]
        payload, tag = signature(fields)
        db.session.execute(text('UPDATE ballot_integrity SET payload=:payload,tag=:tag WHERE vote_id=2'),
                           dict(payload=payload, tag=tag))
        db.session.add(ElectionTieDraw(election_id=1, candidate_order=[3, 2, 1]))
        db.session.commit()
    expected = count_preferences([1, 2, 3], rankings, draw_order=[3, 2, 1])
    assert any(round_.get('tie_break', {}).get('method') == 'saved_draw' for round_ in expected['rounds'])
    assert command(legacy, '--apply').exit_code == 0
    with legacy['app'].app_context():
        result = election_result(db.session.get(Election, 1))
        assert result['rounds'] == expected['rounds'] and result['winner'] == expected['winner']
        assert db.session.get(ElectionTieDraw, 1).candidate_order == [3, 2, 1]


def test_verified_pre_participation_storage_is_backfilled_only_on_apply(legacy):
    with legacy['app'].app_context(), db.engine.begin() as connection:
        connection.exec_driver_sql('DROP TABLE voter_participation')
    before = snapshot(legacy['app'])
    assert command(legacy).exit_code == 0
    assert snapshot(legacy['app']) == before
    result = command(legacy, '--apply')
    assert result.exit_code == 0, result.output
    with legacy['app'].app_context():
        assert set(db.session.scalars(db.select(VoterParticipation.user_id))) == set(legacy['voters'])


def test_duplicate_json_keys_rejected_even_with_a_valid_legacy_mac(legacy):
    with legacy['app'].app_context(), db.engine.begin() as connection:
        original = connection.execute(text('SELECT payload FROM ballot_integrity WHERE vote_id=1')).scalar_one()
        payload = '{"election_id":1,' + original[1:]
        label = b'evp-sec08:storage:v2'
        subkey = hmac.digest(bytes.fromhex(SOURCE_KEY), label + b':key', 'sha256')
        tag = hmac.new(subkey, label + b'\0' + payload.encode(), hashlib.sha256).hexdigest()
        connection.execute(text('UPDATE ballot_integrity SET payload=:payload,tag=:tag WHERE vote_id=1'),
                           dict(payload=payload, tag=tag))
    before = snapshot(legacy['app'])
    assert command(legacy, '--apply').exit_code != 0
    assert snapshot(legacy['app']) == before


def test_missing_signing_configuration_is_safe_and_does_not_modify_data(legacy):
    legacy['app'].config['BALLOT_INTEGRITY_KEY'] = None
    before = snapshot(legacy['app'])
    result = command(legacy, '--apply')
    assert result.exit_code != 0 and 'key configuration is unavailable' in result.output
    assert snapshot(legacy['app']) == before


def test_new_schema_after_migration_still_rejects_duplicate_voting(legacy, client, login):
    with legacy['app'].app_context(), db.engine.begin() as connection:
        connection.execute(text("UPDATE election SET status='open' WHERE id=1"))
    assert command(legacy, '--apply').exit_code == 0
    login()
    assert b'You have voted.' in client.get('/voter/').data
    assert client.get('/voter/elections/1/confirmation').status_code == 200
    assert ballot_post(client, '/voter/elections/1', data={'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}).status_code == 409
    with legacy['app'].app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 2


@pytest.mark.parametrize('flag', [False, True])
def test_unsupported_pre_sec08_source_is_not_silently_certified(legacy, flag):
    with legacy['app'].app_context(), db.engine.begin() as connection:
        connection.exec_driver_sql('DROP TABLE ballot_integrity')
    before = snapshot(legacy['app'])
    result = command(legacy, *(['--apply'] if flag else []))
    assert result.exit_code != 0 and 'signed SEC08 v2 storage is required' in result.output
    assert snapshot(legacy['app']) == before


def test_foundation_v2_receipts_survive_explicit_anonymous_upgrade(legacy):
    with legacy['app'].app_context(), db.engine.begin() as connection:
        connection.exec_driver_sql('ALTER TABLE vote ADD COLUMN receipt_id VARCHAR(64)')
        connection.exec_driver_sql('CREATE UNIQUE INDEX uq_vote_receipt_id ON vote(receipt_id)')
        for identifier, code in ((1, 'ab' * 16), (2, 'cd' * 16)):
            connection.execute(text('UPDATE vote SET receipt_id=:code WHERE id=:id'), dict(code=code, id=identifier))
    result = command(legacy, '--apply')
    assert result.exit_code == 0, result.output
    with legacy['app'].app_context():
        assert set(db.session.scalars(db.select(Vote.receipt_id))) == {'ab' * 16, 'cd' * 16}
        assert not hasattr(Vote, 'user_id')
        assert sorted(load_verified_election_ballots(1)[1]) == sorted(RANKINGS)
