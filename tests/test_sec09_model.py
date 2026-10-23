"""SEC-09 checkpoint 1: additive identity-side schema and lifetime policy only.

These tests stage synthetic digests directly. Issuance, transition enforcement
and ballot acceptance are intentionally left for the following checkpoints.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError

from evp import create_app
from evp.config import Config, voting_authorisation_ttl
from evp.extensions import db
from evp.models import (
    BallotIntegrity, Election, User, Vote, VotePreference, VotingAuthorisation,
)
from evp.services import sessions
from tests.ballot_helpers import cast_vote


@pytest.fixture
def authorisation_values(app):
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.username == 'demo-voter1'))
        session_token = sessions.start_session(voter.id)
        db.session.commit()
        # Exercise declared FKs as well as SQLite's always-enforced constraints.
        db.session.execute(db.text('PRAGMA foreign_keys=ON'))
        assert db.session.scalar(db.text('PRAGMA foreign_keys')) == 1
        yield dict(user_id=voter.id, election_id=1,
                   token_digest=hashlib.sha256(b'TEST-ONLY-authorisation').hexdigest(),
                   session_digest=hashlib.sha256(session_token.encode('ascii')).hexdigest(),
                   issued_at=1_800_000_000, expires_at=1_800_000_300, state='active')
        db.session.rollback()


def insert_authorisation(values):
    db.session.execute(db.insert(VotingAuthorisation).values(**values))
    db.session.commit()


def test_lifetime_default_and_override_are_independent(app):
    assert Config.VOTING_AUTHORISATION_TTL_SECONDS == 300
    assert voting_authorisation_ttl(app.config) == 300
    app.config['VOTING_AUTHORISATION_TTL_SECONDS'] = 45
    assert voting_authorisation_ttl(app.config) == 45
    assert app.config['ADMIN_INACTIVITY_TIMEOUT_SECONDS'] == 180
    assert app.config['VOTER_INACTIVITY_TIMEOUT_SECONDS'] == 600


@pytest.mark.parametrize('invalid', [None, 0, -1, True, False, '300', 1.5])
def test_invalid_lifetime_fails_before_database_setup(tmp_path, invalid):
    application_file = tmp_path / 'app.sqlite'
    registry_file = tmp_path / 'registry.sqlite'
    with pytest.raises(ValueError, match='VOTING_AUTHORISATION_TTL_SECONDS'):
        create_app({'TESTING': True, 'SECRET_KEY': 'test-only-secret',
                    'VOTING_AUTHORISATION_TTL_SECONDS': invalid,
                    'SQLALCHEMY_DATABASE_URI': f'sqlite:///{application_file}',
                    'SQLALCHEMY_BINDS': {'registry': f'sqlite:///{registry_file}'}})
    assert not application_file.exists() and not registry_file.exists()


@pytest.mark.parametrize('filename,service', [('compose.yaml', 'web'), ('compose.secure.yaml', 'app')])
@pytest.mark.parametrize('configured,expected', [('', '300'), ('45', '45')])
def test_compose_passes_default_or_configured_lifetime(filename, service, configured, expected):
    if shutil.which('docker') is None:
        pytest.skip('Docker Compose CLI is required for configuration checks.')
    if subprocess.run(['docker', 'compose', 'version'], capture_output=True).returncode:
        pytest.skip('Docker Compose plugin is unavailable.')
    root = Path(__file__).resolve().parents[1]
    environment = dict(os.environ, SECRET_KEY='compose-test-only-secret',
                       VOTING_AUTHORISATION_TTL_SECONDS=configured,
                       AUDIT_HMAC_KEY='', BALLOT_INTEGRITY_KEY='',
                       BALLOT_INTEGRITY_VERIFICATION_KEYS='')
    result = subprocess.run(
        ['docker', 'compose', '--env-file', os.devnull, '-f', str(root / filename),
         'config', '--format', 'json'], env=environment, capture_output=True, text=True, check=True,
    )
    config = json.loads(result.stdout)
    assert config['services'][service]['environment']['VOTING_AUTHORISATION_TTL_SECONDS'] == expected


@pytest.mark.parametrize('state', ['active', 'consumed', 'revoked'])
def test_scoped_digest_record_round_trips(authorisation_values, state):
    values = authorisation_values | {'state': state}
    insert_authorisation(values)
    db.session.remove()
    record = db.session.get(VotingAuthorisation, (values['user_id'], values['election_id']))
    assert {column.name: getattr(record, column.name)
            for column in VotingAuthorisation.__table__.columns} == values


@pytest.mark.parametrize('changes', [
    {'state': 'expired'}, {'state': 'unknown'}, {'state': None},
    {'issued_at': -1}, {'issued_at': None}, {'issued_at': 1.5},
    {'expires_at': 1_800_000_000}, {'expires_at': 1_799_999_999},
    {'expires_at': None}, {'expires_at': 1_800_000_300.5},
    {'token_digest': None}, {'token_digest': ''}, {'token_digest': 'a' * 63},
    {'token_digest': 'A' * 64}, {'token_digest': 'g' * 64},
    {'session_digest': None}, {'session_digest': 'a' * 65},
    {'session_digest': 'G' * 64},
    {'user_id': None}, {'election_id': None},
    {'user_id': 99999}, {'election_id': 99999}, {'session_digest': 'a' * 64},
])
def test_database_rejects_invalid_authorisation(authorisation_values, changes):
    with pytest.raises(IntegrityError):
        insert_authorisation(authorisation_values | changes)
    db.session.rollback()
    assert db.session.scalar(db.select(db.func.count()).select_from(VotingAuthorisation)) == 0


def test_only_one_current_record_per_voter_election(authorisation_values):
    insert_authorisation(authorisation_values)
    with pytest.raises(IntegrityError):
        insert_authorisation(authorisation_values | {'token_digest': 'b' * 64})
    db.session.rollback()
    assert db.session.scalar(db.select(db.func.count()).select_from(VotingAuthorisation)) == 1


def test_new_record_defaults_to_active(authorisation_values):
    values = {key: value for key, value in authorisation_values.items() if key != 'state'}
    insert_authorisation(values)
    assert db.session.get(VotingAuthorisation, (values['user_id'], values['election_id'])).state == 'active'


def test_token_digest_cannot_be_reused_for_another_voter(authorisation_values):
    insert_authorisation(authorisation_values)
    other = db.session.scalar(db.select(User.id).where(User.username == 'demo-voter2'))
    with pytest.raises(IntegrityError):
        insert_authorisation(authorisation_values | {'user_id': other})
    db.session.rollback()


def test_distinct_opportunities_allow_independent_records(authorisation_values):
    insert_authorisation(authorisation_values)
    other = db.session.scalar(db.select(User.id).where(User.username == 'demo-voter2'))
    admin = db.session.scalar(db.select(User.id).where(User.role == 'admin'))
    election = Election(title='Other synthetic election', created_by=admin)
    db.session.add(election)
    db.session.commit()
    insert_authorisation(authorisation_values | {'user_id': other, 'token_digest': 'b' * 64})
    insert_authorisation(authorisation_values | {'election_id': election.id, 'token_digest': 'c' * 64})
    assert db.session.scalar(db.select(db.func.count()).select_from(VotingAuthorisation)) == 3


def test_authorisation_has_no_ballot_link_and_ballot_domain_is_unchanged(app):
    with app.app_context():
        table = VotingAuthorisation.__table__
        assert set(table.columns.keys()) == {
            'user_id', 'election_id', 'token_digest', 'session_digest',
            'issued_at', 'expires_at', 'state',
        }
        assert {fk.target_fullname for fk in table.foreign_keys} == {
            'user.id', 'election.id', 'authenticated_session.token_digest',
        }
        assert table.metadata is db.metadata
        assert 'voting_authorisation' not in db.metadatas['registry'].tables
        for model, expected in (
            (Vote, {'id', 'election_id', 'candidate_id', 'receipt_id'}),
            (VotePreference, {'vote_id', 'candidate_id', 'rank'}),
            (BallotIntegrity, {'vote_id', 'election_id', 'candidate_set_digest',
                               'version', 'key_id', 'payload', 'tag'}),
        ):
            assert set(model.__table__.columns.keys()) == expected
        assert inspect(db.engine).get_pk_constraint(table.name)['constrained_columns'] == ['user_id', 'election_id']


def database_snapshot():
    snapshots = {}
    for bind, engine in db.engines.items():
        with engine.connect() as connection:
            schema = connection.exec_driver_sql(
                "SELECT name, sql FROM sqlite_master WHERE type IN ('table', 'index', 'trigger', 'view') "
                "AND name NOT LIKE 'sqlite_%' AND tbl_name != 'voting_authorisation' ORDER BY name"
            ).fetchall()
            rows = {}
            for table in inspect(connection).get_table_names():
                if table != 'voting_authorisation':
                    rows[table] = sorted(connection.exec_driver_sql(f'SELECT * FROM "{table}"').fetchall(), key=repr)
            snapshots[bind] = (schema, rows)
    return snapshots


def test_init_db_adds_only_empty_table_and_preserves_existing_data(app):
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == 'demo-voter1'))
        cast_vote(user, db.session.get(Election, 1), [2, 1, 3])
        db.session.remove()
        VotingAuthorisation.__table__.drop(db.engine)
        before = database_snapshot()
    runner = app.test_cli_runner()
    for _ in range(2):
        result = runner.invoke(args=['init-db'])
        assert result.exit_code == 0, result.output
        with app.app_context():
            assert database_snapshot() == before
            assert db.session.scalar(db.select(db.func.count()).select_from(VotingAuthorisation)) == 0
    assert runner.invoke(args=['verify-ballots']).exit_code == 0


def test_legacy_schema_guard_still_runs_before_authorisation_creation(app):
    with app.app_context():
        VotingAuthorisation.__table__.drop(db.engine)
        with db.engine.begin() as connection:
            connection.exec_driver_sql('ALTER TABLE vote ADD COLUMN user_id INTEGER')
        before = database_snapshot()
    result = app.test_cli_runner().invoke(args=['init-db'])
    assert result.exit_code != 0
    assert 'legacy or incompatible' in result.output
    with app.app_context():
        assert not inspect(db.engine).has_table('voting_authorisation')
        assert database_snapshot() == before
