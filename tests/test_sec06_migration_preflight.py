"""SEC-06 migration checks use the canonical foundations conversion on copies."""
from pathlib import Path
import sqlite3

import pytest
from sqlalchemy import create_engine

from evp import create_app
from evp.extensions import db
from evp.services.identity_separation import SeparationMigrationConflict, inspect_legacy_separation
from tests.test_sec07_migration import legacy, snapshot


@pytest.fixture
def copied_legacy(app, legacy, grant_eligibility, tmp_path):
    # Provision only this explicitly authorized post-migration test participant.
    grant_eligibility('demo-voter3')
    with app.app_context():
        db.session.remove()
        paths = {name: Path(db.engines[bind].url.database) for name, bind in [('app', None), ('registry', 'registry')]}
    copies = {name: tmp_path / ('sec06-' + name + '-copy.sqlite') for name in paths}
    for name, source in paths.items():
        with sqlite3.connect(source.resolve().as_uri() + '?mode=ro', uri=True) as original:
            with sqlite3.connect(copies[name]) as destination:
                original.backup(destination)
    clone = create_app({'TESTING': True, 'SECRET_KEY': app.config['SECRET_KEY'],
        'AUDIT_HMAC_KEY': app.config['AUDIT_HMAC_KEY'],
        'BALLOT_INTEGRITY_KEY': '11' * 32, 'BALLOT_INTEGRITY_KEY_ID': 'v1',
        'BALLOT_INTEGRITY_VERIFICATION_KEYS': None,
        'SQLALCHEMY_DATABASE_URI': f'sqlite:///{copies["app"]}',
        'SQLALCHEMY_BINDS': {'registry': f'sqlite:///{copies["registry"]}'}})
    yield clone
    with clone.app_context():
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()


def test_check_on_copied_history_changes_neither_source_nor_copy(app, copied_legacy):
    source_before, copy_before = snapshot(app), snapshot(copied_legacy)
    with copied_legacy.app_context():
        result = inspect_legacy_separation(db.engine)
        assert (result.ballots, result.elections, result.state) == (2, 1, 'checked')
        assert set(vars(result)) == {'ballots', 'elections', 'state'}
    assert snapshot(app) == source_before
    assert snapshot(copied_legacy) == copy_before


def test_current_schema_check_is_not_a_claim_of_ballot_completeness(app):
    with app.app_context():
        result = inspect_legacy_separation()
        assert result.state == 'already-current'
        assert result.ballots == 0  # Explicit schema-state report, not a tally.


@pytest.mark.parametrize('damage', ['unsigned', 'ranking', 'tag', 'metadata', 'duplicate', 'orphan', 'wrong_key', 'audit'])
def test_unsafe_source_is_refused_without_repair(copied_legacy, damage):
    with copied_legacy.app_context():
        with db.engine.begin() as connection:
            statements = {
                'unsigned': 'DELETE FROM ballot_integrity',
                'ranking': 'DELETE FROM vote_preference WHERE rank=3',
                'tag': "UPDATE ballot_integrity SET tag='bad'",
                'metadata': "UPDATE candidate SET name='Changed meaning' WHERE id=1",
                'orphan': 'INSERT INTO vote_preference(vote_id,candidate_id,rank) VALUES(999,1,1)',
                'audit': "UPDATE audit_chain_head SET head_mac='bad'",
            }
            if damage in statements:
                connection.exec_driver_sql(statements[damage])
            elif damage == 'duplicate':
                connection.exec_driver_sql('DROP INDEX uq_vote_user_election')
                connection.exec_driver_sql('INSERT INTO vote(user_id,election_id,candidate_id,created_at) SELECT user_id,election_id,candidate_id,created_at FROM vote LIMIT 1')
        if damage == 'wrong_key':
            copied_legacy.config['BALLOT_INTEGRITY_KEY'] = '22' * 32
        before = snapshot(copied_legacy)
        with pytest.raises(SeparationMigrationConflict):
            inspect_legacy_separation(db.engine)
        assert snapshot(copied_legacy) == before


def test_copy_engine_requires_its_own_application_context(app, tmp_path):
    other = create_engine(f'sqlite:///{tmp_path / "wrong-context.sqlite"}')
    try:
        with app.app_context(), pytest.raises(SeparationMigrationConflict, match='application context'):
            inspect_legacy_separation(other)
        assert not Path(other.url.database).exists()
    finally:
        other.dispose()


@pytest.mark.parametrize('populated', [False, True])
def test_previous_parallel_sec06_layout_is_never_silently_reinterpreted(copied_legacy, populated):
    with copied_legacy.app_context():
        with db.engine.begin() as connection:
            connection.exec_driver_sql('CREATE TABLE ballot(id TEXT PRIMARY KEY)')
            if populated:
                connection.exec_driver_sql("INSERT INTO ballot VALUES('old-separated-ballot')")
        before = snapshot(copied_legacy)
        with pytest.raises(SeparationMigrationConflict, match='separately reviewed conversion'):
            inspect_legacy_separation(db.engine)
        assert snapshot(copied_legacy) == before
