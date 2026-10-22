"""SEC-06 safe migration planning on generated fixtures and temporary copies."""
from dataclasses import asdict
import sqlite3

import pytest
from sqlalchemy import create_engine, event

from evp.extensions import db
from evp.models import Ballot, BallotEvidence, BallotPreference, Election, User, Vote, VotePreference, VoterParticipation
from evp.services.identity_separation import SeparationMigrationConflict, inspect_legacy_separation
from tests.ballot_helpers import cast_vote


def voter(name):
    return db.session.scalar(db.select(User).where(User.username == name))


def snapshot(engine):
    with engine.connect() as connection:
        return connection.connection.driver_connection.serialize()


@pytest.fixture
def historical_copy(app, grant_eligibility, tmp_path):
    # Trusted eligibility is provisioned only for this explicit second voter.
    grant_eligibility('demo-voter2')
    with app.app_context():
        election = db.session.get(Election, 1)
        cast_vote(voter('demo-voter1'), election, [2, 1, 3])
        cast_vote(voter('demo-voter2'), election, [3, 2, 1])
        db.session.remove()
        destination = tmp_path / 'isolated-historical-copy.sqlite'
        with sqlite3.connect('file:' + db.engine.url.database + '?mode=ro', uri=True) as source:
            with sqlite3.connect(destination) as target:
                source.backup(target)
    engine = create_engine(f'sqlite:///{destination}')
    yield engine
    engine.dispose()


def test_preflight_on_copy_preserves_historical_counts_and_database_bytes(app, historical_copy):
    with app.app_context():
        before = snapshot(historical_copy)
        statements = []

        def observe(connection, cursor, statement, parameters, context, executemany):
            statements.append(statement.lstrip().split()[0].upper())

        event.listen(historical_copy, 'before_cursor_execute', observe)
        try:
            report = inspect_legacy_separation(historical_copy)
        finally:
            event.remove(historical_copy, 'before_cursor_execute', observe)
        assert set(statements) <= {'BEGIN', 'SELECT', 'PRAGMA'}
        assert report.ballots == report.participation_pairs == 2
        assert report.outstanding_review_rows == 2 and report.verified_source
        election, = report.elections
        assert election.first_choice_counts == ((2, 1), (3, 1))
        assert election.verified_ranked == election.ballots == 2
        assert snapshot(historical_copy) == before
        # The report is an aggregate plan, never a stored voter-to-ballot map.
        text = str(asdict(report))
        assert all(field not in text for field in ('user_id', 'vote_id', 'payload', 'nonce', 'session_binding'))


def test_preflight_accepts_empty_existing_schema_without_writing(app):
    with app.app_context():
        before = snapshot(db.engine)
        report = inspect_legacy_separation()
        assert report.ballots == report.participation_pairs == 0 and report.verified_source
        assert snapshot(db.engine) == before


def test_preflight_reads_old_schema_before_additive_target_tables_exist(app, historical_copy):
    # Only this generated temporary copy is altered; never project instance data.
    with historical_copy.begin() as connection:
        for model in (BallotEvidence, BallotPreference, Ballot, VoterParticipation):
            connection.exec_driver_sql(f'DROP TABLE {model.__tablename__}')
    before = snapshot(historical_copy)
    with app.app_context():
        report = inspect_legacy_separation(historical_copy)
        assert report.ballots == report.participation_pairs == 2
        assert report.verified_source
    assert snapshot(historical_copy) == before


def test_missing_vote_table_cannot_hide_orphan_history(app, historical_copy):
    with historical_copy.begin() as connection:
        connection.exec_driver_sql('DROP TABLE vote')
    before = snapshot(historical_copy)
    with app.app_context(), pytest.raises(SeparationMigrationConflict, match='without a vote table'):
        inspect_legacy_separation(historical_copy)
    assert snapshot(historical_copy) == before


def test_pristine_copy_needs_no_schema_creation(app, tmp_path):
    engine = create_engine(f'sqlite:///{tmp_path / "pristine.sqlite"}')
    with app.app_context():
        assert inspect_legacy_separation(engine).ballots == 0
    with engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT count(*) FROM sqlite_master WHERE type='table'").scalar_one() == 0
    engine.dispose()


@pytest.mark.parametrize('ranked', [False, True])
def test_unsigned_history_is_preserved_and_classified_without_certification(app, ranked):
    with app.app_context():
        record = Vote(user_id=voter('demo-voter1').id, election_id=1, candidate_id=1)
        if ranked:
            record.preferences = [VotePreference(candidate_id=candidate, rank=rank)
                                  for rank, candidate in enumerate([1, 2, 3], 1)]
        db.session.add(record)
        db.session.commit()
        before = snapshot(db.engine)
        report = inspect_legacy_separation()
        assert report.ballots == report.participation_pairs == 1
        assert not report.verified_source
        election, = report.elections
        assert election.first_choice_counts == ((1, 1),)
        assert election.unsigned_ranked == int(ranked)
        assert election.legacy_single_choice == int(not ranked)
        assert snapshot(db.engine) == before


@pytest.mark.parametrize('corruption,match', [
    ('duplicate', 'Duplicate voter/election'), ('orphan_preference', 'Orphan'),
    ('bad_reference', 'reference'), ('bad_tag', 'integrity verification'),
    ('bad_ranking', 'ranking'), ('metadata_change', 'integrity verification'),
    ('target_nonempty', 'not empty'), ('missing_schema', 'schema is incomplete'),
])
def test_preflight_blocks_unsafe_history_without_repair(app, historical_copy, corruption, match):
    with historical_copy.begin() as connection:
        if corruption == 'duplicate':
            connection.exec_driver_sql('DROP INDEX uq_vote_user_election')
            connection.exec_driver_sql('INSERT INTO vote(user_id,election_id,candidate_id,created_at) SELECT user_id,election_id,candidate_id,created_at FROM vote LIMIT 1')
        elif corruption == 'orphan_preference':
            connection.exec_driver_sql('INSERT INTO vote_preference(vote_id,candidate_id,rank) VALUES(999,1,1)')
        elif corruption == 'bad_reference':
            connection.exec_driver_sql('UPDATE vote SET user_id=999 WHERE id=(SELECT min(id) FROM vote)')
        elif corruption == 'bad_tag':
            connection.exec_driver_sql("UPDATE ballot_integrity SET tag='broken'")
        elif corruption == 'bad_ranking':
            connection.exec_driver_sql('DELETE FROM vote_preference WHERE rank=3')
        elif corruption == 'metadata_change':
            connection.exec_driver_sql("UPDATE candidate SET name='Tampered test option'")
        elif corruption == 'target_nonempty':
            connection.execute(db.insert(Ballot).values(id='a' * 64, election_id=1, candidate_id=1))
        else:
            connection.exec_driver_sql('DROP TABLE ballot_integrity')
    before = snapshot(historical_copy)
    with app.app_context(), pytest.raises(SeparationMigrationConflict, match=match):
        inspect_legacy_separation(historical_copy)
    assert snapshot(historical_copy) == before


def test_wrong_verification_key_cannot_certify_history(app, historical_copy):
    with app.app_context():
        before = snapshot(historical_copy)
        app.config['BALLOT_INTEGRITY_KEY'] = '22' * 32
        with pytest.raises(SeparationMigrationConflict, match='integrity verification'):
            inspect_legacy_separation(historical_copy)
        assert snapshot(historical_copy) == before
