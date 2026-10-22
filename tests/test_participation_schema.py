"""SEC07 participation enforcement and non-destructive legacy compatibility gate."""
import sqlite3

import pytest
from sqlalchemy.exc import IntegrityError

from evp import create_app
from evp.extensions import db
from evp.models import Candidate, Election, User, Vote, VoterParticipation


def test_database_rejects_second_vote_for_same_pair(app):
    with app.app_context():
        voter_id = db.session.scalar(db.select(User.id).where(User.username == "demo-voter1"))
        db.session.add(VoterParticipation(user_id=voter_id, election_id=1))
        db.session.commit()
        db.session.add(VoterParticipation(user_id=voter_id, election_id=1))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()
        assert db.session.scalar(db.select(db.func.count(VoterParticipation.user_id))) == 1
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 0


def test_uniqueness_is_per_voter_and_election(app):
    with app.app_context():
        voters = db.session.scalars(db.select(User).where(User.role == "voter").order_by(User.id)).all()
        original = db.session.get(Election, 1)
        other = Election(title="Separate election", creator=original.creator)
        candidate = Candidate(election=other, name="Other candidate")
        db.session.add_all([other, candidate])
        db.session.flush()
        db.session.add_all([
            VoterParticipation(user_id=voters[0].id, election_id=1),
            VoterParticipation(user_id=voters[1].id, election_id=1),
            VoterParticipation(user_id=voters[0].id, election_id=other.id),
        ])
        db.session.commit()
        assert db.session.scalar(db.select(db.func.count(VoterParticipation.user_id))) == 3


@pytest.fixture
def historical_app(tmp_path):
    path = tmp_path / "historical.sqlite"
    with sqlite3.connect(path) as connection:
        connection.execute(
            "CREATE TABLE vote (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, "
            "election_id INTEGER NOT NULL, candidate_id INTEGER NOT NULL, created_at DATETIME NOT NULL)"
        )
        connection.execute("INSERT INTO vote VALUES (7, 2, 3, 4, '2026-01-01 00:00:00')")
    app = create_app({
        "TESTING": True, "SECRET_KEY": "test-only-secret",
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{path}",
        "SQLALCHEMY_BINDS": {"registry": f"sqlite:///{tmp_path / 'registry.sqlite'}"},
    })
    yield app, path
    with app.app_context():
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()


def test_legacy_upgrade_is_blocked_without_rewriting_rows(historical_app):
    app, path = historical_app
    with sqlite3.connect(path) as connection:
        before = connection.execute("SELECT * FROM vote").fetchall()
    for _ in range(2):
        result = app.test_cli_runner().invoke(args=["init-db"])
        assert result.exit_code != 0
        assert "explicit verified storage upgrade" in result.output
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT * FROM vote").fetchall() == before
        assert connection.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall() == [("vote",)]


@pytest.mark.parametrize("command", ["init-db", "seed-demo"])
def test_historical_duplicates_stop_upgrade_without_deletion(historical_app, command):
    app, path = historical_app
    with sqlite3.connect(path) as connection:
        connection.execute("INSERT INTO vote VALUES (8, 2, 3, 5, '2026-02-01 00:00:00')")
        before = connection.execute("SELECT * FROM vote ORDER BY id").fetchall()
    result = app.test_cli_runner().invoke(args=[command])
    assert result.exit_code != 0
    assert "legacy or incompatible ballot schema" in result.output
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT * FROM vote ORDER BY id").fetchall() == before
        assert connection.execute("PRAGMA index_list(vote)").fetchall() == []
        assert connection.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall() == [("vote",)]


@pytest.mark.parametrize("definition", [
    "CREATE INDEX uq_vote_user_election ON vote (user_id, election_id)",
    "CREATE UNIQUE INDEX uq_vote_user_election ON vote (user_id)",
    "CREATE UNIQUE INDEX uq_vote_user_election ON vote (user_id, election_id) WHERE election_id=1",
])
def test_incompatible_named_index_blocks_upgrade(historical_app, definition):
    app, path = historical_app
    with sqlite3.connect(path) as connection:
        connection.execute(definition)
        before = connection.execute("SELECT * FROM vote").fetchall()
    result = app.test_cli_runner().invoke(args=["init-db"])
    assert result.exit_code != 0
    assert "legacy or incompatible ballot schema" in result.output
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT * FROM vote").fetchall() == before


def test_receipt_upgrade_preserves_current_anonymous_ballot_and_evidence(app):
    from evp.models import BallotIntegrity
    from tests.ballot_helpers import cast_vote
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.username == 'demo-voter1'))
        election = db.session.get(Election, 1)
        vote_id = cast_vote(voter, election, [candidate.id for candidate in election.candidates]).id
        payload = db.session.get(BallotIntegrity, vote_id).payload
        db.session.remove()
        with db.engine.begin() as connection:
            # Simulate the SEC07 schema before foundation added SEC18 receipts.
            connection.exec_driver_sql('DROP INDEX uq_vote_receipt_id')
            connection.exec_driver_sql('ALTER TABLE vote DROP COLUMN receipt_id')
    for _ in range(2):
        result = app.test_cli_runner().invoke(args=['init-db'])
        assert result.exit_code == 0, result.output
    with app.app_context():
        assert db.session.get(Vote, vote_id).receipt_id is None
        assert db.session.get(BallotIntegrity, vote_id).payload == payload
        assert not hasattr(Vote, 'user_id')
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == 1
