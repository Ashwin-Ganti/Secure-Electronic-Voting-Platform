"""SEC-02 checkpoint 1: database enforcement and non-destructive upgrades."""
import sqlite3

import pytest
from sqlalchemy.exc import IntegrityError

from evp import create_app
from evp.extensions import db
from evp.models import Candidate, Election, User, Vote


def test_database_rejects_second_vote_for_same_pair(app):
    with app.app_context():
        voter_id = db.session.scalar(db.select(User.id).where(User.username == "demo-voter1"))
        db.session.add(Vote(user_id=voter_id, election_id=1, candidate_id=1))
        db.session.commit()
        db.session.add(Vote(user_id=voter_id, election_id=1, candidate_id=2))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1
        assert db.session.scalar(db.select(Vote.candidate_id)) == 1


def test_uniqueness_is_per_voter_and_election(app):
    with app.app_context():
        voters = db.session.scalars(db.select(User).where(User.role == "voter").order_by(User.id)).all()
        original = db.session.get(Election, 1)
        other = Election(title="Separate election", creator=original.creator)
        candidate = Candidate(election=other, name="Other candidate")
        db.session.add_all([other, candidate])
        db.session.flush()
        db.session.add_all([
            Vote(user_id=voters[0].id, election_id=1, candidate_id=1),
            Vote(user_id=voters[1].id, election_id=1, candidate_id=2),
            Vote(user_id=voters[0].id, election_id=other.id, candidate_id=candidate.id),
        ])
        db.session.commit()
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 3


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


def test_upgrade_preserves_historical_vote_and_is_repeatable(historical_app):
    app, path = historical_app
    with sqlite3.connect(path) as connection:
        before = connection.execute("SELECT id, user_id, election_id, candidate_id, created_at FROM vote").fetchall()
    for _ in range(2):
        result = app.test_cli_runner().invoke(args=["init-db"])
        assert result.exit_code == 0, result.output
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT id, user_id, election_id, candidate_id, created_at FROM vote").fetchall() == before
        # SEC-18 adds a nullable receipt without changing historical vote fields.
        assert connection.execute("SELECT receipt_id FROM vote").fetchall() == [(None,)]
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("INSERT INTO vote (id, user_id, election_id, candidate_id, created_at) VALUES (8, 2, 3, 5, '2026-02-01 00:00:00')")


@pytest.mark.parametrize("command", ["init-db", "seed-demo"])
def test_historical_duplicates_stop_upgrade_without_deletion(historical_app, command):
    app, path = historical_app
    with sqlite3.connect(path) as connection:
        connection.execute("INSERT INTO vote VALUES (8, 2, 3, 5, '2026-02-01 00:00:00')")
        before = connection.execute("SELECT * FROM vote ORDER BY id").fetchall()
    result = app.test_cli_runner().invoke(args=[command])
    assert result.exit_code != 0
    assert "historical duplicate votes" in result.output
    assert "voter_id=2, election_id=3, rows=2" in result.output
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
    assert "unexpected definition" in result.output
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT * FROM vote").fetchall() == before
