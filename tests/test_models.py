from evp import create_app
from evp.cli import DEMO_ACCOUNTS
from evp.extensions import db
from evp.models import Candidate, Election, User, Vote
from tests.ballot_helpers import cast_vote


def test_models_relationships_and_persistence(app):
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        election = db.session.get(Election, 1)
        candidate = election.candidates[0]
        cast_vote(voter, election, [c.id for c in election.candidates])
        db.session.remove()
        election = db.session.get(Election, 1)
        assert len(election.candidates) == 3
        assert election.creator.role == "admin"
        assert len(election.votes) == 1
        vote = election.votes[0]
        assert vote.candidate.election.id == election.id
        assert not hasattr(vote, "user_id")
        assert vote.candidate.votes[0].id == vote.id
        assert not hasattr(vote, "created_at")
        voter = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        assert voter.password_hash != "TEST-ONLY-long-voter1-pass"
        assert voter.check_password("TEST-ONLY-long-voter1-pass")
    # A second application instance verifies data survived beyond the original session.
    second = create_app({"TESTING": True, "SECRET_KEY": "test-only-secret",
                         "SQLALCHEMY_DATABASE_URI": app.config["SQLALCHEMY_DATABASE_URI"],
                         "SQLALCHEMY_BINDS": app.config["SQLALCHEMY_BINDS"],
                         "BALLOT_INTEGRITY_KEY": app.config["BALLOT_INTEGRITY_KEY"]})
    with second.app_context():
        assert db.session.scalar(db.select(db.func.count(User.id))) == len(DEMO_ACCOUNTS)
        assert db.session.scalar(db.select(db.func.count(Election.id))) == 1
        assert db.session.scalar(db.select(db.func.count(Candidate.id))) == 3
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()


def test_cli_initialization_and_repeatable_seed(app):
    runner = app.test_cli_runner()
    assert runner.invoke(args=["init-db"]).exit_code == 0
    for _ in range(2):
        result = runner.invoke(args=["seed-demo"])
        assert result.exit_code == 0
        assert "DEMO-ONLY" in result.output
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(User.id))) == len(DEMO_ACCOUNTS)
        assert db.session.scalar(db.select(db.func.count(Election.id))) == 1
        assert db.session.scalar(db.select(db.func.count(Candidate.id))) == 3
        voter = db.session.scalar(db.select(User).where(User.role == "voter"))
        election = db.session.get(Election, 1)
        cast_vote(voter, election, [c.id for c in election.candidates])
        election.status = "closed"
        db.session.commit()
    assert runner.invoke(args=["seed-demo"]).exit_code == 0
    assert runner.invoke(args=["init-db"]).exit_code == 0
    with app.app_context():
        assert db.session.get(Election, 1).status == "closed"
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1
    cancelled = runner.invoke(args=["init-db", "--reset"], input="n\n")
    assert cancelled.exit_code != 0
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1
    assert runner.invoke(args=["init-db", "--reset"], input="y\n").exit_code == 0
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(User.id))) == 0


def test_cli_on_fresh_database(tmp_path):
    app = create_app({"TESTING": True, "SECRET_KEY": "test-only-secret",
                      "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'fresh.sqlite'}",
                      "SQLALCHEMY_BINDS": {
                          "registry": f"sqlite:///{tmp_path / 'fresh-registry.sqlite'}"
                      }})
    runner = app.test_cli_runner()
    assert runner.invoke(args=["init-db"]).exit_code == 0
    assert runner.invoke(args=["seed-demo"]).exit_code == 0
    assert app.test_client().post("/login", data={"username": "demo-admin", "password": "TEST-ONLY-long-admin-pass"}, follow_redirects=True).status_code == 200
    with app.app_context():
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()
