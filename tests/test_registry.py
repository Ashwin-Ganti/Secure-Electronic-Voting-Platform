"""SEC-01 checkpoint 1: synthetic authority storage, not ballot enforcement."""

import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError

from evp import create_app
from evp.cli import DEMO_ACCOUNTS, DEMO_ELECTION_TITLE, DEMO_ELECTORS, seed_demo_data
from evp.extensions import db
from evp.models import Election, ElectionEligibility, SyntheticElector, User


def test_registry_uses_separate_database(app):
    with app.app_context():
        assert db.engine.url.database != db.engines["registry"].url.database
        assert "user" in inspect(db.engine).get_table_names()
        assert "synthetic_elector" not in inspect(db.engine).get_table_names()
        assert set(inspect(db.engines["registry"]).get_table_names()) == {
            "synthetic_elector", "election_eligibility", "elector_verification_credential",
            "synthetic_citizen_profile",
        }


def test_synthetic_seed_scenarios_can_be_queried(app):
    with app.app_context():
        election = db.session.scalar(db.select(Election).where(Election.title == DEMO_ELECTION_TITLE))
        decisions = db.session.scalars(db.select(ElectionEligibility).where(
            ElectionEligibility.election_id == election.id
        ).order_by(ElectionEligibility.elector_reference)).all()
        assert [row.elector_reference for row in decisions] == [row[0] for row in DEMO_ELECTORS]
        assert [(row.elector.active, row.elector.enrolled, row.eligible) for row in decisions] == [
            row[1:4] for row in DEMO_ELECTORS
        ]
        assert decisions[0].elector.election_eligibilities[0].id == decisions[0].id
        assert db.session.scalar(db.select(db.func.count(User.id))) == len(DEMO_ACCOUNTS)


def test_registry_decisions_are_election_specific(app):
    with app.app_context():
        original = db.session.scalar(db.select(ElectionEligibility).where(
            ElectionEligibility.elector_reference == "DEMO-ELECTOR-001"
        ))
        admin = db.session.scalar(db.select(User).where(User.username == "demo-admin"))
        other_election = Election(title="Another synthetic election", creator=admin)
        db.session.add(other_election)
        db.session.flush()
        db.session.add(ElectionEligibility(
            elector_reference=original.elector_reference, election_id=other_election.id,
            eligible=False, reason="Not eligible for the other synthetic election",
        ))
        db.session.commit()
        db.session.remove()
        rows = db.session.scalars(db.select(ElectionEligibility).where(
            ElectionEligibility.elector_reference == "DEMO-ELECTOR-001"
        ).order_by(ElectionEligibility.election_id)).all()
        assert [row.eligible for row in rows] == [True, False]
        assert rows[0].election_id != rows[1].election_id


def test_repeated_seeding_preserves_registry_decisions(app):
    with app.app_context():
        elector = db.session.get(SyntheticElector, "DEMO-ELECTOR-001")
        elector.active = False
        decision = db.session.scalar(db.select(ElectionEligibility).where(
            ElectionEligibility.elector_reference == elector.reference
        ))
        decision.eligible = False
        db.session.commit()
        seed_demo_data()
        seed_demo_data()
        assert db.session.scalar(db.select(db.func.count(SyntheticElector.reference))) == len(DEMO_ELECTORS)
        assert db.session.scalar(db.select(db.func.count(ElectionEligibility.id))) == len(DEMO_ELECTORS)
        assert elector.active is False
        assert decision.eligible is False


def test_registry_rejects_duplicate_elector_election_pair(app):
    with app.app_context():
        existing = db.session.scalar(db.select(ElectionEligibility))
        db.session.add(ElectionEligibility(
            elector_reference=existing.elector_reference,
            election_id=existing.election_id, eligible=False,
        ))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


def test_init_and_seed_create_both_databases_and_use_actual_election_id(tmp_path):
    application_db = tmp_path / "app.sqlite"
    registry_db = tmp_path / "authority.sqlite"
    app = create_app({
        "TESTING": True, "SECRET_KEY": "test-only-secret",
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{application_db}",
        "SQLALCHEMY_BINDS": {"registry": f"sqlite:///{registry_db}"},
    })
    runner = app.test_cli_runner()
    try:
        assert runner.invoke(args=["init-db"]).exit_code == 0
        assert application_db.exists() and registry_db.exists()
        with app.app_context():
            admin = User(username="existing-admin", role="admin")
            admin.set_password("test-only-password")
            db.session.add(admin)
            db.session.flush()
            db.session.add(Election(title="Existing election", creator=admin))
            db.session.commit()
        for _ in range(2):
            result = runner.invoke(args=["seed-demo"])
            assert result.exit_code == 0, result.output
        with app.app_context():
            sample = db.session.scalar(db.select(Election).where(Election.title == DEMO_ELECTION_TITLE))
            assert sample.id != 1
            assert set(db.session.scalars(db.select(ElectionEligibility.election_id))) == {sample.id}
            assert db.session.scalar(db.select(db.func.count(SyntheticElector.reference))) == len(DEMO_ELECTORS)
    finally:
        with app.app_context():
            db.session.remove()
            for engine in db.engines.values():
                engine.dispose()


def test_explicit_reset_clears_application_and_registry(app):
    runner = app.test_cli_runner()
    cancelled = runner.invoke(args=["init-db", "--reset"], input="n\n")
    assert cancelled.exit_code != 0
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(SyntheticElector.reference))) == len(DEMO_ELECTORS)
    result = runner.invoke(args=["init-db", "--reset"], input="y\n")
    assert result.exit_code == 0, result.output
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(User.id))) == 0
        assert db.session.scalar(db.select(db.func.count(SyntheticElector.reference))) == 0
        assert db.session.scalar(db.select(db.func.count(ElectionEligibility.id))) == 0
    assert runner.invoke(args=["seed-demo"]).exit_code == 0
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(SyntheticElector.reference))) == len(DEMO_ELECTORS)
        assert db.session.scalar(db.select(db.func.count(ElectionEligibility.id))) == len(DEMO_ELECTORS)
