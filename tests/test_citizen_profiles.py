"""SEC-01 — Synthetic demographics, live age and citizenship enforcement."""

from datetime import date, datetime, timezone

import pytest
from sqlalchemy import inspect

from evp import create_app
from evp.cli import seed_demo_data
from evp.demo_citizens import DEMO_CITIZEN_DETAILS
from evp.extensions import db
from evp.models import (
    Election, ElectionEligibility, ElectorVerificationCredential,
    SyntheticCitizenProfile, User, VoterElectionApproval,
)
from evp.services.eligibility import check_eligibility
from evp.services.registry import RegistryValidationError, review_voter_eligibility


def user(username="demo-voter1"):
    return db.session.scalar(db.select(User).where(User.username == username))


def test_seed_has_25_fictional_people_with_all_required_details_and_age_groups(app):
    with app.app_context():
        profiles = db.session.scalars(db.select(SyntheticCitizenProfile)).all()
        assert len(profiles) == len(DEMO_CITIZEN_DETAILS) == 25
        assert len({row.full_name for row in profiles}) == 25
        assert all(" " in row.full_name and isinstance(row.date_of_birth, date) for row in profiles)
        assert {row.is_citizen for row in profiles} == {True, False}
        ages = [row.age_on(date(2026, 10, 22)) for row in profiles]
        for lower, upper in ((0, 12), (13, 17), (18, 24), (25, 39), (40, 59), (60, 120)):
            assert any(lower <= age <= upper for age in ages)
        assert db.session.scalar(db.select(db.func.count(ElectorVerificationCredential.elector_reference))) == 25


@pytest.mark.parametrize("born,on_date,expected", [
    (date(2008, 10, 22), date(2026, 10, 21), 17),
    (date(2008, 10, 22), date(2026, 10, 22), 18),
    (date(2008, 10, 22), date(2026, 10, 23), 18),
    (date(2008, 2, 29), date(2026, 2, 28), 17),
    (date(2008, 2, 29), date(2026, 3, 1), 18),
    (date(2030, 1, 1), date(2026, 10, 22), None),
])
def test_completed_age_uses_actual_birthday_not_year_alone(born, on_date, expected):
    assert SyntheticCitizenProfile(date_of_birth=born).age_on(on_date) == expected


def test_age_property_uses_same_utc_date_as_sqlite(app, monkeypatch):
    from evp import models
    with app.app_context():
        profile = db.session.get(SyntheticCitizenProfile, "DEMO-ELECTOR-001")
        actual_age = profile.age
        row = db.session.execute(db.text(
            "SELECT age FROM citizen_registry_overview WHERE elector_reference = :ref AND election_id = 1"
        ).bindparams(ref=profile.elector_reference), bind_arguments={"bind": db.engines["registry"]}).one()
        assert row.age == actual_age
        monkeypatch.setattr(models, "utc_now", lambda: datetime(2026, 4, 11, tzinfo=timezone.utc))
        assert profile.age == 26
        monkeypatch.setattr(models, "utc_now", lambda: datetime(2026, 4, 12, tzinfo=timezone.utc))
        assert profile.age == 27


def test_sqlite_view_exposes_demographics_age_and_registry_eligibility(app):
    with app.app_context():
        engine = db.engines["registry"]
        assert "citizen_registry_overview" in inspect(engine).get_view_names()
        with engine.connect() as connection:
            rows = connection.exec_driver_sql("SELECT * FROM citizen_registry_overview ORDER BY elector_reference").mappings().all()
        assert len(rows) == 25
        assert rows[0]["full_name"] == "Aarav Sharma"
        assert {"date_of_birth", "age", "age_group", "is_citizen", "citizen_eligible", "registry_eligible", "eligible"} <= rows[0].keys()
        assert rows[0]["eligible"] == 1
        assert rows[5]["citizen_eligible"] == 0  # Child
        assert rows[12]["is_citizen"] == 0 and rows[12]["eligible"] == 0


def test_reseeding_preserves_changed_demographics_credentials_and_reviews(app):
    with app.app_context():
        profile = db.session.get(SyntheticCitizenProfile, "DEMO-ELECTOR-001")
        profile.full_name, profile.date_of_birth, profile.is_citizen = "Changed Fictional Name", date(2010, 1, 1), False
        credential = db.session.get(ElectorVerificationCredential, profile.elector_reference)
        old_hash = credential.verification_code_hash
        decision = db.session.scalar(db.select(ElectionEligibility).where(
            ElectionEligibility.elector_reference == profile.elector_reference,
            ElectionEligibility.election_id == 1,
        ))
        decision.eligible = False
        db.session.get(VoterElectionApproval, (user().id, 1)).approved = False
        db.session.commit()
        seed_demo_data()
        seed_demo_data()
        assert db.session.scalar(db.select(db.func.count(SyntheticCitizenProfile.elector_reference))) == 25
        assert profile.full_name == "Changed Fictional Name"
        assert profile.date_of_birth == date(2010, 1, 1) and not profile.is_citizen
        assert credential.verification_code_hash == old_hash
        assert not decision.eligible
        assert not db.session.get(VoterElectionApproval, (user().id, 1)).approved


@pytest.mark.parametrize("condition", ["underage", "noncitizen", "future_dob", "missing_profile", "blank_name"])
def test_demographics_deny_even_previously_approved_voter_and_cannot_be_admin_overridden(app, condition):
    with app.app_context():
        profile = db.session.get(SyntheticCitizenProfile, "DEMO-ELECTOR-001")
        if condition == "underage":
            profile.date_of_birth = date(2020, 1, 1)
        elif condition == "noncitizen":
            profile.is_citizen = False
        elif condition == "future_dob":
            profile.date_of_birth = date(2100, 1, 1)
        elif condition == "blank_name":
            profile.full_name = "   "
        else:
            db.session.delete(profile)
        db.session.commit()
        election = db.session.get(Election, 1)
        assert not check_eligibility(user(), election).allowed
        with pytest.raises(RegistryValidationError):
            review_voter_eligibility(user("demo-admin"), user(), election, approved=True)
        db.session.rollback()
        review_voter_eligibility(user("demo-admin"), user(), election, approved=False)
        db.session.commit()
        assert not db.session.get(VoterElectionApproval, (user().id, 1)).approved


@pytest.mark.parametrize("condition", ["underage", "noncitizen"])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_client_citizenship_and_age_claims_cannot_override_registry(app, client, login, condition, method):
    login()
    with app.app_context():
        profile = db.session.get(SyntheticCitizenProfile, "DEMO-ELECTOR-001")
        if condition == "underage":
            profile.date_of_birth = date(2020, 1, 1)
        else:
            profile.is_citizen = False
        db.session.commit()
    response = client.open("/voter/elections/1", method=method, data={
        "rank_1": "1", "rank_2": "2", "rank_3": "3", "age": "30", "is_citizen": "true", "date_of_birth": "1990-01-01",
    })
    assert response.status_code == 403
    assert b'name="rank_1"' not in response.data


def test_18th_birthday_changes_age_gate_without_rewriting_record(app, monkeypatch):
    from evp import models
    with app.app_context():
        profile = db.session.get(SyntheticCitizenProfile, "DEMO-ELECTOR-001")
        profile.date_of_birth = date(2008, 10, 22)
        db.session.commit()
        monkeypatch.setattr(models, "utc_now", lambda: datetime(2026, 10, 21, tzinfo=timezone.utc))
        assert not check_eligibility(user(), db.session.get(Election, 1)).allowed
        monkeypatch.setattr(models, "utc_now", lambda: datetime(2026, 10, 22, tzinfo=timezone.utc))
        assert check_eligibility(user(), db.session.get(Election, 1)).allowed


def test_age_and_citizenship_alone_do_not_grant_election_permission(app):
    with app.app_context():
        assert db.session.get(SyntheticCitizenProfile, "DEMO-ELECTOR-002").age >= 18
        assert not check_eligibility(user("demo-voter2"), db.session.get(Election, 1)).allowed


def test_upgrade_from_existing_registry_adds_profiles_without_losing_records(tmp_path):
    application = create_app({"TESTING": True, "SECRET_KEY": "test-only-secret",
                              "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'app.sqlite'}",
                              "SQLALCHEMY_BINDS": {"registry": f"sqlite:///{tmp_path / 'registry.sqlite'}"}})
    try:
        with application.app_context():
            db.create_all()
            seed_demo_data()
            before_hash = db.session.get(ElectorVerificationCredential, "DEMO-ELECTOR-001").verification_code_hash
            user().set_password("preserved custom passphrase")
            db.session.commit()
            db.session.remove()
            with db.engines["registry"].begin() as connection:
                connection.exec_driver_sql("DROP VIEW citizen_registry_overview")
                connection.exec_driver_sql("DROP TABLE synthetic_citizen_profile")
        runner = application.test_cli_runner()
        assert runner.invoke(args=["init-db"]).exit_code == 0
        assert runner.invoke(args=["seed-demo"]).exit_code == 0
        with application.app_context():
            assert user().check_password("preserved custom passphrase")
            assert db.session.get(ElectorVerificationCredential, "DEMO-ELECTOR-001").verification_code_hash == before_hash
            assert db.session.scalar(db.select(db.func.count(SyntheticCitizenProfile.elector_reference))) == 25
    finally:
        with application.app_context():
            db.session.remove()
            for engine in db.engines.values():
                engine.dispose()


def test_registry_profile_outage_denies_ballot(app, client, login):
    login()
    with app.app_context():
        with db.engines["registry"].begin() as connection:
            connection.exec_driver_sql("DROP TABLE synthetic_citizen_profile")
    assert client.get("/voter/elections/1").status_code == 503
