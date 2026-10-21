"""SEC-01 checkpoint 2: stored account mappings and authority decisions."""

from time import perf_counter

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError, OperationalError

from evp.cli import seed_demo_data
from evp.extensions import db
from evp.models import Election, ElectionEligibility, SyntheticElector, User, VoterRegistryLink
from evp.services.registry import review_voter_eligibility
from evp.services.eligibility import EligibilityStatus, check_eligibility


def voter(username="demo-voter1"):
    return db.session.scalar(db.select(User).where(User.username == username))


def test_seeded_accounts_have_explicit_distinct_mappings(app):
    with app.app_context():
        assert voter().registry_link.elector_reference == "DEMO-ELECTOR-001"
        assert voter("demo-voter2").registry_link.elector_reference == "DEMO-ELECTOR-002"
        assert voter("demo-admin").registry_link is None
        assert db.session.scalar(db.select(db.func.count(VoterRegistryLink.user_id))) == 2


def test_eligible_account_receives_positive_decision(app):
    with app.app_context():
        started = perf_counter()
        decision = check_eligibility(voter(), db.session.get(Election, 1))
        print(f"SEC-01 local eligibility lookup: {perf_counter() - started:.4f}s")
        assert decision.status is EligibilityStatus.ELIGIBLE
        assert decision.allowed is True


def test_ineligible_account_receives_negative_decision(app):
    with app.app_context():
        decision = check_eligibility(voter("demo-voter2"), db.session.get(Election, 1))
        assert decision.status is EligibilityStatus.NOT_ELIGIBLE
        assert decision.allowed is False


@pytest.mark.parametrize("account", [None, "transient", "unknown"])
def test_missing_or_unpersisted_user_is_not_authenticated(app, account):
    with app.app_context():
        user = None if account is None else User(username="not-persisted", role="voter")
        if account == "unknown":
            user.id = 999999
        decision = check_eligibility(user, db.session.get(Election, 1))
        assert decision.status is EligibilityStatus.NOT_AUTHENTICATED
        assert decision.allowed is False


def test_admin_role_does_not_imply_voter_eligibility(app):
    with app.app_context():
        decision = check_eligibility(voter("demo-admin"), db.session.get(Election, 1))
        assert decision.status is EligibilityStatus.NOT_ELIGIBLE
        assert not decision.allowed


def test_voter_without_mapping_is_denied(app):
    with app.app_context():
        user = User(username="unmapped-demo-account", role="voter")
        user.set_password("test-only-password")
        db.session.add(user)
        db.session.commit()
        decision = check_eligibility(user, db.session.get(Election, 1))
        assert decision.status is EligibilityStatus.NO_REGISTRY_RECORD
        assert not decision.allowed


def test_mapping_to_nonexistent_registry_record_is_denied(app):
    with app.app_context():
        user = voter()
        user.registry_link.elector_reference = "DEMO-ELECTOR-NOT-FOUND"
        db.session.commit()
        decision = check_eligibility(user, db.session.get(Election, 1))
        assert decision.status is EligibilityStatus.NO_REGISTRY_RECORD
        assert not decision.allowed


@pytest.mark.parametrize("active,enrolled", [(False, True), (True, False), (False, False)])
def test_inactive_or_unenrolled_elector_is_denied(app, active, enrolled):
    with app.app_context():
        elector = db.session.get(SyntheticElector, "DEMO-ELECTOR-001")
        elector.active, elector.enrolled = active, enrolled
        db.session.commit()
        decision = check_eligibility(voter(), db.session.get(Election, 1))
        assert decision.status is EligibilityStatus.INACTIVE_OR_INVALID
        assert not decision.allowed


def test_inactive_seed_record_is_denied_despite_positive_election_flag(app):
    with app.app_context():
        user = voter()
        user.registry_link.elector_reference = "DEMO-ELECTOR-003"
        db.session.commit()
        decision = check_eligibility(user, db.session.get(Election, 1))
        assert decision.status is EligibilityStatus.INACTIVE_OR_INVALID
        assert not decision.allowed


def test_eligibility_for_one_election_does_not_grant_another(app):
    with app.app_context():
        other = Election(title="Other synthetic election", creator=voter("demo-admin"))
        db.session.add(other)
        db.session.commit()
        assert check_eligibility(voter(), db.session.get(Election, 1)).allowed
        assert check_eligibility(voter(), other).status is EligibilityStatus.NOT_ELIGIBLE
        db.session.add(ElectionEligibility(
            elector_reference="DEMO-ELECTOR-001", election_id=other.id, eligible=False
        ))
        db.session.commit()
        assert not check_eligibility(voter(), other).allowed
        decision = db.session.scalar(db.select(ElectionEligibility).where(
            ElectionEligibility.election_id == other.id,
            ElectionEligibility.elector_reference == "DEMO-ELECTOR-001",
        ))
        decision.eligible = True
        db.session.commit()
        # SEC-01 — A registry flag alone cannot substitute for admin review.
        assert not check_eligibility(voter(), other).allowed
        review_voter_eligibility(voter("demo-admin"), voter(), other, approved=True)
        db.session.commit()
        assert check_eligibility(voter(), other).allowed


@pytest.mark.parametrize("election", [None, "transient", "unknown"])
def test_missing_or_unpersisted_election_is_denied(app, election):
    with app.app_context():
        selected = None if election is None else Election(title="Not persisted", created_by=1)
        if election == "unknown":
            selected.id = 999999
        decision = check_eligibility(voter(), selected)
        assert decision.status is EligibilityStatus.INACTIVE_OR_INVALID
        assert not decision.allowed


def test_service_rereads_registry_after_external_change(app):
    with app.app_context():
        user, election = voter(), db.session.get(Election, 1)
        assert check_eligibility(user, election).allowed
        # Simulate a registry operator updating the separate authority between
        # two decisions; the same application session must not reuse a grant.
        db.session.commit()
        engine = create_engine(app.config["SQLALCHEMY_BINDS"]["registry"])
        try:
            with engine.begin() as connection:
                connection.exec_driver_sql(
                    "UPDATE election_eligibility SET eligible = 0 WHERE elector_reference = ? AND election_id = ?",
                    ("DEMO-ELECTOR-001", election.id),
                )
        finally:
            engine.dispose()
        decision = check_eligibility(user, election)
        assert decision.status is EligibilityStatus.NOT_ELIGIBLE
        assert not decision.allowed


def test_registry_database_failure_does_not_grant_access(app, monkeypatch):
    with app.app_context():
        user, election = voter(), db.session.get(Election, 1)
        original = db.session.scalar

        def unavailable(statement, *args, **kwargs):
            if statement.column_descriptions[0]["entity"] is SyntheticElector:
                raise OperationalError("SELECT synthetic_elector", {}, Exception("unavailable"))
            return original(statement, *args, **kwargs)

        monkeypatch.setattr(db.session, "scalar", unavailable)
        decision = check_eligibility(user, election)
        assert decision.status is EligibilityStatus.REGISTRY_UNAVAILABLE
        assert not decision.allowed


def test_repeated_seed_preserves_mapping_and_negative_registry_decision(app):
    with app.app_context():
        user = voter()
        user.registry_link.elector_reference = "DEMO-ELECTOR-003"
        db.session.commit()
        for _ in range(2):
            seed_demo_data()
        assert user.registry_link.elector_reference == "DEMO-ELECTOR-003"
        assert db.session.scalar(db.select(db.func.count(VoterRegistryLink.user_id))) == 2
        assert not check_eligibility(user, db.session.get(Election, 1)).allowed


def test_mapping_cannot_assign_same_elector_to_two_accounts(app):
    with app.app_context():
        voter("demo-voter2").registry_link.elector_reference = "DEMO-ELECTOR-001"
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()
