"""SEC-01 extension checkpoint 6: credential and review service boundaries."""

import pytest
from sqlalchemy.exc import IntegrityError

from evp.cli import DEMO_CARD_CODES, seed_demo_data
from evp.extensions import db
from evp.models import (
    AuditLog, Election, ElectionEligibility, ElectorVerificationCredential,
    SyntheticElector, User, VoterElectionApproval, VoterRegistryLink,
)
from evp.services import audit
from evp.services.eligibility import check_eligibility
from evp.services.registry import (
    RegistryValidationError, link_voter_card, review_voter_eligibility,
)


def account(username):
    return db.session.scalar(db.select(User).where(User.username == username))


def link(actor=None, reference="DEMO-ELECTOR-004", code=None):
    voter = account("demo-voter3")
    return link_voter_card(actor or voter, voter, reference,
                           DEMO_CARD_CODES[reference] if code is None else code)


def test_verification_codes_are_salted_hashes_and_reseed_preserves_them(app):
    with app.app_context():
        credential = db.session.get(ElectorVerificationCredential, "DEMO-ELECTOR-004")
        assert credential.verification_code_hash != DEMO_CARD_CODES[credential.elector_reference]
        assert credential.verification_code_hash.startswith("scrypt:")
        assert credential.check_code(DEMO_CARD_CODES[credential.elector_reference])
        assert not credential.check_code("wrong")
        other = ElectorVerificationCredential()
        other.set_code(DEMO_CARD_CODES[credential.elector_reference])
        assert credential.verification_code_hash != other.verification_code_hash
        credential.set_code("replacement-test-only-code")
        stored_hash = credential.verification_code_hash
        db.session.commit()
        seed_demo_data()
        assert credential.verification_code_hash == stored_hash
        assert credential.check_code("replacement-test-only-code")


@pytest.mark.parametrize("admin_assists", [False, True])
def test_voter_or_admin_can_verify_link_but_link_does_not_grant_eligibility(app, admin_assists):
    with app.app_context():
        actor = account("demo-admin") if admin_assists else account("demo-voter3")
        linked = link(actor)
        db.session.commit()
        assert linked.elector_reference == "DEMO-ELECTOR-004"
        assert not check_eligibility(account("demo-voter3"), db.session.get(Election, 1)).allowed
        event = db.session.scalar(db.select(AuditLog).where(AuditLog.action == "registry.link"))
        assert event.actor_id == actor.id
        assert "DEMO-ONLY-card" not in event.details
        assert "verification_code" not in event.details
        assert audit.verify_chain().ok


@pytest.mark.parametrize("reference,code", [
    ("DEMO-ELECTOR-004", "wrong"), ("DEMO-ELECTOR-004", ""),
    ("missing-card", "wrong"), ("", "wrong"), ("x" * 81, "wrong"),
    ("DEMO-ELECTOR-004", "x" * 257),
    ("DEMO-ELECTOR-001", "DEMO-ONLY-card-001"),
])
def test_invalid_or_claimed_card_cannot_be_linked(app, reference, code):
    with app.app_context():
        with pytest.raises(RegistryValidationError, match="could not be verified"):
            link(reference=reference, code=code)
        db.session.rollback()
        assert db.session.get(VoterRegistryLink, account("demo-voter3").id) is None
        assert db.session.scalar(db.select(db.func.count(AuditLog.id))) == 0


def test_voter_cannot_link_another_account_or_replace_own_link(app):
    with app.app_context():
        with pytest.raises(RegistryValidationError, match="another voter"):
            link(actor=account("demo-voter2"))
        with pytest.raises(RegistryValidationError, match="already has"):
            voter = account("demo-voter1")
            link_voter_card(voter, voter, "DEMO-ELECTOR-004", DEMO_CARD_CODES["DEMO-ELECTOR-004"])
        assert account("demo-voter1").registry_link.elector_reference == "DEMO-ELECTOR-001"


def test_database_unique_constraint_rejects_a_second_card_owner(app):
    with app.app_context():
        link()
        db.session.commit()
        db.session.add(VoterRegistryLink(user_id=account("demo-admin").id,
                                        elector_reference="DEMO-ELECTOR-004"))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()
        assert db.session.get(VoterRegistryLink, account("demo-admin").id) is None


def test_admin_can_approve_ineligible_voter_then_revoke_and_reseed_preserves_review(app):
    with app.app_context():
        admin, voter = account("demo-admin"), account("demo-voter2")
        election = db.session.get(Election, 1)
        assert not check_eligibility(voter, election).allowed
        review = review_voter_eligibility(admin, voter, election, approved=True)
        db.session.commit()
        assert check_eligibility(voter, election).allowed
        assert review.reviewed_by == admin.id and review.reviewed_at is not None
        assert review.elector_reference == "DEMO-ELECTOR-002"
        review_voter_eligibility(admin, voter, election, approved=False)
        db.session.commit()
        seed_demo_data()
        assert not check_eligibility(voter, election).allowed
        assert db.session.get(VoterElectionApproval, (voter.id, election.id)).approved is False
        assert audit.verify_chain().ok
        assert set(db.session.scalars(db.select(AuditLog.action))) == {"registry.approve", "registry.revoke"}


def test_seed_does_not_undo_revocation_of_demo_voter1(app):
    with app.app_context():
        admin, voter = account("demo-admin"), account("demo-voter1")
        election = db.session.get(Election, 1)
        review_voter_eligibility(admin, voter, election, approved=False)
        db.session.commit()
        seed_demo_data()
        assert not check_eligibility(voter, election).allowed
        assert not db.session.get(VoterElectionApproval, (voter.id, election.id)).approved


def test_registry_grant_alone_does_not_skip_admin_approval(app):
    with app.app_context():
        link()
        voter, election = account("demo-voter3"), db.session.get(Election, 1)
        decision = db.session.scalar(db.select(ElectionEligibility).where(
            ElectionEligibility.elector_reference == "DEMO-ELECTOR-004",
            ElectionEligibility.election_id == election.id,
        ))
        decision.eligible = True
        db.session.commit()
        assert not check_eligibility(voter, election).allowed
        review_voter_eligibility(account("demo-admin"), voter, election, approved=True)
        db.session.commit()
        assert check_eligibility(voter, election).allowed


def test_approval_is_bound_to_current_card_and_selected_election(app):
    with app.app_context():
        admin, voter = account("demo-admin"), account("demo-voter1")
        election = db.session.get(Election, 1)
        other = Election(title="Other approval election", creator=admin)
        db.session.add(other)
        db.session.commit()
        assert not check_eligibility(voter, other).allowed
        voter.registry_link.elector_reference = "DEMO-ELECTOR-004"
        decision = db.session.scalar(db.select(ElectionEligibility).where(
            ElectionEligibility.elector_reference == "DEMO-ELECTOR-004",
            ElectionEligibility.election_id == election.id,
        ))
        decision.eligible = True
        db.session.commit()
        assert not check_eligibility(voter, election).allowed
        review_voter_eligibility(admin, voter, election, approved=True)
        db.session.commit()
        assert check_eligibility(voter, election).allowed
        assert not check_eligibility(voter, other).allowed


@pytest.mark.parametrize("active,enrolled", [(False, True), (True, False)])
def test_admin_cannot_override_inactive_or_unenrolled_registry(app, active, enrolled):
    with app.app_context():
        elector = db.session.get(SyntheticElector, "DEMO-ELECTOR-002")
        elector.active, elector.enrolled = active, enrolled
        db.session.commit()
        with pytest.raises(RegistryValidationError, match="cannot be approved"):
            review_voter_eligibility(account("demo-admin"), account("demo-voter2"),
                                     db.session.get(Election, 1), approved=True)
        db.session.rollback()
        assert not check_eligibility(account("demo-voter2"), db.session.get(Election, 1)).allowed


def test_non_admin_and_client_boolean_text_cannot_grant_eligibility(app):
    with app.app_context():
        voter = account("demo-voter2")
        election = db.session.get(Election, 1)
        for actor in (voter, None, User(id=voter.id, username="forged", role="admin")):
            with pytest.raises(RegistryValidationError, match="Only an administrator"):
                review_voter_eligibility(actor, voter, election, approved=True)
        with pytest.raises(RegistryValidationError, match="approve or revoke"):
            review_voter_eligibility(account("demo-admin"), voter, election, approved="true")
        assert not check_eligibility(voter, election).allowed


@pytest.mark.parametrize("target,election_id", [("demo-voter3", 1), ("demo-admin", 1), ("demo-voter2", 999)])
def test_review_rejects_unlinked_nonvoter_or_invalid_election(app, target, election_id):
    with app.app_context():
        with pytest.raises(RegistryValidationError):
            review_voter_eligibility(account("demo-admin"), account(target),
                                     db.session.get(Election, election_id), approved=True)


def test_revocation_remains_available_for_inactive_elector(app):
    with app.app_context():
        voter, election = account("demo-voter1"), db.session.get(Election, 1)
        db.session.get(SyntheticElector, "DEMO-ELECTOR-001").active = False
        db.session.commit()
        review_voter_eligibility(account("demo-admin"), voter, election, approved=False)
        db.session.commit()
        assert not db.session.get(VoterElectionApproval, (voter.id, election.id)).approved


@pytest.mark.parametrize("key", ["verification_code", "verification_code_hash"])
def test_card_secrets_are_refused_by_existing_audit_service(app, key):
    with app.app_context():
        with pytest.raises(audit.AuditLogError):
            audit.record("registry.link", details={key: "must-not-be-logged"})


def test_link_and_approval_can_be_rolled_back_with_their_audit_entries(app):
    with app.app_context():
        link()
        db.session.rollback()
        voter = account("demo-voter3")
        assert db.session.get(VoterRegistryLink, voter.id) is None
        assert db.session.scalar(db.select(db.func.count(AuditLog.id))) == 0
        voter = account("demo-voter2")
        review_voter_eligibility(account("demo-admin"), voter, db.session.get(Election, 1), approved=True)
        db.session.rollback()
        assert db.session.get(VoterElectionApproval, (voter.id, 1)) is None
        assert not check_eligibility(voter, db.session.get(Election, 1)).allowed
        assert db.session.scalar(db.select(db.func.count(AuditLog.id))) == 0
