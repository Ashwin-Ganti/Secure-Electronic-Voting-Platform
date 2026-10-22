"""SEC-01 — New usernames must match the verified synthetic citizen's name."""

import pytest

from evp.cli import DEMO_ACCOUNTS, DEMO_CARD_CODES
from evp.extensions import db
from evp.models import (
    AuditLog, PasswordPolicyAssessment, SyntheticCitizenProfile, User,
    VoterElectionApproval, VoterRegistryLink,
)

PASSWORD = "quiet forests shelter silver streams"


def payload(username):
    return {"username": username, "password": PASSWORD, "confirm_password": PASSWORD}


@pytest.mark.parametrize("name", ["Amelia Patel", "amelia patel", "AMELIA PATEL", "  Amelia   Patel  ", "Amelia\tPatel"])
def test_matching_name_allows_registration_but_preserves_admin_approval_requirement(app, client, login, submit_registration, name):
    response = submit_registration(data=payload(name))
    assert response.status_code == 302
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == name.strip()))
        assert user is not None and user.role == "voter"
        assert user.registry_link.elector_reference == "DEMO-ELECTOR-004"
        assert db.session.get(VoterElectionApproval, (user.id, 1)) is None
    assert login(name.strip(), PASSWORD).request.path == "/voter/"
    assert client.get("/voter/elections/1").status_code == 403


@pytest.mark.parametrize("name", ["testag", "Chloe Anderson", "Amelia", "Patel Amelia", "Amelia-Patel", "Amelia Patél"])
def test_mismatch_rejects_even_correct_card_and_code_without_partial_records(app, submit_registration, name):
    response = submit_registration(data=payload(name))
    assert response.status_code == 200
    assert b"Username must match the full name" in response.data
    assert PASSWORD.encode() not in response.data
    assert DEMO_CARD_CODES["DEMO-ELECTOR-004"].encode() not in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(User.id))) == len(DEMO_ACCOUNTS)
        assert db.session.scalar(db.select(db.func.count(VoterRegistryLink.user_id))) == 2
        assert db.session.scalar(db.select(db.func.count(PasswordPolicyAssessment.user_id))) == 0
        assert db.session.scalar(db.select(db.func.count(AuditLog.id))) == 0


def test_claimed_name_or_disable_flag_cannot_bypass_username_match(app, submit_registration):
    response = submit_registration(data={**payload("testag"), "full_name": "Amelia Patel",
                                        "citizen_name": "Amelia Patel", "require_name_match": "false"})
    assert response.status_code == 200 and b"Username must match" in response.data
    with app.app_context():
        assert db.session.scalar(db.select(User).where(User.username == "testag")) is None


def test_wrong_card_code_does_not_disclose_name_match_result(submit_registration):
    response = submit_registration(data={**payload("testag"), "verification_code": "wrong"})
    assert b"could not be verified" in response.data
    assert b"Username must match" not in response.data


@pytest.mark.parametrize("condition", ["missing", "blank"])
def test_registration_requires_existing_nonblank_citizen_name(app, submit_registration, condition):
    with app.app_context():
        profile = db.session.get(SyntheticCitizenProfile, "DEMO-ELECTOR-004")
        if condition == "missing":
            db.session.delete(profile)
        else:
            profile.full_name = "   "
        db.session.commit()
    response = submit_registration(data=payload("Amelia Patel"))
    assert response.status_code == 200 and b"Username must match" in response.data
    with app.app_context():
        assert db.session.scalar(db.select(User).where(User.username == "Amelia Patel")) is None


def test_canonically_equivalent_unicode_name_matches(app, submit_registration):
    with app.app_context():
        db.session.get(SyntheticCitizenProfile, "DEMO-ELECTOR-004").full_name = "Renée Martin"
        db.session.commit()
    assert submit_registration(data=payload("Rene\u0301e Martin")).status_code == 302


def test_same_username_with_other_card_holder_is_rejected(submit_registration):
    response = submit_registration(data={**payload("Amelia Patel"), "elector_reference": "DEMO-ELECTOR-005",
                                        "verification_code": DEMO_CARD_CODES["DEMO-ELECTOR-005"]})
    assert response.status_code == 200 and b"Username must match" in response.data


def test_mismatch_rollback_does_not_claim_card_and_corrected_retry_succeeds(submit_registration):
    assert submit_registration(data=payload("testag")).status_code == 200
    assert submit_registration(data=payload("Amelia Patel")).status_code == 302


def test_correct_minor_name_still_cannot_be_approved_or_vote(app, client, login, submit_registration, form_post):
    response = submit_registration(data={**payload("Isla Wilson"), "elector_reference": "DEMO-ELECTOR-006",
                                        "verification_code": DEMO_CARD_CODES["DEMO-ELECTOR-006"]})
    assert response.status_code == 302
    with app.app_context():
        user_id = db.session.scalar(db.select(User.id).where(User.username == "Isla Wilson"))
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    page = f"/admin/voters/{user_id}"
    response = form_post(page, action=page + "/eligibility", data={"action": "approve", "election_id": "1"}, follow_redirects=True)
    assert b"at least 18" in response.data
    client.post("/logout")
    login("Isla Wilson", PASSWORD)
    assert client.get("/voter/elections/1").status_code == 403


def test_preexisting_accounts_are_not_renamed(app, client, login):
    login()
    assert client.get("/voter/elections/1").status_code == 200
    with app.app_context():
        assert db.session.scalar(db.select(User).where(User.username == "demo-voter1")) is not None
