import json
import pytest
from evp.models import Election, User, AuditLog, ElectionResultCertificate
from evp.extensions import db
from evp.services.result_certification import (
    generate_result_certificate,
    verify_result_certificate,
    verify_result_package,
    canonical_result_payload,
    sign_result_payload,
    ResultIntegrityError,
)
from evp.services.voting import release_election_results


@pytest.mark.parametrize("signature", [
    None, False, 123, b"f" * 64, ["f" * 64], {"tag": "f" * 64},
    "", "f" * 63, "f" * 65, "\u2603" * 64, "g" * 64,
])
def test_malformed_result_signatures_fail_verification(signature):
    assert verify_result_package('{"total":1}', signature, key=b"TEST-ONLY-result-key") is False


@pytest.mark.parametrize("payload", [None, False, 123, b"{}", {}, "", "\ud800"])
def test_malformed_result_payloads_fail_verification(payload):
    assert verify_result_package(payload, "f" * 64, key=b"TEST-ONLY-result-key") is False


def test_result_package_generation_and_verification(app):
    """AC1 & AC2: Result package includes verifiable evidence and authenticates cleanly."""
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        election = Election(title="Verifiable Election Test", status="closed", created_by=admin.id)
        db.session.add(election)
        db.session.commit()

        # AC1: Generate certificate package
        cert = generate_result_certificate(election, commit=True)
        assert cert is not None
        assert cert.algorithm == "HMAC-SHA256"
        assert len(cert.signature) == 64
        assert cert.key_id == "v1"

        # Check payload format
        data = json.loads(cert.payload)
        assert data["election_id"] == election.id
        assert data["title"] == "Verifiable Election Test"
        assert "winner" in data
        assert "total" in data
        assert "rounds" in data

        # AC2: Original untampered result verifies successfully
        valid, parsed = verify_result_certificate(election)
        assert valid is True
        assert parsed["title"] == "Verifiable Election Test"
        assert verify_result_package(cert.payload, cert.signature) is True


def test_tampered_payload_fails_verification(app):
    """AC3: Any modification to the payload fails verification."""
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        election = Election(title="Tamper Test Election", status="closed", created_by=admin.id)
        db.session.add(election)
        db.session.commit()

        cert = generate_result_certificate(election, commit=True)
        original_payload = cert.payload
        original_sig = cert.signature

        # Tampering 1: Changing winner
        tampered_winner = json.loads(original_payload)
        tampered_winner["winner"] = 999999
        tampered_winner_payload = json.dumps(tampered_winner, sort_keys=True, separators=(",", ":"))
        assert verify_result_package(tampered_winner_payload, original_sig) is False

        # Tampering 2: Changing total ballot count
        tampered_total = json.loads(original_payload)
        tampered_total["total"] = 12345
        tampered_total_payload = json.dumps(tampered_total, sort_keys=True, separators=(",", ":"))
        assert verify_result_package(tampered_total_payload, original_sig) is False

        # Tampering 3: Changing election title
        tampered_title = json.loads(original_payload)
        tampered_title["title"] = "Fraudulent Election"
        tampered_title_payload = json.dumps(tampered_title, sort_keys=True, separators=(",", ":"))
        assert verify_result_package(tampered_title_payload, original_sig) is False


def test_tampered_signature_fails_verification(app):
    """AC3: A modified or forged signature fails verification."""
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        election = Election(title="Signature Tamper Test", status="closed", created_by=admin.id)
        db.session.add(election)
        db.session.commit()

        cert = generate_result_certificate(election, commit=True)

        # Forged signatures
        assert verify_result_package(cert.payload, "0" * 64) is False
        assert verify_result_package(cert.payload, "a" * 64) is False
        assert verify_result_package(cert.payload, cert.signature[:-1] + ("0" if cert.signature[-1] != "0" else "1")) is False

        # Modifying stored certificate directly in database
        cert.signature = "f" * 64
        db.session.commit()

        with pytest.raises(ResultIntegrityError, match="SEC16 Verification Failed"):
            verify_result_certificate(election)


def test_failed_verification_prevents_release(client, app, login, monkeypatch):
    """AC4: Failed certificate verification blocks release and keeps results unreleased."""
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        admin.set_password("TEST-ONLY-integrity-admin-pass")
        admin_username = admin.username
        admin_id = admin.id

        election = Election(title="Release Block Test", status="closed", created_by=admin_id)
        db.session.add(election)
        db.session.commit()
        election_id = election.id

    # Simulate an integrity verification failure on the result package
    from evp.services import result_certification
    monkeypatch.setattr(result_certification, "verify_result_package", lambda payload, sig, key=None: False)

    login(admin_username, "TEST-ONLY-integrity-admin-pass")
    resp = client.post(f"/admin/elections/{election_id}/release", follow_redirects=True)

    with app.app_context():
        e = db.session.get(Election, election_id)
        # AC4: Election results must remain unreleased
        assert e.results_released is False


@pytest.mark.parametrize("tampering", ["payload", "non_ascii_signature", "binary_signature"])
def test_voter_endpoint_rejects_tampered_certificate(client, app, login, tampering):
    """AC4: If database certificate is tampered with, voter results access is rejected with 409."""
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin").limit(1))
        admin.set_password("TEST-ONLY-integrity-admin-pass")
        admin_username = admin.username

        voter = db.session.scalar(db.select(User).where(User.role == "voter").limit(1))
        voter.set_password("TEST-ONLY-integrity-voter-pass")
        voter_username = voter.username

        election = Election(title="Public View Tamper Test", status="closed", created_by=admin.id)
        db.session.add(election)
        db.session.commit()
        election_id = election.id

    # First release normally through the verified admin pathway
    login(admin_username, "TEST-ONLY-integrity-admin-pass")
    resp = client.post(f"/admin/elections/{election_id}/release", follow_redirects=True)
    assert resp.status_code == 200

    with app.app_context():
        e = db.session.get(Election, election_id)
        assert e.results_released is True
        # Verify certification was audited
        audit_entry = db.session.scalar(
            db.select(AuditLog)
            .where(AuditLog.action == "integrity.result_certified", AuditLog.target_id == election_id)
            .order_by(AuditLog.id.desc())
        )
        assert audit_entry is not None
        assert audit_entry.outcome == "success"

        # Now simulate database tampering by an adversary tampering with stored winner
        cert = db.session.get(ElectionResultCertificate, election_id)
        if tampering == "payload":
            tampered = json.loads(cert.payload)
            tampered["winner"] = 999999
            cert.payload = json.dumps(tampered, sort_keys=True, separators=(",", ":"))
        elif tampering == "non_ascii_signature":
            cert.signature = "\u2603" * 64
        else:
            cert.signature = b"f" * 64  # SQLite permits BLOBs in text columns.
        db.session.commit()

    # Voter attempts to view the tampered election results
    login(voter_username, "TEST-ONLY-integrity-voter-pass")
    resp = client.get(f"/voter/elections/{election_id}/results")
    # AC4: Rejected with 409 Conflict due to failed certificate verification
    assert resp.status_code == 409

