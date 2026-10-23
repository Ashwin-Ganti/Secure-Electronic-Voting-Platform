"""SEC16: Digitally verifiable election results service.

Official election results are converted to a canonical, sorted JSON package
and sealed with an HMAC-SHA256 digital signature using the application's
cryptographic key. Any tampering with the result payload or signature causes
verification failure and blocks publication/acceptance.
"""
import hashlib
import hmac
import json
from flask import current_app

from ..extensions import db
from ..models import Election, ElectionResultCertificate, utc_now
from .voting import election_result


class ResultIntegrityError(ValueError):
    """Raised when an election result package fails cryptographic integrity verification."""
    pass


def get_results_signing_key():
    """Derive a domain-separated HMAC key for result signing."""
    # First check explicit results signing key
    configured = current_app.config.get("RESULTS_SIGNING_KEY")
    if configured:
        return configured.encode() if isinstance(configured, str) else configured

    # Domain separation from BALLOT_INTEGRITY_KEY or SECRET_KEY
    base = current_app.config.get("BALLOT_INTEGRITY_KEY") or current_app.config.get("SECRET_KEY")
    if not base:
        raise RuntimeError("Missing cryptographic key configuration for result certification.")

    if isinstance(base, str):
        if len(base) == 64 and all(c in "0123456789abcdefABCDEF" for c in base):
            base_bytes = bytes.fromhex(base)
        else:
            base_bytes = base.encode("utf-8")
    else:
        base_bytes = base

    return hmac.new(base_bytes, b"evp-results-signature-v1", hashlib.sha256).digest()


def canonical_result_payload(election, tally=None):
    """Serialize the election result into a canonical, deterministically sorted JSON string."""
    if tally is None:
        tally = election_result(election)

    # First choices mapping with string candidate IDs for standard JSON compatibility
    first_choices = tally.get("first_choices", {})
    first_choices_str = {str(k): int(v) for k, v in first_choices.items()}

    package = {
        "election_id": int(election.id),
        "title": str(election.title),
        "winner": tally.get("winner"),
        "total": int(tally.get("total", 0)),
        "first_choices": first_choices_str,
        "rounds": tally.get("rounds", []),
    }
    # Deterministic canonical serialization (RFC 8785 style: sorted keys, compact separators)
    return json.dumps(package, sort_keys=True, separators=(",", ":"))


def sign_result_payload(payload_str, key=None):
    """Compute HMAC-SHA256 signature over a canonical payload string."""
    if key is None:
        key = get_results_signing_key()
    data_bytes = f"evp-result-package-v1:{payload_str}".encode("utf-8")
    return hmac.new(key, data_bytes, hashlib.sha256).hexdigest()


def verify_result_package(payload_str, signature, key=None):
    """Verify that a result payload string matches its cryptographic signature."""
    # Stored certificate data is untrusted too. SQLite can return a BLOB from
    # a text column, and compare_digest rejects non-ASCII strings with TypeError.
    # Reject malformed evidence through the normal integrity-failure path.
    if (not isinstance(payload_str, str) or not payload_str
            or not isinstance(signature, str) or len(signature) != 64
            or any(character not in "0123456789abcdef" for character in signature)):
        return False
    try:
        expected_sig = sign_result_payload(payload_str, key=key)
    except UnicodeEncodeError:
        return False
    return hmac.compare_digest(expected_sig, signature)


def generate_result_certificate(election, tally=None, commit=False):
    """Generate and persist an authenticated result certificate for an election."""
    payload_str = canonical_result_payload(election, tally=tally)
    signature = sign_result_payload(payload_str)

    cert = db.session.get(ElectionResultCertificate, election.id)
    if cert is None:
        cert = ElectionResultCertificate(
            election_id=election.id,
            payload=payload_str,
            signature=signature,
            algorithm="HMAC-SHA256",
            key_id=current_app.config.get("BALLOT_INTEGRITY_KEY_ID", "v1"),
            created_at=utc_now(),
        )
        db.session.add(cert)
    else:
        cert.payload = payload_str
        cert.signature = signature
        cert.created_at = utc_now()

    if commit:
        db.session.commit()
    return cert


def verify_result_certificate(election):
    """Verify the stored result certificate of an election.

    Returns (True, parsed_payload) on success.
    Raises ResultIntegrityError on tampering or missing certificate.
    """
    cert = db.session.get(ElectionResultCertificate, election.id)
    if cert is None:
        raise ResultIntegrityError("Election results certificate is missing.")

    if not verify_result_package(cert.payload, cert.signature):
        raise ResultIntegrityError("SEC16 Verification Failed: Result certificate signature is invalid or tampered.")

    try:
        parsed = json.loads(cert.payload)
    except Exception as exc:
        raise ResultIntegrityError("SEC16 Verification Failed: Malformed certificate payload.") from exc

    return True, parsed

