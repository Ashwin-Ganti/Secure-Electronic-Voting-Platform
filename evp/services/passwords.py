"""SEC-01 extension — NIST/OWASP-aligned password policy controls.

No arbitrary character-class rules or scheduled password expiry. The bundled
Django common-password list is used as data only, not as a runtime dependency.
This finite list is not a complete or continuously updated breach database.
"""

import gzip
import hashlib
from functools import lru_cache
from pathlib import Path
from unicodedata import normalize

from ..extensions import db
from ..models import PasswordPolicyAssessment

MIN_LENGTH = 15
MAX_LENGTH = 128
POLICY_VERSION = 1


@lru_cache(maxsize=1)
def common_passwords():
    path = Path(__file__).resolve().parent.parent / "data" / "django-common-passwords.txt.gz"
    with gzip.open(path, "rt", encoding="utf-8") as source:
        return frozenset(line.strip().casefold() for line in source)


def password_errors(password, username=""):
    normalized = normalize("NFC", password)
    if not MIN_LENGTH <= len(normalized) <= MAX_LENGTH:
        return [f"Use a password of {MIN_LENGTH}–{MAX_LENGTH} characters."]
    candidate = normalized.strip().casefold()
    name = normalize("NFC", username).strip().casefold()
    expected = {"electronic voting platform", "electronicvotingplatform",
                "passwordpassword", "passwordpasswordpassword", "123456789012345"}
    if name:
        expected.update({name, name + "123", name + "123!", name + "password", name + "password!"})
    # Password policy — Compare the entire candidate against known/expected
    # weak secrets. Do not forbid words or character types inside passphrases.
    if not candidate or candidate in common_passwords() or candidate in expected or candidate.startswith("demo-only-"):
        return ["Choose a less common password. Avoid common passwords, account/service names and public demo credentials."]
    return []


def credential_digest(user):
    # Password policy — This identifies a VERSION of the already salted hash.
    # It is not a replacement password hash and never hashes the plaintext here.
    return hashlib.sha256(user.password_hash.encode("utf-8")).hexdigest()


def assess_password(user, verified_password):
    """Stage an assessment after the caller has verified these credentials."""
    assessment = db.session.get(PasswordPolicyAssessment, user.id)
    if assessment is None:
        assessment = PasswordPolicyAssessment(user_id=user.id)
        db.session.add(assessment)
    assessment.credential_digest = credential_digest(user)
    assessment.policy_version = POLICY_VERSION
    assessment.compliant = not password_errors(verified_password, user.username)
    return assessment


def needs_password_change(user):
    assessment = db.session.get(PasswordPolicyAssessment, user.id, populate_existing=True)
    return (assessment is None or assessment.policy_version != POLICY_VERSION
            or assessment.credential_digest != credential_digest(user) or not assessment.compliant)
