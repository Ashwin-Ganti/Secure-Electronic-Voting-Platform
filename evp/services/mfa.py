"""SEC03 Multi-Factor Authentication.

Every account (admins and voters) must enter a 6-digit code from an authenticator app (TOTP, RFC 6238)
after their password. Codes change every 30 seconds. One step either side is
accepted to allow for small clock differences, and a code that has already been
used is rejected so it cannot be replayed.
"""
import hmac
import time

import pyotp
import qrcode
import qrcode.image.svg

from ..extensions import db
from ..models import MfaCredential

# Roles that must use MFA. Originally admins only; extended to voters at the team's request.
MFA_REQUIRED_ROLES = {"admin", "voter"}
ISSUER = "EVP Group 24"
ALLOWED_DRIFT_STEPS = 1


def requires_mfa(user):
    return user is not None and user.role in MFA_REQUIRED_ROLES


def get_credential(user):
    return db.session.scalar(db.select(MfaCredential).where(MfaCredential.user_id == user.id))


def start_enrolment(user):
    """Return the user's MFA credential, creating a new secret the first time."""
    credential = get_credential(user)
    if credential is None:
        credential = MfaCredential(user_id=user.id, secret=pyotp.random_base32())
        db.session.add(credential)
        db.session.commit()
    return credential


def qr_code_svg(user, secret):
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.username, issuer_name=ISSUER)
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage)
    return image.to_string(encoding="unicode")


def verify_code(credential, code, now=None):
    """Return True if the code is correct and newer than the last used code.

    The caller must commit afterwards so last_used_step is saved.
    """
    code = (code or "").replace(" ", "")
    if len(code) != 6 or not code.isdigit():
        return False
    totp = pyotp.TOTP(credential.secret)
    current_step = int((time.time() if now is None else now) // totp.interval)
    for step in range(current_step - ALLOWED_DRIFT_STEPS, current_step + ALLOWED_DRIFT_STEPS + 1):
        if credential.last_used_step is not None and step <= credential.last_used_step:
            continue  # already used, or older than a code that was used
        if hmac.compare_digest(totp.generate_otp(step), code):
            credential.last_used_step = step
            return True
    return False
