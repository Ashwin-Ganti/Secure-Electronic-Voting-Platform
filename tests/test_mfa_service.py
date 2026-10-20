"""SEC03 unit tests for the TOTP helper (evp/services/mfa.py)."""
import pyotp

from evp.extensions import db
from evp.models import MfaCredential, User
from evp.services import mfa

NOW = 1_800_000_000  # fixed time so the tests do not depend on the clock


def _admin_credential(app):
    admin = db.session.scalar(db.select(User).where(User.username == "demo-admin"))
    return mfa.start_enrolment(admin)


def _code(secret, seconds_from_now=0):
    return pyotp.TOTP(secret).at(NOW + seconds_from_now)


def test_only_privileged_roles_require_mfa(app):
    with app.app_context():
        users = {u.username: u for u in db.session.scalars(db.select(User))}
        assert mfa.requires_mfa(users["demo-admin"])
        assert not mfa.requires_mfa(users["demo-voter1"])
        assert not mfa.requires_mfa(None)


def test_enrolment_creates_one_unconfirmed_secret(app):
    with app.app_context():
        first = _admin_credential(app)
        again = _admin_credential(app)
        assert first.id == again.id and first.secret == again.secret
        assert len(first.secret) == 32 and not first.confirmed
        assert db.session.scalar(db.select(db.func.count(MfaCredential.id))) == 1


def test_each_user_gets_a_different_secret(app):
    with app.app_context():
        admin_secret = _admin_credential(app).secret
        voter = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        assert mfa.start_enrolment(voter).secret != admin_secret


def test_qr_code_contains_svg(app):
    with app.app_context():
        credential = _admin_credential(app)
        svg = mfa.qr_code_svg(credential.user, credential.secret)
        assert svg.startswith("<svg") and "</svg>" in svg


def test_valid_code_is_accepted(app):
    """AC2: a correct second factor is accepted."""
    with app.app_context():
        credential = _admin_credential(app)
        assert mfa.verify_code(credential, _code(credential.secret), now=NOW)
        assert credential.last_used_step == NOW // 30


def test_code_from_next_or_previous_step_is_accepted(app):
    with app.app_context():
        credential = _admin_credential(app)
        assert mfa.verify_code(credential, _code(credential.secret, -30), now=NOW)
        credential.last_used_step = None
        assert mfa.verify_code(credential, _code(credential.secret, 30), now=NOW)


def test_wrong_and_badly_formatted_codes_are_rejected(app):
    """AC3: invalid codes are rejected."""
    with app.app_context():
        credential = _admin_credential(app)
        correct = _code(credential.secret)
        wrong = str((int(correct) + 1) % 1_000_000).zfill(6)
        for code in (wrong, "", "12345", "1234567", "abcdef", None):
            assert not mfa.verify_code(credential, code, now=NOW)
        assert credential.last_used_step is None


def test_expired_code_is_rejected(app):
    """AC3: a code older than the allowed window is rejected."""
    with app.app_context():
        credential = _admin_credential(app)
        assert not mfa.verify_code(credential, _code(credential.secret, -90), now=NOW)


def test_used_code_cannot_be_replayed(app):
    """A code that was already accepted is rejected the second time."""
    with app.app_context():
        credential = _admin_credential(app)
        code = _code(credential.secret)
        assert mfa.verify_code(credential, code, now=NOW)
        assert not mfa.verify_code(credential, code, now=NOW)
        assert not mfa.verify_code(credential, code, now=NOW + 15)


def test_older_code_is_rejected_after_newer_one_was_used(app):
    with app.app_context():
        credential = _admin_credential(app)
        assert mfa.verify_code(credential, _code(credential.secret), now=NOW)
        assert not mfa.verify_code(credential, _code(credential.secret, -30), now=NOW)
