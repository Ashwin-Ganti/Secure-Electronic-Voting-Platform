"""SEC-09 identity-side authorisation lifecycle and staged atomic consumption.

Issuance/revocation own their transactions. Validation deliberately does not
commit or consume anything: acceptance consumes the validated record in its
existing SEC-02 transaction. No function stores ballot content,
refreshes session activity or logs bearer values/digests.
"""
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import hmac
import re
import secrets

from flask import current_app
from sqlalchemy.exc import OperationalError

from ..config import voting_authorisation_ttl
from ..extensions import db
from ..models import Election, User, VotingAuthorisation, utc_now
from ..security.permissions import Permission
from . import passwords, sessions
from .database_resilience import is_sqlite_busy

_TOKEN = re.compile(r'[0-9a-f]{64}\Z')
_PURPOSE = b'evp-sec09:authorisation:v1\0'


class AuthorisationDenied(ValueError):
    """Safe diagnostic, independent of supplied bearer values or row contents."""

    def __init__(self):
        super().__init__('Voting authorisation is unavailable or invalid. Reopen the ballot and try again.')


@dataclass(frozen=True)
class IssuedAuthorisation:
    token: str = field(repr=False)
    issued_at: int
    expires_at: int


def token_digest(token):
    """Hash a strictly bounded 256-bit bearer with an SEC-09 purpose label."""
    if not isinstance(token, str) or _TOKEN.fullmatch(token) is None:
        return None
    return hashlib.sha256(_PURPOSE + token.encode('ascii')).hexdigest()


def _scope(user_id, election_id):
    if any(type(value) is not int or value <= 0 for value in (user_id, election_id)):
        raise AuthorisationDenied()


def _session(user_id, session_token):
    # SEC-05 — Consult the authoritative record without extending inactivity.
    # Its token is issued only after authentication/MFA; it is never a form ID.
    if not sessions.evaluate_session(session_token, user_id).active:
        raise AuthorisationDenied()
    user = db.session.get(User, user_id, populate_existing=True)
    if user is None or user.role != 'voter' or passwords.needs_password_change(user):
        raise AuthorisationDenied()
    return hashlib.sha256(session_token.encode('ascii')).hexdigest()


def _checked_scope(user_id, election_id, session_token):
    # SEC-02 + SEC-01 — Use the same write lock and authority checks as reviews
    # and acceptance, including participation and existing ballot verification.
    # Local import permits acceptance to use this module in checkpoint 3.
    from .ballot_submission import _lock_and_check
    _scope(user_id, election_id)
    _lock_and_check(user_id, election_id, permission=Permission.VOTER_BALLOT_REVIEW)
    return _session(user_id, session_token)


def _window(record, now):
    if (type(record.issued_at) is not int or type(record.expires_at) is not int
            or not 0 <= record.issued_at <= now < record.expires_at):
        raise AuthorisationDenied()


def _matching_record(user_id, election_id, session_digest, digest):
    record = db.session.get(VotingAuthorisation, (user_id, election_id), populate_existing=True)
    if (record is None or record.state != 'active'
            or not isinstance(record.token_digest, str) or _TOKEN.fullmatch(record.token_digest) is None
            or not isinstance(record.session_digest, str) or _TOKEN.fullmatch(record.session_digest) is None
            or not hmac.compare_digest(record.token_digest, digest)
            or not hmac.compare_digest(record.session_digest, session_digest)):
        raise AuthorisationDenied()
    return record


@contextmanager
def _lifecycle_transaction():
    try:
        yield
        db.session.commit()
    except OperationalError as error:
        db.session.rollback()
        if is_sqlite_busy(error):
            from .ballot_submission import BallotBusy
            raise BallotBusy() from error
        raise
    except Exception:
        db.session.rollback()
        raise


def issue_authorisation(user_id, election_id, session_token):
    """Return a new bearer only after committing its scoped digest.

    A replacement always invalidates the previous digest. For an unexpired
    active row it retains the original issue/expiry window, even across sessions:
    refresh and re-login cannot slide the deadline. Expired/revoked rows receive
    a new window only after all authority checks. Consumed rows never reopen.
    This standalone lifecycle operation must not wrap pending ballot writes.
    """
    with _lifecycle_transaction():
        seconds = voting_authorisation_ttl(current_app.config)
        session_digest = _checked_scope(user_id, election_id, session_token)
        now = int(utc_now().timestamp())
        record = db.session.get(VotingAuthorisation, (user_id, election_id), populate_existing=True)
        issued_at, expires_at = now, now + seconds
        if record is not None:
            if record.state not in {'active', 'revoked'}:
                raise AuthorisationDenied()
            if (type(record.issued_at) is not int or type(record.expires_at) is not int
                    or not 0 <= record.issued_at <= now
                    or record.expires_at <= record.issued_at):
                raise AuthorisationDenied()
            if record.state == 'active' and now < record.expires_at:
                issued_at, expires_at = record.issued_at, record.expires_at
        else:
            record = VotingAuthorisation(user_id=user_id, election_id=election_id)
            db.session.add(record)
        token = secrets.token_hex(32)
        record.token_digest = token_digest(token)
        record.session_digest = session_digest
        record.issued_at, record.expires_at = issued_at, expires_at
        record.state = 'active'
        result = IssuedAuthorisation(token, issued_at, expires_at)
    return result


def validate_authorisation(user_id, election_id, session_token, token):
    """Return current valid state under the shared lock; do not commit/consume.

    The caller owns commit/rollback and must keep this lock until its conditional
    consumption and ballot writes finish. A returned record alone is not proof
    of ballot acceptance. No client user/session/election claim supplies scope.
    """
    session_digest = _checked_scope(user_id, election_id, session_token)
    digest = token_digest(token)
    if digest is None:
        raise AuthorisationDenied()
    record = _matching_record(user_id, election_id, session_digest, digest)
    _window(record, int(utc_now().timestamp()))
    return record


def consume_authorisation(user_id, election_id, session_token, token):
    """Stage single-use consumption under the shared lock; NEVER commit here.

    Acceptance owns this transaction, including review cleanup, participation,
    ballot/preferences/evidence and rollback on every failure.
    """
    record = validate_authorisation(user_id, election_id, session_token, token)
    now = int(utc_now().timestamp())
    changed = db.session.execute(db.update(VotingAuthorisation).where(
        VotingAuthorisation.user_id == user_id,
        VotingAuthorisation.election_id == election_id,
        VotingAuthorisation.token_digest == token_digest(token),
        VotingAuthorisation.session_digest == record.session_digest,
        VotingAuthorisation.state == 'active',
        VotingAuthorisation.issued_at <= now,
        VotingAuthorisation.expires_at > now,
    ).values(state='consumed').execution_options(synchronize_session=False))
    if changed.rowcount != 1:
        raise AuthorisationDenied()


def revoke_authorisation(user_id, election_id, session_token, token):
    """Retire this session's current bearer; a stale token cannot revoke a newer one.

    Revocation does not grant voting permission, so it remains possible after
    election closure or eligibility revocation. It never changes participation.
    """
    with _lifecycle_transaction():
        _scope(user_id, election_id)
        # Serialize with issuance/acceptance even when voting permission is gone.
        db.session.execute(db.update(Election).where(Election.id == election_id)
                           .values(status=Election.status).execution_options(synchronize_session=False))
        session_digest = _session(user_id, session_token)
        digest = token_digest(token)
        if digest is None:
            raise AuthorisationDenied()
        record = _matching_record(user_id, election_id, session_digest, digest)
        record.state = 'revoked'
