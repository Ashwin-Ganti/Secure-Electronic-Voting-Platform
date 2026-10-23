"""SEC08 reviewed submission and atomic acceptance; stored verification is separate."""
import hashlib
import hmac
import json
import sqlite3
import secrets
import time
from dataclasses import dataclass

from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm.attributes import set_committed_value

from ..extensions import db
from ..models import BallotIntegrity, BallotReview, Election, User, Vote, VotePreference, VoterParticipation
from ..security.permissions import Permission, role_has_permission
from . import ballot_integrity as integrity
from .ballot_verification import StoredBallotIntegrityError, load_verified_election_ballots
from .voting import LEGACY_MESSAGE, has_legacy_votes
from .participation import has_participated
from .eligibility import EligibilityDenied, check_eligibility
from .database_resilience import is_sqlite_busy as _sqlite_busy


@dataclass(frozen=True)
class PreparedReview:
    ranking: tuple[int, ...]
    choices: tuple[str, ...]


class BallotConflict(ValueError):
    pass


class AlreadyVoted(BallotConflict):
    """SEC-02: permanent participation has already been recorded."""

    def __init__(self):
        super().__init__('You have already voted in this election.')


class BallotBusy(SQLAlchemyError):
    """SEC-02: SQLite could not obtain a lock; nothing was accepted."""

    def __init__(self):
        super().__init__('Voting is temporarily busy. Please try again later.')


def _duplicate_vote_constraint(error):
    # SQLite exposes the unique columns in its diagnostic, not the index name.
    # Match only the participation constraint; other integrity errors
    # must remain failures rather than being misreported as an accepted vote.
    # SQLCipher's DBAPI reports the base constraint code, while sqlite3 reports
    # extended codes. The exact columns below remain mandatory in either case.
    return (isinstance(error.orig, db.engine.dialect.dbapi.IntegrityError)
            and getattr(error.orig, 'sqlite_errorcode', None) in (
                sqlite3.SQLITE_CONSTRAINT, sqlite3.SQLITE_CONSTRAINT_UNIQUE,
                sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY)
            and str(error.orig) == (
                'UNIQUE constraint failed: voter_participation.user_id, voter_participation.election_id'))


class ElectionIntegrityConflict(BallotConflict):
    def __init__(self):
        super().__init__('Voting is unavailable because election ballot verification failed. Contact the administrator.')


def _digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def new_receipt_id():
    """SEC18 random lookup code, independent of voter, review and ballot ID."""
    return secrets.token_hex(16)


def _lock_and_check(user_id, election_id, *, permission):
    # SEC-02 — Acquire SQLite's database write lock before authoritative reads.
    # Hold it until commit/rollback, serializing acceptance across connections
    # and processes, including review supersession and application admin writes.
    # SQLite waits up to the connection's busy timeout; exhaustion fails safely.
    # The participation composite primary key is the final duplicate-vote guard.
    db.session.execute(db.update(Election).where(Election.id == election_id)
                       .values(status=Election.status).execution_options(synchronize_session=False))
    user = db.session.get(User, user_id, populate_existing=True)
    election = db.session.get(Election, election_id, populate_existing=True)
    if user is None or not role_has_permission(user.role, permission):
        raise BallotConflict('Only voters can cast a vote.')
    if election is None or election.status != 'open':
        raise BallotConflict('This election is not open.')
    # SEC-01 + SEC08 — Re-read registry permission for both review and confirmation.
    # A valid MAC never substitutes for current citizenship, age or admin approval.
    decision = check_eligibility(user, election)
    if not decision.allowed:
        raise EligibilityDenied(decision)
    # SEC07 — Participation answers identity-side status without reading ballots.
    if has_participated(user_id, election_id):
        raise AlreadyVoted()
    if has_legacy_votes(election_id):
        raise BallotConflict(LEGACY_MESSAGE)
    unsigned = db.session.scalar(db.select(Vote.id).outerjoin(
        BallotIntegrity, BallotIntegrity.vote_id == Vote.id).where(
            Vote.election_id == election_id, BallotIntegrity.vote_id.is_(None)).limit(1))
    if unsigned is not None:
        raise BallotConflict('This election contains unsigned ballots. Create a new election for verified submissions.')
    old_evidence = db.session.scalar(db.select(BallotIntegrity.vote_id).where(
        BallotIntegrity.election_id == election_id,
        BallotIntegrity.version != integrity.STORAGE_VERSION).limit(1))
    if old_evidence is not None:
        raise BallotConflict('This election contains older ballot evidence. Create a new election for metadata-verified ballots.')
    # A fresh review must not certify changed metadata while previously accepted
    # ballots fail verification. Recheck on confirmation too, under this same lock.
    try:
        candidate_rows, _ = load_verified_election_ballots(election_id)
    except StoredBallotIntegrityError:
        raise ElectionIntegrityConflict() from None
    candidates = [candidate.integrity_data() for candidate in candidate_rows]
    return user, election, candidates


def _ranking(candidate_ids, candidates):
    expected = {candidate['id'] for candidate in candidates}
    if (not candidates or not isinstance(candidate_ids, (list, tuple))
            or any(type(candidate) is not int for candidate in candidate_ids)
            or len(candidate_ids) != len(candidates) or set(candidate_ids) != expected):
        raise ValueError('Rank every candidate exactly once, using candidates from this election.')


def prepare_ballot(user_id, election_id, candidate_ids, session_binding):
    """Validate and sign review; replace older server state without accepting a vote."""
    try:
        _, _, candidates = _lock_and_check(user_id, election_id, permission=Permission.VOTER_BALLOT_REVIEW)
        _ranking(candidate_ids, candidates)
        now = int(time.time())
        envelope = integrity.seal_submission(dict(
            election_id=election_id, voter_id=user_id,
            candidate_set_digest=integrity.candidate_set_digest(election_id, candidates),
            ranking=list(candidate_ids), session_binding=session_binding,
            nonce=integrity.new_nonce(), issued_at=now,
            expires_at=now + integrity.MAX_LIFETIME_SECONDS))
        # Render only the authenticated content, not a separate copy of form ranks.
        verified = integrity.verify_submission(**envelope, election_id=election_id,
            voter_id=user_id, session_binding=session_binding,
            candidate_digest=integrity.candidate_set_digest(election_id, candidates), now=now)
        review = db.session.get(BallotReview, (user_id, election_id), populate_existing=True)
        if review is None:
            review = BallotReview(user_id=user_id, election_id=election_id)
            db.session.add(review)
        review.nonce_digest = _digest(verified.nonce)
        review.session_binding = session_binding
        review.payload_digest = _digest(envelope['payload'])
        review.expires_at = verified.expires_at
        review.consumed = False
        names = {candidate['id']: candidate['name'] for candidate in candidates}
        prepared = PreparedReview(verified.ranking, tuple(names[candidate] for candidate in verified.ranking))
        db.session.commit()
        return envelope, prepared
    except OperationalError as error:
        db.session.rollback()
        if _sqlite_busy(error):
            raise BallotBusy() from error
        raise
    except Exception:
        db.session.rollback()
        raise


def accept_ballot(user_id, election_id, payload, tag, session_binding, *,
                  authorisation_token=None, session_token=None):
    """SEC-02: consume the single-use review and commit all accepted rows together.

    The caller supplies authenticated IDs and an SEC08 envelope. Recheck SEC-01,
    election state, candidates and permanent participation under the write lock.
    Return success only after commit. Every failure rolls back the claim, ballot,
    preferences and evidence; a busy failure may be retried as a fresh request.
    """
    try:
        _, _, candidates = _lock_and_check(user_id, election_id, permission=Permission.VOTER_BALLOT_SUBMIT)
        now = int(time.time())
        digest = integrity.candidate_set_digest(election_id, candidates)
        verified = integrity.verify_submission(payload, tag, election_id=election_id,
            voter_id=user_id, session_binding=session_binding, candidate_digest=digest, now=now)
        _ranking(verified.ranking, candidates)
        nonce_digest = _digest(verified.nonce)
        review = db.session.get(BallotReview, (user_id, election_id), populate_existing=True)
        if (review is None or review.consumed
                or type(review.expires_at) is not int or review.expires_at <= now
                or any(not isinstance(value, str) or not integrity.HEX_256.fullmatch(value)
                       for value in (review.nonce_digest, review.session_binding, review.payload_digest))
                or not hmac.compare_digest(review.nonce_digest, nonce_digest)
                or not hmac.compare_digest(review.session_binding, session_binding)
                or not hmac.compare_digest(review.payload_digest, _digest(payload))):
            raise integrity.BallotIntegrityError()
        # SEC-09 — Consume permission in this SAME transaction. The bearer and
        # its digest never enter ballot rows, evidence, receipts or audit data.
        from .voting_authorisation import consume_authorisation
        consume_authorisation(user_id, election_id, session_token, authorisation_token)
        consumed = db.session.execute(db.update(BallotReview).where(
            BallotReview.user_id == user_id, BallotReview.election_id == election_id,
            BallotReview.nonce_digest == nonce_digest, BallotReview.consumed.is_(False),
            BallotReview.expires_at > now).values(consumed=True))
        if consumed.rowcount != 1:
            raise integrity.BallotIntegrityError()
        # SEC07 — Claim participation in the SAME transaction as acceptance.
        # No vote ID, review nonce, time or payload digest belongs in this row.
        db.session.add(VoterParticipation(user_id=user_id, election_id=election_id))
        receipt_id = new_receipt_id()
        vote = Vote(election_id=election_id, candidate_id=verified.ranking[0],
                    receipt_id=receipt_id)
        vote.preferences = [VotePreference(candidate_id=candidate, rank=rank)
                            for rank, candidate in enumerate(verified.ranking, 1)]
        db.session.add(vote)
        db.session.flush()
        fields = dict(vote_id=vote.id, election_id=election_id,
                      first_choice_id=vote.candidate_id, ranking=list(verified.ranking),
                      candidate_set_digest=digest)
        evidence = integrity.seal_storage(fields)
        metadata = json.loads(evidence['payload'])
        db.session.add(BallotIntegrity(vote_id=vote.id, election_id=election_id,
            candidate_set_digest=digest,
            version=metadata['version'], key_id=metadata['key_id'], **evidence))
        # SEC07 — A completed review is no longer needed. Delete its identifying
        # session/nonce/payload links atomically; a failed commit restores it.
        # Participation and database uniqueness continue to prevent replay.
        db.session.delete(review)
        db.session.commit()
        # Return the committed one-time handoff without a post-commit DB query.
        set_committed_value(vote, 'receipt_id', receipt_id)
        return vote
    except IntegrityError as error:
        db.session.rollback()
        if _duplicate_vote_constraint(error):
            raise AlreadyVoted() from error
        raise
    except OperationalError as error:
        db.session.rollback()
        if _sqlite_busy(error):
            raise BallotBusy() from error
        raise
    except Exception:
        db.session.rollback()
        raise
