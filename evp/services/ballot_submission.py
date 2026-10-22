"""SEC08 reviewed submission and atomic acceptance; stored verification is separate."""
import hashlib
import hmac
import json
import sqlite3
import time
from dataclasses import dataclass

from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError

from ..extensions import db
from ..models import (
    Ballot, BallotEvidence, BallotIntegrity, BallotPreference, BallotReview,
    Election, User, Vote, VotePreference, VoterParticipation,
)
from . import ballot_integrity as integrity
from .ballot_verification import (
    StoredBallotIntegrityError, load_verified_legacy_ballots,
    load_verified_identity_separated_ballots, identity_separated_schema_exists,
    has_identity_linked_ballots,
    identity_separation_version,
)
from .voting import LEGACY_MESSAGE, existing_vote, has_legacy_votes
from .eligibility import EligibilityDenied, check_eligibility


@dataclass(frozen=True)
class PreparedReview:
    ranking: tuple[int, ...]
    choices: tuple[str, ...]


@dataclass(frozen=True)
class AcceptedParticipation:
    """SEC-06 identity-side response: no ballot ID, choices, token or timestamp."""
    election_id: int


class BallotConflict(ValueError):
    pass


class BallotMigrationRequired(BallotConflict):
    def __init__(self):
        super().__init__('Voting in this election is temporarily unavailable. Contact the administrator.')


class AlreadyVoted(BallotConflict):
    """SEC-02: permanent participation has already been recorded."""

    def __init__(self):
        super().__init__('You have already voted in this election.')


class BallotBusy(SQLAlchemyError):
    """SEC-02: SQLite could not obtain a lock; nothing was accepted."""

    def __init__(self):
        super().__init__('Voting is temporarily busy. Please try again later.')


def _sqlite_busy(error):
    # Include extended codes (e.g. SQLITE_BUSY_SNAPSHOT). Do not retry a stale
    # transaction or translate unrelated operational errors into lock failures.
    return (isinstance(error.orig, sqlite3.OperationalError)
            and getattr(error.orig, 'sqlite_errorcode', 0) & 0xff
            in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED))


def _duplicate_vote_constraint(error):
    # SQLite exposes the unique columns in its diagnostic, not the index name.
    # Match only the permanent participation constraint; other integrity errors
    # must remain failures rather than being misreported as an accepted vote.
    return (isinstance(error.orig, sqlite3.IntegrityError)
            and getattr(error.orig, 'sqlite_errorcode', None) == sqlite3.SQLITE_CONSTRAINT_UNIQUE
            and str(error.orig) == 'UNIQUE constraint failed: vote.user_id, vote.election_id')


def _duplicate_participation_constraint(error):
    return (isinstance(error.orig, sqlite3.IntegrityError)
            and getattr(error.orig, 'sqlite_errorcode', None) in (
                sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY, sqlite3.SQLITE_CONSTRAINT_UNIQUE)
            and str(error.orig) == 'UNIQUE constraint failed: voter_participation.user_id, voter_participation.election_id')


class ElectionIntegrityConflict(BallotConflict):
    def __init__(self):
        super().__init__('Voting is unavailable because election ballot verification failed. Contact the administrator.')


def _digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _lock_and_check(user_id, election_id, *, identity_separated=False):
    # SEC-02 — Acquire SQLite's database write lock before authoritative reads.
    # Hold it until commit/rollback, serializing acceptance across connections
    # and processes, including review supersession and application admin writes.
    # SQLite waits up to the connection's busy timeout; exhaustion fails safely.
    # The participation primary key (legacy Vote unique index for old callers)
    # is the final duplicate guard even outside this service.
    db.session.execute(db.update(Election).where(Election.id == election_id)
                       .values(status=Election.status).execution_options(synchronize_session=False))
    user = db.session.get(User, user_id, populate_existing=True)
    election = db.session.get(Election, election_id, populate_existing=True)
    if user is None or user.role != 'voter':
        raise BallotConflict('Only voters can cast a vote.')
    if election is None or election.status != 'open':
        raise BallotConflict('This election is not open.')
    # SEC-01 + SEC08 — Re-read registry permission for both review and confirmation.
    # A valid MAC never substitutes for current citizenship, age or admin approval.
    decision = check_eligibility(user, election)
    if not decision.allowed:
        raise EligibilityDenied(decision)
    try:
        separated_schema = identity_separated_schema_exists()
        cutover = identity_separation_version()
    except StoredBallotIntegrityError:
        raise ElectionIntegrityConflict() from None
    if cutover is not None and (not separated_schema or not identity_separated):
        raise BallotConflict('This database requires identity-separated voting.')
    if identity_separated and not separated_schema:
        raise BallotConflict('Identity-separated storage requires schema initialization.')
    if (existing_vote(user_id, election_id) is not None
            or separated_schema and db.session.get(
                VoterParticipation, (user_id, election_id), populate_existing=True) is not None):
        raise AlreadyVoted()
    if identity_separated:
        if has_identity_linked_ballots(election_id):
            raise BallotMigrationRequired()
        try:
            candidate_rows, _ = load_verified_identity_separated_ballots(election_id)
        except StoredBallotIntegrityError:
            raise ElectionIntegrityConflict() from None
        return user, election, [candidate.integrity_data() for candidate in candidate_rows]
    # SEC-06 transitional services cannot create competing ledgers or let the
    # old writer accept alongside separated content in the same election.
    if separated_schema and any(db.session.scalar(db.select(db.exists().where(model.election_id == election_id)))
           for model in (VoterParticipation, Ballot, BallotEvidence)):
        raise BallotConflict('This election uses identity-separated storage. Use the separated voting workflow.')
    if has_legacy_votes(election_id):
        raise BallotConflict(LEGACY_MESSAGE)
    unsigned = db.session.scalar(db.select(Vote.id).outerjoin(
        BallotIntegrity, BallotIntegrity.vote_id == Vote.id).where(
            Vote.election_id == election_id, BallotIntegrity.vote_id.is_(None)).limit(1))
    if unsigned is not None:
        raise BallotConflict('This election contains unsigned ballots. Create a new election for verified submissions.')
    old_evidence = db.session.scalar(db.select(BallotIntegrity.vote_id).where(
        BallotIntegrity.election_id == election_id,
        BallotIntegrity.version != integrity.VERSION).limit(1))
    if old_evidence is not None:
        raise BallotConflict('This election contains older ballot evidence. Create a new election for metadata-verified ballots.')
    # A fresh review must not certify changed metadata while previously accepted
    # ballots fail verification. Recheck on confirmation too, under this same lock.
    try:
        candidate_rows, _ = load_verified_legacy_ballots(election_id)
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
    return _prepare_ballot(user_id, election_id, candidate_ids, session_binding, identity_separated=False)


def prepare_identity_separated_ballot(user_id, election_id, candidate_ids, session_binding):
    """Prepare the SEC08 review used by the identity-separated HTTP workflow."""
    return _prepare_ballot(user_id, election_id, candidate_ids, session_binding, identity_separated=True)


def _prepare_ballot(user_id, election_id, candidate_ids, session_binding, *, identity_separated):
    try:
        _, _, candidates = _lock_and_check(user_id, election_id, identity_separated=identity_separated)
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


def accept_ballot(user_id, election_id, payload, tag, session_binding):
    """SEC-02: consume the single-use review and commit all accepted rows together.

    The caller supplies authenticated IDs and an SEC08 envelope. Recheck SEC-01,
    election state, candidates and permanent participation under the write lock.
    Return success only after commit. Every failure rolls back the claim, ballot,
    preferences and evidence; a busy failure may be retried as a fresh request.
    """
    return _accept_ballot(user_id, election_id, payload, tag, session_binding, identity_separated=False)


def accept_identity_separated_ballot(user_id, election_id, payload, tag, session_binding):
    """Atomically record participation/content and remove the consumed review.

    Callers supply authenticated identity and an SEC08 envelope. The returned
    status cannot identify a stored ballot. No unsigned persistence API is added.
    """
    return _accept_ballot(user_id, election_id, payload, tag, session_binding, identity_separated=True)


def _persist_identity_separated_content(election_id, ranking, candidate_digest):
    # Deliberately accepts no voter, session, review nonce or authorization ID.
    ballot = Ballot(election_id=election_id, candidate_id=ranking[0])
    ballot.preferences = [BallotPreference(candidate_id=candidate, rank=rank)
                          for rank, candidate in enumerate(ranking, 1)]
    db.session.add(ballot)
    db.session.flush()
    metadata = integrity.seal_identity_separated_storage(dict(
        ballot_id=ballot.id, election_id=election_id, first_choice_id=ballot.candidate_id,
        ranking=list(ranking), candidate_set_digest=candidate_digest))
    db.session.add(BallotEvidence(ballot_id=ballot.id, election_id=election_id,
                                candidate_set_digest=candidate_digest, **metadata))
    # No return value carries the random ID back to the identity-side response.


def _accept_ballot(user_id, election_id, payload, tag, session_binding, *, identity_separated):
    try:
        _, _, candidates = _lock_and_check(user_id, election_id, identity_separated=identity_separated)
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
        consumed = db.session.execute(db.update(BallotReview).where(
            BallotReview.user_id == user_id, BallotReview.election_id == election_id,
            BallotReview.nonce_digest == nonce_digest, BallotReview.consumed.is_(False),
            BallotReview.expires_at > now).values(consumed=True))
        if consumed.rowcount != 1:
            raise integrity.BallotIntegrityError()
        if identity_separated:
            db.session.add(VoterParticipation(user_id=user_id, election_id=election_id))
            db.session.flush()  # Uniqueness failure must roll back the review too.
            _persist_identity_separated_content(election_id, verified.ranking, digest)
            # SEC-06 — Delete the identity-bearing review/digests in this same
            # transaction; do not retain a nonce bridge or persist the envelope.
            db.session.execute(db.delete(BallotReview).where(
                BallotReview.user_id == user_id, BallotReview.election_id == election_id))
            db.session.commit()
            return AcceptedParticipation(election_id)
        vote = Vote(user_id=user_id, election_id=election_id, candidate_id=verified.ranking[0])
        vote.preferences = [VotePreference(candidate_id=candidate, rank=rank)
                            for rank, candidate in enumerate(verified.ranking, 1)]
        db.session.add(vote)
        db.session.flush()
        fields = dict(vote_id=vote.id, voter_id=user_id, election_id=election_id,
                      first_choice_id=vote.candidate_id, ranking=list(verified.ranking),
                      nonce_digest=nonce_digest, candidate_set_digest=digest, accepted_at=now)
        evidence = integrity.seal_storage(fields)
        metadata = json.loads(evidence['payload'])
        db.session.add(BallotIntegrity(vote_id=vote.id, user_id=user_id, election_id=election_id,
            nonce_digest=nonce_digest, candidate_set_digest=digest, accepted_at=now,
            version=metadata['version'], key_id=metadata['key_id'], **evidence))
        db.session.commit()
        return vote
    except IntegrityError as error:
        db.session.rollback()
        if _duplicate_vote_constraint(error) or _duplicate_participation_constraint(error):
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
