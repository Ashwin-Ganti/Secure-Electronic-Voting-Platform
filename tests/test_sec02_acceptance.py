from tests.ballot_helpers import prepare_ballot
"""SEC-02 checkpoint 2: real SQLite transactions and recoverable failures."""
import pytest
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError

from evp.extensions import db
from evp.models import BallotIntegrity, BallotReview, Election, User, Vote, VotePreference, VoterElectionApproval
from evp.services import ballot_integrity as integrity
from evp.services.ballot_submission import AlreadyVoted, BallotBusy, BallotConflict, accept_ballot
from evp.services.eligibility import EligibilityDenied


@pytest.fixture
def service_review(app):
    with app.app_context():
        voter_id = db.session.scalar(db.select(User.id).where(User.username == 'demo-voter1'))
        binding = integrity.new_nonce()
        envelope, _ = prepare_ballot(voter_id, 1, [1, 2, 3], binding)
    return dict(user_id=voter_id, election_id=1, session_binding=binding, **envelope)


def assert_state(review, *, accepted, consumed):
    # Use a separate connection: success must already be committed and failure
    # must have released its write lock and rolled back every acceptance row.
    with db.engine.connect() as connection:
        for model, count in ((Vote, accepted), (VotePreference, 3 * accepted),
                             (BallotIntegrity, accepted)):
            assert connection.scalar(db.select(db.func.count()).select_from(model)) == count
        assert connection.scalar(db.select(BallotReview.consumed).where(
            BallotReview.user_id == review['user_id'],
            BallotReview.election_id == review['election_id'])) is (None if consumed else False)


def test_sec02_service_commits_once_and_rejects_second_acceptance(app, service_review):
    with app.app_context():
        vote = accept_ballot(**service_review)
        assert not hasattr(vote, "user_id")
        assert_state(service_review, accepted=1, consumed=True)
        with pytest.raises(AlreadyVoted, match='already voted'):
            accept_ballot(**service_review)
        assert_state(service_review, accepted=1, consumed=True)
        with pytest.raises(AlreadyVoted):
            prepare_ballot(service_review['user_id'], 1, [3, 2, 1], service_review['session_binding'])
        assert_state(service_review, accepted=1, consumed=True)


@pytest.mark.parametrize('table', ['vote', 'vote_preference', 'ballot_integrity'])
def test_sec02_insert_failure_rolls_back_claim_and_allows_retry(app, service_review, table):
    with app.app_context():
        with db.engine.begin() as connection:
            connection.exec_driver_sql(
                f"CREATE TRIGGER sec02_fail BEFORE INSERT ON {table} "
                "BEGIN SELECT RAISE(ABORT, 'SEC02 injected insert failure'); END"
            )
        # A real SQLite constraint failure must not be mislabeled AlreadyVoted.
        with pytest.raises(IntegrityError):
            accept_ballot(**service_review)
        assert_state(service_review, accepted=0, consumed=False)
        with db.engine.begin() as connection:
            connection.exec_driver_sql('DROP TRIGGER sec02_fail')
        accept_ballot(**service_review)
        assert_state(service_review, accepted=1, consumed=True)


def test_sec02_commit_failure_rolls_back_all_flushed_rows_and_allows_retry(app, service_review, monkeypatch):
    with app.app_context():
        def fail_commit():
            db.session.flush()
            raise SQLAlchemyError('SEC02 injected commit failure')

        with monkeypatch.context() as patch:
            patch.setattr(db.session, 'commit', fail_commit)
            with pytest.raises(SQLAlchemyError, match='commit failure'):
                accept_ballot(**service_review)
        assert_state(service_review, accepted=0, consumed=False)
        accept_ballot(**service_review)
        assert_state(service_review, accepted=1, consumed=True)


def test_sec02_participation_constraint_maps_to_duplicate_even_without_friendly_check(app, service_review, monkeypatch):
    with app.app_context():
        accept_ballot(**service_review)
        old_tag = db.session.scalar(db.select(BallotIntegrity.tag))
        # Isolate the database participation guard: bypass its friendly lookup
        # and deliberately restore the consumed SEC-09 row in this fixture.
        # Production never restores consumed authorisations; database uniqueness
        # must still refuse acceptance under this injected multi-control fault.
        from evp.models import VotingAuthorisation
        db.session.get(VotingAuthorisation, (service_review['user_id'], 1)).state = 'active'
        db.session.commit()
        with monkeypatch.context() as patch:
            patch.setattr('evp.services.ballot_submission.has_participated', lambda *_: False)
            envelope, _ = prepare_ballot(service_review['user_id'], 1, [3, 2, 1],
                                         service_review['session_binding'])
            with pytest.raises(AlreadyVoted):
                accept_ballot(**(service_review | envelope))
        assert_state(service_review, accepted=1, consumed=False)
        assert db.session.scalar(db.select(BallotIntegrity.tag)) == old_tag
        with pytest.raises(AlreadyVoted):
            accept_ballot(**(service_review | envelope))


@pytest.mark.parametrize('operation', ['accept', 'review'])
def test_sec02_write_lock_contention_fails_safely_then_retry_succeeds(app, service_review, operation):
    with app.app_context():
        # A genuinely independent connection holds SQLite's writer lock. Make
        # the service connection fail immediately rather than relying on sleep.
        db.session.execute(db.text('PRAGMA busy_timeout=0'))
        with db.engine.connect() as blocker:
            blocker.exec_driver_sql('BEGIN IMMEDIATE')
            try:
                with pytest.raises(BallotBusy, match='temporarily busy'):
                    if operation == 'accept':
                        accept_ballot(**service_review)
                    else:
                        prepare_ballot(service_review['user_id'], 1, [1, 2, 3],
                                       service_review['session_binding'])
            finally:
                blocker.rollback()
        assert_state(service_review, accepted=0, consumed=False)
        accept_ballot(**service_review)
        assert_state(service_review, accepted=1, consumed=True)


def test_sec02_unrelated_operational_error_is_not_reported_as_busy(app, service_review):
    with app.app_context():
        # Break a required table in this isolated fixture to provoke a genuine
        # SQLITE_ERROR rather than a synthetic message containing "locked".
        with db.engine.begin() as connection:
            connection.exec_driver_sql('ALTER TABLE ballot_integrity RENAME TO unavailable_evidence')
        with pytest.raises(OperationalError) as caught:
            accept_ballot(**service_review)
        assert not isinstance(caught.value, BallotBusy)
        with db.engine.begin() as connection:
            connection.exec_driver_sql('ALTER TABLE unavailable_evidence RENAME TO ballot_integrity')
        assert_state(service_review, accepted=0, consumed=False)
        accept_ballot(**service_review)
        assert_state(service_review, accepted=1, consumed=True)


@pytest.mark.parametrize('change', ['approval', 'election', 'tag'])
def test_sec02_acceptance_rechecks_authority_and_rolls_back(app, service_review, change):
    with app.app_context():
        submitted = service_review.copy()
        if change == 'approval':
            db.session.get(VoterElectionApproval, (service_review['user_id'], 1)).approved = False
            expected = EligibilityDenied
        elif change == 'election':
            db.session.get(Election, 1).status = 'closed'
            expected = BallotConflict
        else:
            submitted['tag'] = '00' * 32
            expected = integrity.BallotIntegrityError
        db.session.commit()
        with pytest.raises(expected):
            accept_ballot(**submitted)
        assert_state(service_review, accepted=0, consumed=False)
        if change == 'approval':
            db.session.get(VoterElectionApproval, (service_review['user_id'], 1)).approved = True
        elif change == 'election':
            db.session.get(Election, 1).status = 'open'
        db.session.commit()
        accept_ballot(**service_review)
        assert_state(service_review, accepted=1, consumed=True)
