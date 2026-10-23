from tests.ballot_helpers import prepare_ballot
"""SEC-06 integration with the canonical foundations identity-separated store."""
import hashlib
import re

import pytest
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from evp.extensions import db
from evp.models import (
    BallotIntegrity, BallotReview, Candidate, Election, User, Vote, VotePreference,
    VoterElectionApproval, VoterParticipation,
)
from evp.services import ballot_integrity as integrity
from evp.services.ballot_submission import AlreadyVoted, BallotConflict, accept_ballot
from evp.services.ballot_verification import load_verified_election_ballots
from evp.services.eligibility import EligibilityDenied
from tests.test_sec02_security import coordinated_acceptance, run_workers


def voter_id(name='demo-voter1'):
    return db.session.scalar(db.select(User.id).where(User.username == name))


def prepare(identifier, election_id=1, ranking=None):
    binding = integrity.new_nonce()
    envelope, _ = prepare_ballot(identifier, election_id, ranking or [1, 2, 3], binding)
    return dict(user_id=identifier, election_id=election_id, session_binding=binding, **envelope)


@pytest.fixture
def review(app):
    with app.app_context():
        return prepare(voter_id())


def assert_state(envelope, count):
    for model, expected in ((VoterParticipation, count), (Vote, count),
                            (VotePreference, count * 3), (BallotIntegrity, count)):
        assert db.session.scalar(db.select(db.func.count()).select_from(model)) == expected
    row = db.session.get(BallotReview, (envelope['user_id'], envelope['election_id']), populate_existing=True)
    if count:
        assert row is None
    else:
        assert row is not None and not row.consumed


def test_shared_acceptance_returns_identity_free_ballot_for_transient_receipt_handoff(app, review):
    with app.app_context():
        result = accept_ballot(**review)
        assert integrity.HEX_256.fullmatch(result.id)
        assert not hasattr(result, 'user_id') and not hasattr(result, 'created_at')
        assert result.receipt_id and not hasattr(result, 'participation_id')
        assert_state(review, 1)
        contents = str({model.__tablename__: db.session.execute(db.select(model.__table__)).all()
                        for model in (Vote, VotePreference, BallotIntegrity, VoterParticipation)})
        assert review['payload'] not in contents and review['session_binding'] not in contents
        nonce = integrity._parse_json(review['payload'])['nonce']
        assert nonce not in contents and hashlib.sha256(nonce.encode()).hexdigest() not in contents
        assert load_verified_election_ballots(1)[1] == [[1, 2, 3]]
        db.session.rollback()
        with pytest.raises(AlreadyVoted):
            accept_ballot(**review)
        with pytest.raises(AlreadyVoted):
            prepare(review['user_id'])
        assert_state(review, 1)


@pytest.mark.parametrize('operation,table', [
    ('INSERT', 'voter_participation'), ('INSERT', 'vote'),
    ('INSERT', 'vote_preference'), ('INSERT', 'ballot_integrity'),
    ('UPDATE', 'ballot_review'), ('DELETE', 'ballot_review'),
])
def test_failure_rolls_back_both_domains_and_review_then_allows_retry(app, review, operation, table):
    with app.app_context():
        with db.engine.begin() as connection:
            connection.exec_driver_sql(f'CREATE TRIGGER sec06_failure BEFORE {operation} ON {table} '
                                       "BEGIN SELECT RAISE(ABORT, 'SEC06 injected failure'); END")
        with pytest.raises(IntegrityError):
            accept_ballot(**review)
        assert_state(review, 0)
        db.session.rollback()
        with db.engine.begin() as connection:
            connection.exec_driver_sql('DROP TRIGGER sec06_failure')
        accept_ballot(**review)
        assert_state(review, 1)


def test_commit_failure_rolls_back_flushed_content_participation_and_cleanup(app, review, monkeypatch):
    with app.app_context():
        def fail_commit():
            db.session.flush()
            raise SQLAlchemyError('SEC06 injected commit failure')

        with monkeypatch.context() as patch:
            patch.setattr(db.session, 'commit', fail_commit)
            with pytest.raises(SQLAlchemyError, match='commit failure'):
                accept_ballot(**review)
        assert_state(review, 0)
        accept_ballot(**review)
        assert_state(review, 1)


def test_storage_authentication_failure_does_not_consume_participation(app, review, monkeypatch):
    with app.app_context():
        def unavailable(fields):
            raise integrity.BallotIntegrityConfigurationError()

        with monkeypatch.context() as patch:
            patch.setattr(integrity, 'seal_storage', unavailable)
            with pytest.raises(integrity.BallotIntegrityConfigurationError):
                accept_ballot(**review)
        assert_state(review, 0)
        accept_ballot(**review)
        assert_state(review, 1)


@pytest.mark.parametrize('tamper', ['tag', 'payload', 'binding', 'missing_review', 'expired', 'superseded'])
def test_unverified_or_stale_authorization_never_persists_a_ballot(app, review, tamper):
    with app.app_context():
        submitted = dict(review)
        if tamper == 'tag':
            submitted['tag'] = '0' * 64
        elif tamper == 'payload':
            submitted['payload'] += ' '
        elif tamper == 'binding':
            submitted['session_binding'] = 'ff' * 32
        elif tamper == 'superseded':
            prepare(review['user_id'], ranking=[3, 2, 1])
        else:
            row = db.session.get(BallotReview, (review['user_id'], 1))
            if tamper == 'missing_review':
                db.session.delete(row)
            else:
                row.expires_at = 1
            db.session.commit()
        with pytest.raises(integrity.BallotIntegrityError):
            accept_ballot(**submitted)
        for model in (Vote, VoterParticipation, VotePreference, BallotIntegrity):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0


def test_rechecks_eligibility_at_acceptance(app, review):
    with app.app_context():
        approval = db.session.get(VoterElectionApproval, (review['user_id'], 1))
        approval.approved = False
        db.session.commit()
        with pytest.raises(EligibilityDenied):
            accept_ballot(**review)
        assert_state(review, 0)


@pytest.mark.parametrize('name,error', [('demo-voter2', EligibilityDenied), ('demo-admin', BallotConflict)])
def test_no_new_authorization_for_ineligible_or_administrator_accounts(app, name, error):
    with app.app_context(), pytest.raises(error):
        prepare(voter_id(name))


def test_two_eligible_voters_each_persist_one_unlinked_ballot(app, grant_eligibility):
    grant_eligibility('demo-voter2')
    with app.app_context():
        first = prepare(voter_id())
        second = prepare(voter_id('demo-voter2'), ranking=[3, 2, 1])
        accept_ballot(**first)
        accept_ballot(**second)
        assert_state(first, 2)
        assert db.session.scalar(db.select(db.func.count()).select_from(BallotReview)) == 0
        assert sorted(load_verified_election_ballots(1)[1]) == [[1, 2, 3], [3, 2, 1]]


def test_same_voter_can_participate_in_another_explicitly_eligible_election(app, grant_eligibility):
    with app.app_context():
        creator = db.session.scalar(db.select(User).where(User.role == 'admin'))
        election = Election(title='Other isolated test election', status='open', creator=creator)
        candidate = Candidate(name='Other test choice', election=election)
        db.session.add_all([election, candidate])
        db.session.commit()
        election_id, candidate_id = election.id, candidate.id
    grant_eligibility('demo-voter1', election_id)
    with app.app_context():
        identifier = voter_id()
        accept_ballot(**prepare(identifier))
        accept_ballot(**prepare(identifier, election_id, [candidate_id]))
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == 2
        assert load_verified_election_ballots(election_id)[1] == [[candidate_id]]


@pytest.mark.parametrize('different_voters', [False, True])
def test_concurrent_acceptance_preserves_single_use_and_both_domains(app, grant_eligibility, different_voters):
    if different_voters:
        grant_eligibility('demo-voter2')
    with app.app_context():
        first = prepare(voter_id())
        second = prepare(voter_id('demo-voter2'), ranking=[3, 2, 1]) if different_voters else first

    def submit(index):
        with app.app_context():
            try:
                accept_ballot(**(first if index == 0 else second))
                return 'accepted'
            except AlreadyVoted:
                return 'duplicate'

    with coordinated_acceptance(app, 2):
        outcomes = sorted(run_workers(submit, 2))
    assert outcomes == (['accepted', 'accepted'] if different_voters else ['accepted', 'duplicate'])
    with app.app_context():
        assert_state(first, 2 if different_voters else 1)



def test_verified_count_reads_no_account_identity_and_only_aggregate_participation(app, review):
    with app.app_context():
        accept_ballot(**review)
        statements = []

        def observe(connection, cursor, statement, parameters, context, executemany):
            statements.append(statement.lower())

        event.listen(db.engine, 'before_cursor_execute', observe)
        try:
            assert load_verified_election_ballots(1)[1] == [[1, 2, 3]]
        finally:
            event.remove(db.engine, 'before_cursor_execute', observe)
        assert all('user_id' not in statement and not re.search(
            r'\b(?:from|join)\s+"?(?:user|authenticated_session|ballot_review)"?\b', statement)
                   for statement in statements)
        ledger_reads = [statement for statement in statements if 'from voter_participation' in statement]
        assert ledger_reads and all('count(' in statement for statement in ledger_reads)


def test_missing_participation_cannot_silently_produce_a_partial_tally(app, review):
    from evp.services.ballot_verification import StoredBallotIntegrityError
    from evp.services.voting import count_preferences
    with app.app_context():
        accept_ballot(**review)
        vote = db.session.scalar(db.select(Vote))
        ranking = [preference.candidate_id for preference in vote.preferences]
        db.session.execute(db.delete(VoterParticipation))
        db.session.commit()
        # Counting itself is identity independent; the shared verifier additionally
        # enforces SEC07 election-level cardinality without joining voter IDs.
        assert count_preferences([1, 2, 3], [ranking])['total'] == 1
        with pytest.raises(StoredBallotIntegrityError):
            load_verified_election_ballots(1)


@pytest.mark.parametrize('table', ['ballot_integrity', 'voter_participation'])
def test_incomplete_shared_schema_cannot_accept_ballots(app, table):
    with app.app_context():
        identifier = voter_id()
        db.session.rollback()
        with db.engine.begin() as connection:
            connection.exec_driver_sql('DROP TABLE ' + table)
        with pytest.raises(SQLAlchemyError):
            prepare(identifier)
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 0
