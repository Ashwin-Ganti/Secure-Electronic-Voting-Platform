"""SEC-06 checkpoint 2: actual transactions and independent content storage."""
from dataclasses import asdict
import hashlib
import re

import pytest
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from evp.extensions import db
from evp.models import (
    Ballot, BallotEvidence, BallotPreference, BallotReview, Candidate, Election,
    User, Vote, VoterElectionApproval, VoterParticipation,
)
from evp.services import ballot_integrity as integrity
from evp.services.ballot_submission import (
    AlreadyVoted, BallotConflict, BallotMigrationRequired, accept_ballot, accept_identity_separated_ballot,
    ElectionIntegrityConflict, prepare_ballot, prepare_identity_separated_ballot,
)
from evp.services.ballot_verification import (
    StoredBallotIntegrityError, load_verified_election_ballots, load_verified_legacy_ballots,
    load_verified_identity_separated_ballots,
)
from evp.services.eligibility import EligibilityDenied
from tests.test_sec02_security import coordinated_acceptance, run_workers


def voter_id(name='demo-voter1'):
    return db.session.scalar(db.select(User.id).where(User.username == name))


def prepare(identifier, election_id=1, ranking=None):
    binding = integrity.new_nonce()
    envelope, _ = prepare_identity_separated_ballot(identifier, election_id, ranking or [1, 2, 3], binding)
    return dict(user_id=identifier, election_id=election_id, session_binding=binding, **envelope)


@pytest.fixture
def review(app):
    with app.app_context():
        return prepare(voter_id())


def assert_state(envelope, count):
    for model, expected in ((VoterParticipation, count), (Ballot, count),
                            (BallotPreference, count * 3), (BallotEvidence, count), (Vote, 0)):
        assert db.session.scalar(db.select(db.func.count()).select_from(model)) == expected
    row = db.session.get(BallotReview, (envelope['user_id'], envelope['election_id']), populate_existing=True)
    if count:
        assert row is None
    else:
        assert row is not None and not row.consumed


def test_identity_separated_acceptance_returns_no_ballot_identifier(app, review):
    with app.app_context():
        result = accept_identity_separated_ballot(**review)
        assert asdict(result) == {'election_id': 1}
        assert_state(review, 1)
        contents = str({model.__tablename__: db.session.execute(db.select(model.__table__)).all()
                        for model in (Ballot, BallotPreference, BallotEvidence, VoterParticipation)})
        assert review['payload'] not in contents and review['session_binding'] not in contents
        nonce = integrity._parse_json(review['payload'])['nonce']
        assert nonce not in contents and hashlib.sha256(nonce.encode()).hexdigest() not in contents
        assert load_verified_identity_separated_ballots(1)[1] == [[1, 2, 3]]
        db.session.rollback()
        with pytest.raises(AlreadyVoted):
            accept_identity_separated_ballot(**review)
        with pytest.raises(AlreadyVoted):
            prepare(review['user_id'])
        assert_state(review, 1)


@pytest.mark.parametrize('operation,table', [
    ('INSERT', 'voter_participation'), ('INSERT', 'ballot'),
    ('INSERT', 'ballot_preference'), ('INSERT', 'ballot_evidence'),
    ('UPDATE', 'ballot_review'), ('DELETE', 'ballot_review'),
])
def test_failure_rolls_back_both_domains_and_review_then_allows_retry(app, review, operation, table):
    with app.app_context():
        with db.engine.begin() as connection:
            connection.exec_driver_sql(f'CREATE TRIGGER sec06_failure BEFORE {operation} ON {table} '
                                       "BEGIN SELECT RAISE(ABORT, 'SEC06 injected failure'); END")
        with pytest.raises(IntegrityError):
            accept_identity_separated_ballot(**review)
        assert_state(review, 0)
        db.session.rollback()
        with db.engine.begin() as connection:
            connection.exec_driver_sql('DROP TRIGGER sec06_failure')
        accept_identity_separated_ballot(**review)
        assert_state(review, 1)


def test_commit_failure_rolls_back_flushed_content_participation_and_cleanup(app, review, monkeypatch):
    with app.app_context():
        def fail_commit():
            db.session.flush()
            raise SQLAlchemyError('SEC06 injected commit failure')

        with monkeypatch.context() as patch:
            patch.setattr(db.session, 'commit', fail_commit)
            with pytest.raises(SQLAlchemyError, match='commit failure'):
                accept_identity_separated_ballot(**review)
        assert_state(review, 0)
        accept_identity_separated_ballot(**review)
        assert_state(review, 1)


def test_storage_authentication_failure_does_not_consume_participation(app, review, monkeypatch):
    with app.app_context():
        def unavailable(fields):
            raise integrity.BallotIntegrityConfigurationError()

        with monkeypatch.context() as patch:
            patch.setattr(integrity, 'seal_identity_separated_storage', unavailable)
            with pytest.raises(integrity.BallotIntegrityConfigurationError):
                accept_identity_separated_ballot(**review)
        assert_state(review, 0)
        accept_identity_separated_ballot(**review)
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
            accept_identity_separated_ballot(**submitted)
        for model in (Ballot, VoterParticipation, BallotPreference, BallotEvidence):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0


def test_rechecks_eligibility_at_acceptance(app, review):
    with app.app_context():
        approval = db.session.get(VoterElectionApproval, (review['user_id'], 1))
        approval.approved = False
        db.session.commit()
        with pytest.raises(EligibilityDenied):
            accept_identity_separated_ballot(**review)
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
        accept_identity_separated_ballot(**first)
        accept_identity_separated_ballot(**second)
        assert_state(first, 2)
        assert db.session.scalar(db.select(db.func.count()).select_from(BallotReview)) == 0
        assert sorted(load_verified_identity_separated_ballots(1)[1]) == [[1, 2, 3], [3, 2, 1]]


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
        accept_identity_separated_ballot(**prepare(identifier))
        accept_identity_separated_ballot(**prepare(identifier, election_id, [candidate_id]))
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == 2
        assert load_verified_identity_separated_ballots(election_id)[1] == [[candidate_id]]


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
                accept_identity_separated_ballot(**(first if index == 0 else second))
                return 'accepted'
            except AlreadyVoted:
                return 'duplicate'

    with coordinated_acceptance(app, 2):
        outcomes = sorted(run_workers(submit, 2))
    assert outcomes == (['accepted', 'accepted'] if different_voters else ['accepted', 'duplicate'])
    with app.app_context():
        assert_state(first, 2 if different_voters else 1)


def test_storage_modes_cannot_mix_acceptance_or_silently_omit_ballots(app, grant_eligibility):
    grant_eligibility('demo-voter2')
    with app.app_context():
        accept_identity_separated_ballot(**prepare(voter_id()))
        with pytest.raises(BallotConflict, match='identity-separated'):
            prepare_ballot(voter_id('demo-voter2'), 1, [1, 2, 3], integrity.new_nonce())
        with pytest.raises(StoredBallotIntegrityError):
            load_verified_legacy_ballots(1)
        db.session.rollback()


def test_concurrent_legacy_and_separated_calls_cannot_double_accept(app, review):
    def submit(index):
        with app.app_context():
            try:
                (accept_ballot if index == 0 else accept_identity_separated_ballot)(**review)
                return 'accepted'
            except AlreadyVoted:
                return 'duplicate'

    with coordinated_acceptance(app, 2):
        assert sorted(run_workers(submit, 2)) == ['accepted', 'duplicate']
    with app.app_context():
        old_count = db.session.scalar(db.select(db.func.count()).select_from(Vote))
        new_count = db.session.scalar(db.select(db.func.count()).select_from(Ballot))
        assert old_count + new_count == 1
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == new_count
        assert db.session.scalar(db.select(db.func.count()).select_from(BallotEvidence)) == new_count
        row = db.session.get(BallotReview, (review['user_id'], 1))
        assert row is None if new_count else row is not None and row.consumed


def test_legacy_election_requires_reviewed_migration_before_separated_acceptance(app, grant_eligibility):
    grant_eligibility('demo-voter2')
    with app.app_context():
        identifier = voter_id()
        binding = integrity.new_nonce()
        envelope, _ = prepare_ballot(identifier, 1, [1, 2, 3], binding)
        accept_ballot(identifier, 1, **envelope, session_binding=binding)
        with pytest.raises(BallotMigrationRequired):
            prepare(voter_id('demo-voter2'))
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == 0
        assert len(load_verified_election_ballots(1)[1]) == 1


def test_ballot_verification_does_not_query_account_or_participation_data(app, review):
    with app.app_context():
        accept_identity_separated_ballot(**review)
        statements = []

        def observe(connection, cursor, statement, parameters, context, executemany):
            statements.append(statement.lower())

        event.listen(db.engine, 'before_cursor_execute', observe)
        try:
            assert load_verified_identity_separated_ballots(1)[1] == [[1, 2, 3]]
        finally:
            event.remove(db.engine, 'before_cursor_execute', observe)
        assert all(not re.search(r'\b(?:from|join)\s+"?(?:user|voter_participation|vote|authenticated_session)"?\b',
                                 statement) for statement in statements)


def test_ballot_verification_still_works_without_the_identity_ledger_table(app, review):
    with app.app_context():
        accept_identity_separated_ballot(**review)
        # This is an isolated test DB, proving that tally inputs come solely
        # from the ballot domain, not an identity join or ledger lookup.
        with db.engine.begin() as connection:
            connection.exec_driver_sql('DROP TABLE voter_participation')
        assert load_verified_identity_separated_ballots(1)[1] == [[1, 2, 3]]


def test_old_store_without_target_tables_preserves_legacy_acceptance_and_tally(app):
    with app.app_context():
        with db.engine.begin() as connection:
            for table in ('ballot_evidence', 'ballot_preference', 'ballot', 'voter_participation'):
                connection.exec_driver_sql(f'DROP TABLE {table}')
        identifier = voter_id()
        binding = integrity.new_nonce()
        envelope, _ = prepare_ballot(identifier, 1, [1, 2, 3], binding)
        accept_ballot(identifier, 1, **envelope, session_binding=binding)
        assert load_verified_election_ballots(1)[1] == [[1, 2, 3]]


@pytest.mark.parametrize('partial', [False, True])
def test_missing_or_partial_target_schema_cannot_accept_separated_ballots(app, partial):
    with app.app_context():
        with db.engine.begin() as connection:
            for table in (('ballot_evidence',) if partial else
                          ('ballot_evidence', 'ballot_preference', 'ballot', 'voter_participation')):
                connection.exec_driver_sql(f'DROP TABLE {table}')
        with pytest.raises(ElectionIntegrityConflict if partial else BallotConflict):
            prepare(voter_id())
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 0
