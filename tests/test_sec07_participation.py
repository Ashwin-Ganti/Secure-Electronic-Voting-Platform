from tests.ballot_helpers import prepare_ballot
"""SEC07 first checkpoint: minimal participation and atomic acceptance.

Legacy Vote/evidence identity remains until the later storage-format upgrade.
These tests do not claim that the full SEC07 acceptance criteria pass yet.
"""
import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError

from evp.extensions import db
from evp.models import BallotIntegrity, BallotReview, Election, User, Vote, VotePreference, VoterParticipation
from evp.services import ballot_submission
from evp.services.ballot_integrity import new_nonce
from tests.ballot_helpers import cast_vote


def voter_and_election():
    voter = db.session.scalar(db.select(User).where(User.username == 'demo-voter1'))
    return voter, db.session.get(Election, 1)


def test_physical_participation_schema_has_no_ballot_link_or_metadata(app):
    with app.app_context():
        schema = inspect(db.engine)
        assert {column['name'] for column in schema.get_columns('voter_participation')} == {
            'user_id', 'election_id'}
        assert set(schema.get_pk_constraint('voter_participation')['constrained_columns']) == {
            'user_id', 'election_id'}
        assert {key['referred_table'] for key in schema.get_foreign_keys('voter_participation')} == {
            'user', 'election'}


def test_acceptance_persists_minimal_participation_with_verified_ballot(app):
    with app.app_context():
        voter, election = voter_and_election()
        pair = voter.id, election.id
        ranking = [candidate.id for candidate in election.candidates]
        cast_vote(voter, election, ranking)
        db.session.remove()
        assert db.session.get(VoterParticipation, pair) is not None
        from evp.services.ballot_verification import load_verified_election_ballots
        _, ballots = load_verified_election_ballots(pair[1])
        assert ballots == [ranking]


def test_evidence_failure_rolls_back_participation_and_ballot(app, monkeypatch):
    with app.app_context():
        voter, election = voter_and_election()
        binding = new_nonce()
        envelope, _ = prepare_ballot(
            voter.id, election.id, [candidate.id for candidate in election.candidates], binding)

        def unavailable(*args, **kwargs):
            raise RuntimeError('Synthetic storage failure')

        monkeypatch.setattr(ballot_submission.integrity, 'seal_storage', unavailable)
        with pytest.raises(RuntimeError, match='Synthetic storage failure'):
            ballot_submission.accept_ballot(voter.id, election.id, **envelope, session_binding=binding)
        for model in (VoterParticipation, Vote, VotePreference, BallotIntegrity):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0
        assert not db.session.scalar(db.select(BallotReview)).consumed


def test_participation_alone_blocks_another_review(app):
    with app.app_context():
        voter, election = voter_and_election()
        db.session.add(VoterParticipation(user_id=voter.id, election_id=election.id))
        db.session.commit()
        with pytest.raises(ballot_submission.AlreadyVoted):
            prepare_ballot(voter.id, election.id,
                [candidate.id for candidate in election.candidates], new_nonce())
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 0


def test_database_rejects_duplicate_participation(app):
    with app.app_context():
        voter, election = voter_and_election()
        fields = dict(user_id=voter.id, election_id=election.id)
        db.session.execute(db.insert(VoterParticipation).values(**fields))
        db.session.commit()
        with pytest.raises(IntegrityError):
            db.session.execute(db.insert(VoterParticipation).values(**fields))
            db.session.commit()
        db.session.rollback()
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == 1


def test_normal_initialization_preserves_existing_ballots_and_participation(app):
    with app.app_context():
        voter, election = voter_and_election()
        vote = cast_vote(voter, election, [candidate.id for candidate in election.candidates])
        original = db.session.get(BallotIntegrity, vote.id).payload
        pair, vote_id = (voter.id, election.id), vote.id
    result = app.test_cli_runner().invoke(args=['init-db'])
    assert result.exit_code == 0, result.output
    with app.app_context():
        assert db.session.get(VoterParticipation, pair) is not None
        assert db.session.get(BallotIntegrity, vote_id).payload == original
