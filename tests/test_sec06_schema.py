"""SEC-06 checkpoint 1: additive target schema, no production cutover."""
import re

import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError

from evp.extensions import db
from evp.models import (
    Ballot, BallotEvidence, BallotPreference, Election, User, Vote, VoterParticipation,
)


def voter_id():
    return db.session.scalar(db.select(User.id).where(User.username == 'demo-voter1'))


@pytest.mark.parametrize('model,columns', [
    (Ballot, {'id', 'election_id', 'candidate_id'}),
    (BallotPreference, {'ballot_id', 'candidate_id', 'rank'}),
    (BallotEvidence, {'ballot_id', 'election_id', 'candidate_set_digest', 'version', 'key_id', 'tag'}),
])
def test_ballot_domain_has_only_allowlisted_identity_free_columns_and_foreign_keys(app, model, columns):
    with app.app_context():
        inspector = inspect(db.engine)
        assert {row['name'] for row in inspector.get_columns(model.__tablename__)} == columns
        assert {fk['referred_table'] for fk in inspector.get_foreign_keys(model.__tablename__)} <= {
            'ballot', 'election', 'candidate',
        }
        assert not any(relationship.mapper.class_ in (User, VoterParticipation, Vote)
                       for relationship in inspect(model).relationships)


def test_participation_domain_cannot_store_a_choice_or_ballot_reference(app):
    with app.app_context():
        inspector = inspect(db.engine)
        assert {row['name'] for row in inspector.get_columns('voter_participation')} == {'user_id', 'election_id'}
        assert set(inspector.get_pk_constraint('voter_participation')['constrained_columns']) == {'user_id', 'election_id'}
        assert {fk['referred_table'] for fk in inspector.get_foreign_keys('voter_participation')} == {'user', 'election'}


def test_random_ballot_ids_and_ballot_only_query_do_not_expose_identity(app):
    with app.app_context():
        ballots = [Ballot(election_id=1, candidate_id=choice) for choice in (1, 2)]
        db.session.add_all(ballots)
        identifiers = db.session.scalars(db.select(User.id).where(
            User.username.in_(['demo-voter1', 'demo-voter2']))).all()
        db.session.add_all([VoterParticipation(user_id=identifier, election_id=1) for identifier in identifiers])
        db.session.commit()
        ids = [ballot.id for ballot in ballots]
        assert len(set(ids)) == 2 and all(re.fullmatch('[0-9a-f]{64}', identifier) for identifier in ids)
        rows = db.session.execute(db.select(Ballot.__table__)).mappings().all()
        assert all(set(row) == {'id', 'election_id', 'candidate_id'} for row in rows)
        assert {row['candidate_id'] for row in rows} == {1, 2}
        participation = db.session.get(VoterParticipation, (voter_id(), 1))
        assert participation is not None and not hasattr(participation, 'ballot_id')


def test_participation_pair_is_unique(app):
    with app.app_context():
        identifier = voter_id()
        db.session.add_all([VoterParticipation(user_id=identifier, election_id=1),
                            VoterParticipation(user_id=identifier, election_id=1)])
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()
        assert db.session.get(VoterParticipation, (identifier, 1)) is None


def test_participation_can_cover_different_elections(app):
    with app.app_context():
        other = Election(title='Other test election', created_by=db.session.scalar(
            db.select(User.id).where(User.role == 'admin')))
        db.session.add(other)
        db.session.flush()
        identifier = voter_id()
        db.session.add_all([VoterParticipation(user_id=identifier, election_id=election)
                            for election in (1, other.id)])
        db.session.commit()
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == 2


@pytest.mark.parametrize('preferences', [
    [(1, 1), (1, 2)],  # rank repeated
    [(1, 1), (2, 1)],  # candidate repeated
    [(0, 1)],         # invalid rank
])
def test_preference_constraints_reject_invalid_rows(app, preferences):
    with app.app_context():
        ballot = Ballot(election_id=1, candidate_id=1)
        db.session.add(ballot)
        db.session.flush()
        db.session.add_all([BallotPreference(ballot_id=ballot.id, rank=rank, candidate_id=candidate)
                            for rank, candidate in preferences])
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


@pytest.mark.parametrize('identifier', ['1', 'A' * 64, 'g' * 64, '0' * 63])
def test_ballot_identifier_must_be_independent_hex_format(app, identifier):
    with app.app_context():
        db.session.add(Ballot(id=identifier, election_id=1, candidate_id=1))
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


def test_target_tables_are_empty_while_existing_voting_path_is_preserved(app):
    from tests.ballot_helpers import cast_vote
    with app.app_context():
        voter = db.session.get(User, voter_id())
        legacy = cast_vote(voter, db.session.get(Election, 1), [1, 2, 3])
        assert legacy.user_id == voter.id
        for model in (VoterParticipation, Ballot, BallotPreference, BallotEvidence):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0
