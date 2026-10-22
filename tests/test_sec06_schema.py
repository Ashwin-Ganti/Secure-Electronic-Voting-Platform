"""SEC-06 uses the shared SEC07 models, not a competing ballot store."""
import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError

from evp.extensions import db
from evp.models import BallotIntegrity, BallotReview, User, Vote, VotePreference, VoterParticipation
from tests.ballot_helpers import cast_vote


@pytest.mark.parametrize('model,columns', [
    (Vote, {'id', 'election_id', 'candidate_id', 'receipt_id'}),
    (VotePreference, {'vote_id', 'candidate_id', 'rank'}),
    (BallotIntegrity, {'vote_id', 'election_id', 'candidate_set_digest', 'version', 'key_id', 'payload', 'tag'}),
])
def test_shared_ballot_domain_has_only_identity_free_columns_and_foreign_keys(app, model, columns):
    with app.app_context():
        schema = inspect(db.engine)
        assert {column['name'] for column in schema.get_columns(model.__tablename__)} == columns
        assert {key['referred_table'] for key in schema.get_foreign_keys(model.__tablename__)} <= {
            'vote', 'candidate', 'election'}
        assert not any(relationship.mapper.class_ in (User, VoterParticipation, BallotReview)
                       for relationship in inspect(model).relationships)
        definition = db.session.execute(db.text(
            'SELECT sql FROM sqlite_master WHERE name=:table'), {'table': model.__tablename__}).scalar_one()
        assert 'WITHOUT ROWID' in definition.upper()


def test_one_participation_ledger_and_no_parallel_ballot_tables(app):
    with app.app_context():
        schema = inspect(db.engine)
        assert not set(schema.get_table_names()) & {'ballot', 'ballot_preference', 'ballot_evidence', 'ballot_storage_version'}
        assert {column['name'] for column in schema.get_columns('voter_participation')} == {'user_id', 'election_id'}
        assert set(schema.get_pk_constraint('voter_participation')['constrained_columns']) == {'user_id', 'election_id'}
        assert {key['referred_table'] for key in schema.get_foreign_keys('voter_participation')} == {'user', 'election'}


def test_separate_records_have_no_persistent_join_key(app, grant_eligibility):
    from evp.models import Election
    grant_eligibility('demo-voter2')
    with app.app_context():
        users = db.session.scalars(db.select(User).where(User.username.in_(['demo-voter1', 'demo-voter2']))).all()
        votes = [cast_vote(user, db.session.get(Election, 1), ranking)
                 for user, ranking in zip(users, ([1, 2, 3], [3, 1, 2]))]
        assert len({vote.id for vote in votes}) == 2
        assert all(len(vote.id) == 64 and not hasattr(vote, 'user_id') for vote in votes)
        assert all(not hasattr(row, 'vote_id') and not hasattr(row, 'receipt_id')
                   for row in db.session.scalars(db.select(VoterParticipation)))
        for user in users:
            assert not hasattr(user, 'votes')


def test_participation_key_is_unique(app):
    with app.app_context():
        identifier = db.session.scalar(db.select(User.id).where(User.username == 'demo-voter1'))
        db.session.add_all([VoterParticipation(user_id=identifier, election_id=1),
                            VoterParticipation(user_id=identifier, election_id=1)])
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()
        assert db.session.get(VoterParticipation, (identifier, 1)) is None


@pytest.mark.parametrize('preferences', [[(1, 1), (1, 2)], [(1, 1), (2, 1)], [(0, 1)]])
def test_shared_preference_constraints_reject_invalid_rows(app, preferences):
    with app.app_context():
        vote = Vote(election_id=1, candidate_id=1)
        db.session.add(vote)
        db.session.flush()
        db.session.add_all([VotePreference(vote_id=vote.id, rank=rank, candidate_id=candidate)
                            for rank, candidate in preferences])
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()
