"""SEC-06 persisted records and failure logs cannot become a ballot receipt bridge."""
import json

import pytest

from evp.extensions import db
from evp.models import (
    AuditLog, AuthenticatedSession, Ballot, BallotEvidence, BallotPreference,
    BallotReview, BallotStorageVersion, User, VoterParticipation,
)
from evp.services.ballot_submission import prepare_identity_separated_ballot, ElectionIntegrityConflict
from evp.services.ballot_verification import StoredBallotIntegrityError, load_verified_election_ballots
from evp.services.identity_separation import migrate_verified_legacy_ballots
from tests.ballot_helpers import review_fields

URL = '/voter/elections/1'


def test_accepted_review_leaves_no_receipt_or_authorization_bridge(app, client, login, caplog):
    login()
    reviewed = client.post(URL, data={'rank_1': '2', 'rank_2': '3', 'rank_3': '1'})
    envelope = review_fields(reviewed)
    fields = json.loads(envelope['payload'])
    cookie = client.get_cookie('session').value
    response = client.post(URL + '/confirm', data=envelope, follow_redirects=True)
    assert response.status_code == 200
    with app.app_context():
        ballot = db.session.scalar(db.select(Ballot))
        proof = db.session.get(BallotEvidence, ballot.id)
        assert ballot.candidate_id == 3
        assert db.session.scalar(db.select(BallotReview)) is None
        identity_text = repr([db.session.execute(db.select(model.__table__)).all()
            for model in (User, VoterParticipation, AuthenticatedSession, AuditLog)])
        content = [db.session.execute(db.select(model.__table__)).mappings().all()
                   for model in (Ballot, BallotPreference, BallotEvidence)]
        assert len(content[0]) == len(content[2]) == 1 and len(content[1]) == 3
        for secret in (ballot.id, proof.tag, envelope['payload'], envelope['tag'], fields['nonce'], cookie):
            assert secret not in identity_text
        for rows in content:
            for row in rows:
                assert not set(row) & {'user_id', 'voter_id', 'elector_reference', 'session_id',
                    'session_binding', 'nonce', 'nonce_digest', 'payload', 'accepted_at', 'created_at',
                    'participation_id', 'authorization_id'}
        assert all(not hasattr(row, 'ballot_id') for row in db.session.scalars(db.select(VoterParticipation)))
        public = response.get_data(as_text=True) + caplog.text
        for secret in (ballot.id, proof.tag, envelope['payload'], envelope['tag'], fields['nonce'], fields['session_binding']):
            assert secret not in public
    # A rejected replay must not print the retired envelope or a new receipt either.
    response = client.post(URL + '/confirm', data=envelope)
    assert response.status_code == 409
    for secret in (envelope['payload'], envelope['tag'], fields['nonce'], fields['session_binding']):
        assert secret not in response.get_data(as_text=True) + caplog.text


@pytest.mark.parametrize('damage', ['unknown_version', 'legacy_reintroduced', 'missing_targets'])
def test_invalid_cutover_state_fails_closed_for_results_and_acceptance(app, damage):
    with app.app_context():
        migrate_verified_legacy_ballots(db.engine)
        with db.engine.begin() as connection:
            if damage == 'unknown_version':
                connection.exec_driver_sql('PRAGMA ignore_check_constraints=ON')
                try:
                    connection.exec_driver_sql('UPDATE ballot_storage_version SET version=99')
                finally:
                    connection.exec_driver_sql('PRAGMA ignore_check_constraints=OFF')
            elif damage == 'legacy_reintroduced':
                connection.exec_driver_sql('DROP TRIGGER sec06_retired_vote_insert')
                connection.exec_driver_sql('INSERT INTO vote(user_id,election_id,candidate_id,created_at) VALUES(2,1,1,CURRENT_TIMESTAMP)')
            else:
                for model in (BallotEvidence, BallotPreference, Ballot, VoterParticipation):
                    model.__table__.drop(connection)
        with pytest.raises(StoredBallotIntegrityError):
            load_verified_election_ballots(1)
        db.session.rollback()
        user_id = db.session.scalar(db.select(User.id).where(User.username == 'demo-voter1'))
        with pytest.raises((ElectionIntegrityConflict, ValueError)):
            prepare_identity_separated_ballot(user_id, 1, [1, 2, 3], 'aa' * 32)
        assert db.session.scalar(db.select(BallotReview)) is None
