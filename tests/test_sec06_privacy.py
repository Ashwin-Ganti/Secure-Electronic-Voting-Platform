from tests.ballot_helpers import ballot_post, prepare_ballot
"""SEC-06 persisted records and failure logs cannot become a ballot receipt bridge."""
import json

import pytest

from evp.extensions import db
from evp.models import (
    AuditLog, AuthenticatedSession, Vote, BallotIntegrity, VotePreference,
    BallotReview, User, VoterParticipation,
)
from evp.services.ballot_submission import BallotConflict, ElectionIntegrityConflict
from evp.services.ballot_verification import StoredBallotIntegrityError, load_verified_election_ballots
from tests.ballot_helpers import review_fields

URL = '/voter/elections/1'


def test_accepted_review_leaves_no_receipt_or_authorization_bridge(app, client, login, caplog):
    login()
    reviewed = ballot_post(client, URL, data={'rank_1': '2', 'rank_2': '3', 'rank_3': '1'})
    envelope = review_fields(reviewed)
    fields = json.loads(envelope['payload'])
    cookie = client.get_cookie('session').value
    response = ballot_post(client, URL + '/confirm', data=envelope, follow_redirects=True)
    assert response.status_code == 200
    with app.app_context():
        ballot = db.session.scalar(db.select(Vote))
        proof = db.session.get(BallotIntegrity, ballot.id)
        assert ballot.candidate_id == 3
        assert db.session.scalar(db.select(BallotReview)) is None
        identity_text = repr([db.session.execute(db.select(model.__table__)).all()
            for model in (User, VoterParticipation, AuthenticatedSession, AuditLog)])
        content = [db.session.execute(db.select(model.__table__)).mappings().all()
                   for model in (Vote, VotePreference, BallotIntegrity)]
        assert len(content[0]) == len(content[2]) == 1 and len(content[1]) == 3
        for secret in (ballot.id, ballot.receipt_id, proof.tag, envelope['payload'], envelope['tag'], fields['nonce'], cookie):
            assert secret not in identity_text
        for rows in content:
            for row in rows:
                assert not set(row) & {'user_id', 'voter_id', 'elector_reference', 'session_id',
                    'session_binding', 'nonce', 'nonce_digest', 'accepted_at', 'created_at',
                    'participation_id', 'authorization_id'}
        assert not set(json.loads(proof.payload)) & {'voter_id', 'user_id', 'nonce', 'nonce_digest', 'session_binding'}
        assert all(not hasattr(row, 'vote_id') for row in db.session.scalars(db.select(VoterParticipation)))
        public = response.get_data(as_text=True) + caplog.text
        for secret in (ballot.id, ballot.receipt_id, proof.tag, envelope['payload'], envelope['tag'], fields['nonce'], fields['session_binding']):
            assert secret not in public
    # A rejected replay must not print the retired envelope or a new receipt either.
    response = ballot_post(client, URL + '/confirm', data=envelope)
    assert response.status_code == 409
    for secret in (envelope['payload'], envelope['tag'], fields['nonce'], fields['session_binding']):
        assert secret not in response.get_data(as_text=True) + caplog.text


@pytest.mark.parametrize('damage', ['unknown_version', 'identity_field_in_payload', 'missing_participation'])
def test_inconsistent_shared_storage_blocks_results_and_new_acceptance(app, grant_eligibility, damage):
    from evp.services.ballot_submission import accept_ballot
    from tests.test_sec06_acceptance import prepare, voter_id
    grant_eligibility('demo-voter2')
    with app.app_context():
        accept_ballot(**prepare(voter_id()))
        proof = db.session.scalar(db.select(BallotIntegrity))
        if damage == 'unknown_version':
            proof.version = 99
        elif damage == 'identity_field_in_payload':
            proof.payload = json.dumps(json.loads(proof.payload) | {'voter_id': voter_id()})
        else:
            db.session.execute(db.delete(VoterParticipation))
        db.session.commit()
        with pytest.raises(StoredBallotIntegrityError):
            load_verified_election_ballots(1)
        db.session.rollback()
        with pytest.raises(BallotConflict if damage == "unknown_version" else ElectionIntegrityConflict):
            prepare(voter_id('demo-voter2'))
        assert db.session.scalar(db.select(BallotReview)) is None
