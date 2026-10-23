from tests.ballot_helpers import prepare_ballot
"""SEC07 physical storage, payload allowlist and verified tally integration."""
import hashlib
import hmac
import json

import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError

from evp.extensions import db
from evp.models import BallotIntegrity, BallotReview, Election, User, Vote, VoterParticipation
from evp.services import ballot_integrity as integrity
from evp.services.ballot_submission import accept_ballot
from evp.services.ballot_verification import StoredBallotIntegrityError, load_verified_election_ballots
from tests.ballot_helpers import cast_vote


def voter():
    return db.session.scalar(db.select(User).where(User.username == 'demo-voter1'))


def accepted():
    election = db.session.get(Election, 1)
    return cast_vote(voter(), election, [candidate.id for candidate in election.candidates])


def test_physical_ballot_schema_contains_only_processing_fields_without_rowids(app):
    expected = {
        'vote': {'id', 'election_id', 'candidate_id', 'receipt_id'},
        'vote_preference': {'vote_id', 'rank', 'candidate_id'},
        'ballot_integrity': {'vote_id', 'election_id', 'candidate_set_digest',
                             'version', 'key_id', 'payload', 'tag'},
        'voter_participation': {'user_id', 'election_id'},
    }
    with app.app_context():
        schema = inspect(db.engine)
        for table, fields in expected.items():
            assert {column['name'] for column in schema.get_columns(table)} == fields
            definition = db.session.execute(db.text(
                'SELECT sql FROM sqlite_master WHERE name=:name'), {'name': table}).scalar_one()
            assert 'WITHOUT ROWID' in definition.upper()
        for table in ('vote', 'vote_preference', 'ballot_integrity'):
            assert all(key['referred_table'] not in {'user', 'voter_participation', 'ballot_review'}
                       for key in schema.get_foreign_keys(table))


def test_storage_payload_has_no_identity_or_review_link_and_uses_v3_mac(app):
    with app.app_context():
        vote = accepted()
        evidence = db.session.get(BallotIntegrity, vote.id)
        payload = json.loads(evidence.payload)
        assert set(payload) == {'version', 'key_id', 'vote_id', 'election_id',
                                'first_choice_id', 'ranking', 'candidate_set_digest'}
        assert payload['version'] == 3
        assert integrity.HEX_256.fullmatch(vote.id)
        assert payload['vote_id'] == vote.id
        assert db.session.scalar(db.select(BallotReview)) is None
        label = b'evp-sec08:storage:v3'
        key = bytes.fromhex(app.config['BALLOT_INTEGRITY_KEY'])
        subkey = hmac.digest(key, label + b':key', 'sha256')
        assert evidence.tag == hmac.new(subkey, label + b'\0' + evidence.payload.encode(),
                                        hashlib.sha256).hexdigest()
        _, ballots = load_verified_election_ballots(1)
        assert ballots == [[1, 2, 3]]


@pytest.mark.parametrize('field,value', [
    ('voter_id', 2), ('user_id', 2), ('accepted_at', 2_000_000_000),
    ('created_at', '2026-01-01'), ('nonce_digest', 'aa' * 32),
    ('session_binding', 'bb' * 32), ('source_ip', '192.0.2.1'),
    ('device_id', 'test-device'), ('review_id', 1),
])
def test_identity_and_unnecessary_metadata_cannot_be_signed_into_storage(app, field, value):
    with app.app_context():
        vote = accepted()
        evidence = db.session.get(BallotIntegrity, vote.id)
        fields = json.loads(evidence.payload)
        fields.pop('version')
        fields.pop('key_id')
        with pytest.raises(integrity.BallotIntegrityError):
            integrity.seal_storage(fields | {field: value})


def test_different_ballots_have_independent_ids_without_identity_join(app, grant_eligibility):
    grant_eligibility('demo-voter2')
    with app.app_context():
        first = accepted().id
        other = db.session.scalar(db.select(User).where(User.username == 'demo-voter2'))
        second = cast_vote(other, db.session.get(Election, 1), [1, 2, 3]).id
        assert first != second
        assert integrity.HEX_256.fullmatch(first) and integrity.HEX_256.fullmatch(second)
        assert not hasattr(VoterParticipation, 'vote_id')
        assert not hasattr(Vote, 'user_id')
        assert not hasattr(BallotIntegrity, 'user_id')
        _, ballots = load_verified_election_ballots(1)
        assert ballots == [[1, 2, 3], [1, 2, 3]]


def test_ballot_id_collision_rolls_back_without_misclassifying_a_duplicate(app, grant_eligibility, monkeypatch):
    grant_eligibility('demo-voter2')
    with app.app_context():
        first = accepted().id
        other_id = db.session.scalar(db.select(User.id).where(User.username == 'demo-voter2'))
        binding = integrity.new_nonce()
        envelope, _ = prepare_ballot(other_id, 1, [1, 2, 3], binding)
        with monkeypatch.context() as patch:
            patch.setattr('evp.models.secrets.token_hex', lambda size: first)
            with pytest.raises(IntegrityError):
                accept_ballot(other_id, 1, **envelope, session_binding=binding)
        assert db.session.get(VoterParticipation, (other_id, 1)) is None
        assert not db.session.get(BallotReview, (other_id, 1)).consumed
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 1
        accept_ballot(other_id, 1, **envelope, session_binding=binding)
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 2


def test_removing_ballot_and_its_evidence_cannot_publish_a_partial_tally(app):
    with app.app_context():
        vote_id = accepted().id
        db.session.execute(db.text('DELETE FROM ballot_integrity WHERE vote_id=:id'), {'id': vote_id})
        db.session.execute(db.text('DELETE FROM vote_preference WHERE vote_id=:id'), {'id': vote_id})
        db.session.execute(db.text('DELETE FROM vote WHERE id=:id'), {'id': vote_id})
        db.session.commit()
        with pytest.raises(StoredBallotIntegrityError):
            load_verified_election_ballots(1)
