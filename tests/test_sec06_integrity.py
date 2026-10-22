"""SEC-06 identity-free storage authentication and verification boundaries."""
import pytest

from evp.extensions import db
from evp.models import Vote, BallotIntegrity, VotePreference, Candidate
from evp.services import ballot_integrity as integrity
from evp.services.ballot_submission import accept_ballot
from evp.services.ballot_verification import StoredBallotIntegrityError, load_verified_election_ballots
from tests.test_sec06_acceptance import prepare, voter_id


def fields():
    return dict(vote_id='ab' * 32, election_id=1, first_choice_id=1,
                ranking=[1, 2, 3], candidate_set_digest='cd' * 32)


def test_shared_storage_payload_is_identity_free_and_submission_tags_cannot_be_reused(app):
    import json
    with app.app_context():
        data = fields()
        proof = integrity.seal_storage(data)
        assert set(proof) == {'payload', 'tag'}
        assert set(json.loads(proof['payload'])) == set(data) | {'version', 'key_id'}
        assert json.loads(proof['payload'])['version'] == integrity.STORAGE_VERSION == 3
        assert integrity.verify_storage(**proof, expected_fields=data) == (1, 2, 3)
        _, keys = integrity._keys()
        wrong = {**proof, 'tag': integrity._tag(keys['v1'], 'submission', proof['payload'])}
        with pytest.raises(integrity.BallotIntegrityError):
            integrity.verify_storage(**wrong, expected_fields=data)


@pytest.mark.parametrize('extra', ['voter_id', 'user_id', 'nonce_digest', 'session_binding',
                                  'accepted_at', 'participation_id', 'authorization_id', 'payload'])
def test_stored_authentication_rejects_identity_or_authorization_fields(app, extra):
    with app.app_context(), pytest.raises(integrity.BallotIntegrityError):
        integrity.seal_storage({**fields(), extra: 'must never persist'})


@pytest.mark.parametrize('field,value', [
    ('vote_id', 'ee' * 32), ('election_id', 2), ('first_choice_id', 2),
    ('ranking', [1, 3, 2]), ('candidate_set_digest', 'ff' * 32),
])
def test_stored_authentication_binds_actual_content_and_independent_id(app, field, value):
    with app.app_context():
        original = fields()
        proof = integrity.seal_storage(original)
        with pytest.raises(integrity.BallotIntegrityError):
            integrity.verify_storage(**proof, expected_fields={**original, field: value})


def test_separated_storage_preserves_existing_key_rotation_rules(app):
    with app.app_context():
        data = fields()
        proof = integrity.seal_storage(data)
        old_key, old_id = app.config['BALLOT_INTEGRITY_KEY'], app.config['BALLOT_INTEGRITY_KEY_ID']
        app.config.update(BALLOT_INTEGRITY_KEY='22' * 32, BALLOT_INTEGRITY_KEY_ID='new',
                          BALLOT_INTEGRITY_VERIFICATION_KEYS={old_id: old_key})
        assert integrity.verify_storage(**proof, expected_fields=data) == (1, 2, 3)
        assert integrity._parse_json(integrity.seal_storage(data)['payload'])['key_id'] == 'new'
        app.config['BALLOT_INTEGRITY_VERIFICATION_KEYS'] = None
        with pytest.raises(integrity.BallotIntegrityError):
            integrity.verify_storage(**proof, expected_fields=data)


@pytest.mark.parametrize('tamper', ['candidate_text', 'first_choice', 'ranking', 'missing_preference',
                                  'missing_evidence', 'tag', 'version', 'key_id', 'ballot_moved',
                                  'evidence_moved', 'orphan_evidence'])
def test_verifier_rejects_changed_or_orphan_ballot_domain_rows(app, tamper):
    with app.app_context():
        accept_ballot(**prepare(voter_id()))
        ballot = db.session.scalar(db.select(Vote))
        evidence = db.session.get(BallotIntegrity, ballot.id)
        if tamper == 'candidate_text':
            db.session.get(Candidate, 1).name = 'Tampered candidate display'
        elif tamper == 'first_choice':
            ballot.candidate_id = 2
        elif tamper == 'ranking':
            preference = db.session.get(VotePreference, (ballot.id, 1))
            preference.rank = 4
        elif tamper == 'missing_preference':
            db.session.delete(db.session.get(VotePreference, (ballot.id, 3)))
        elif tamper == 'missing_evidence':
            db.session.delete(evidence)
        elif tamper == 'tag':
            evidence.tag = 'ff' * 32
        elif tamper == 'version':
            evidence.version = 999
        elif tamper == 'key_id':
            evidence.key_id = 'unknown'
        elif tamper == 'ballot_moved':
            ballot.election_id = 999
        elif tamper == 'evidence_moved':
            evidence.election_id = 999
        else:
            db.session.add(BallotIntegrity(vote_id='ff' * 32, election_id=1,
                candidate_set_digest=evidence.candidate_set_digest, version=evidence.version,
                key_id=evidence.key_id, payload=evidence.payload, tag=evidence.tag))
        db.session.commit()
        with pytest.raises(StoredBallotIntegrityError):
            load_verified_election_ballots(1)
        db.session.rollback()
