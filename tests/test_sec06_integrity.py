"""SEC-06 identity-free storage authentication and verification boundaries."""
import pytest

from evp.extensions import db
from evp.models import Ballot, BallotEvidence, BallotPreference, Candidate
from evp.services import ballot_integrity as integrity
from evp.services.ballot_submission import accept_identity_separated_ballot
from evp.services.ballot_verification import StoredBallotIntegrityError, load_verified_identity_separated_ballots
from tests.test_sec06_acceptance import prepare, voter_id


def fields():
    return dict(ballot_id='ab' * 32, election_id=1, first_choice_id=1,
                ranking=[1, 2, 3], candidate_set_digest='cd' * 32)


def test_separated_mac_returns_metadata_without_a_persistent_payload(app):
    with app.app_context():
        data = fields()
        proof = integrity.seal_identity_separated_storage(data)
        assert set(proof) == {'version', 'key_id', 'tag'}
        assert integrity.verify_identity_separated_storage(data, **proof) == (1, 2, 3)
        # Same fields signed under the legacy SEC08 storage purpose cannot pass.
        canonical = integrity._canonical({**data, 'version': proof['version'], 'key_id': proof['key_id']})
        _, keys = integrity._keys()
        wrong = {**proof, 'tag': integrity._tag(keys[proof['key_id']], 'storage', canonical)}
        with pytest.raises(integrity.BallotIntegrityError):
            integrity.verify_identity_separated_storage(data, **wrong)


@pytest.mark.parametrize('extra', ['voter_id', 'user_id', 'nonce_digest', 'session_binding',
                                  'accepted_at', 'participation_id', 'authorization_id', 'payload'])
def test_stored_authentication_rejects_identity_or_authorization_fields(app, extra):
    with app.app_context(), pytest.raises(integrity.BallotIntegrityError):
        integrity.seal_identity_separated_storage({**fields(), extra: 'must never persist'})


@pytest.mark.parametrize('field,value', [
    ('ballot_id', 'ee' * 32), ('election_id', 2), ('first_choice_id', 2),
    ('ranking', [1, 3, 2]), ('candidate_set_digest', 'ff' * 32),
])
def test_stored_authentication_binds_actual_content_and_independent_id(app, field, value):
    with app.app_context():
        original = fields()
        proof = integrity.seal_identity_separated_storage(original)
        with pytest.raises(integrity.BallotIntegrityError):
            integrity.verify_identity_separated_storage({**original, field: value}, **proof)


def test_separated_storage_preserves_existing_key_rotation_rules(app):
    with app.app_context():
        data = fields()
        proof = integrity.seal_identity_separated_storage(data)
        old_key, old_id = app.config['BALLOT_INTEGRITY_KEY'], app.config['BALLOT_INTEGRITY_KEY_ID']
        app.config.update(BALLOT_INTEGRITY_KEY='22' * 32, BALLOT_INTEGRITY_KEY_ID='new',
                          BALLOT_INTEGRITY_VERIFICATION_KEYS={old_id: old_key})
        assert integrity.verify_identity_separated_storage(data, **proof) == (1, 2, 3)
        assert integrity.seal_identity_separated_storage(data)['key_id'] == 'new'
        app.config['BALLOT_INTEGRITY_VERIFICATION_KEYS'] = None
        with pytest.raises(integrity.BallotIntegrityError):
            integrity.verify_identity_separated_storage(data, **proof)


@pytest.mark.parametrize('tamper', ['candidate_text', 'first_choice', 'ranking', 'missing_preference',
                                  'missing_evidence', 'tag', 'version', 'key_id', 'ballot_moved',
                                  'evidence_moved', 'orphan_evidence'])
def test_verifier_rejects_changed_or_orphan_ballot_domain_rows(app, tamper):
    with app.app_context():
        accept_identity_separated_ballot(**prepare(voter_id()))
        ballot = db.session.scalar(db.select(Ballot))
        evidence = db.session.get(BallotEvidence, ballot.id)
        if tamper == 'candidate_text':
            db.session.get(Candidate, 1).name = 'Tampered candidate display'
        elif tamper == 'first_choice':
            ballot.candidate_id = 2
        elif tamper == 'ranking':
            preference = db.session.get(BallotPreference, (ballot.id, 1))
            preference.rank = 4
        elif tamper == 'missing_preference':
            db.session.delete(db.session.get(BallotPreference, (ballot.id, 3)))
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
            db.session.add(BallotEvidence(ballot_id='ff' * 32, election_id=1,
                candidate_set_digest=evidence.candidate_set_digest, version=evidence.version,
                key_id=evidence.key_id, tag=evidence.tag))
        db.session.commit()
        with pytest.raises(StoredBallotIntegrityError):
            load_verified_identity_separated_ballots(1)
        db.session.rollback()
