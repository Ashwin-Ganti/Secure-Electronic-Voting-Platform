"""SEC08 v2: candidate meaning must not change behind an authenticated ballot ID."""
import copy
import hashlib
import hmac
import json

import pytest

from evp.extensions import db
from evp.models import BallotEvidence, BallotReview, Candidate, Election, Ballot, BallotIntegrity, Vote, User
from evp.services import ballot_integrity as integrity
from tests.ballot_helpers import current_candidate_digest, post_ballot, review_fields
from tests.test_ballot_integrity import snapshot

URL = '/voter/elections/1'
RANKS = {'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}


def change_metadata(kind):
    sql = {
        'name': "UPDATE candidate SET name='Different candidate' WHERE id=1",
        'swapped_names': "UPDATE candidate SET name=CASE id WHEN 1 THEN 'Blair Example' ELSE 'Alex Example' END WHERE id IN (1,2)",
        'description': "UPDATE candidate SET description='Different platform' WHERE id=1",
        'order': 'UPDATE candidate SET display_order=display_order+7 WHERE id=1',
        'membership': 'UPDATE candidate SET election_id=999 WHERE id=1',
    }[kind]
    db.session.execute(db.text(sql))
    db.session.commit()


@pytest.mark.parametrize('kind', ['name', 'swapped_names', 'description', 'order', 'membership'])
def test_metadata_change_after_review_rejects_confirmation(app, client, login, kind):
    login()
    envelope = review_fields(client.post(URL, data=RANKS))
    with app.app_context():
        change_metadata(kind)
    response = client.post(URL + '/confirm', data=envelope)
    assert response.status_code == 400
    with app.app_context():
        assert db.session.scalar(db.select(Ballot)) is None
        assert db.session.scalar(db.select(BallotEvidence)) is None
        assert not db.session.scalar(db.select(BallotReview)).consumed


@pytest.mark.parametrize('kind', ['name', 'swapped_names', 'description', 'order', 'membership'])
@pytest.mark.parametrize('status', ['open', 'closed'])
def test_metadata_change_after_acceptance_blocks_all_results(app, client, login, kind, status):
    login()
    assert post_ballot(client, URL, data=RANKS).status_code == 302
    with app.app_context():
        db.session.get(Election, 1).status = status
        db.session.commit()
        change_metadata(kind)
    login('demo-admin', 'TEST-ONLY-long-admin-pass')
    response = client.get('/admin/elections/1/results')
    assert response.status_code == 409
    assert b'ballot verification failed' in response.data
    for text in (b'Total votes recorded', b'First-choice counts', b'Round 1', b'Winner:', b'Different candidate'):
        assert text not in response.data


@pytest.mark.parametrize('field,value', [('name', 'Other'), ('description', 'Other platform'),
    ('display_order', 99), ('election_id', 10), ('id', 777)])
def test_digest_binds_every_candidate_field(field, value):
    candidates = snapshot(9, [31, 7, 44])
    digest = integrity.candidate_set_digest(9, candidates)
    altered = copy.deepcopy(candidates)
    altered[0][field] = value
    if field == 'election_id':
        with pytest.raises(integrity.BallotIntegrityError):
            integrity.candidate_set_digest(9, altered)
    else:
        assert integrity.candidate_set_digest(9, altered) != digest


def test_large_unicode_metadata_hashes_without_expanding_envelope():
    candidates = snapshot(9, list(range(1, 1001)))
    candidates[0]['name'] = 'Zoë 候選人'
    candidates[0]['description'] = '候選人 platform ' * 10000
    digest = integrity.candidate_set_digest(9, candidates)
    assert len(digest) == 64
    assert integrity.candidate_set_digest(9, candidates[::-1]) == digest
    changed = copy.deepcopy(candidates)
    changed[0]['description'] += '!'
    assert integrity.candidate_set_digest(9, changed) != digest


@pytest.mark.parametrize('bad', [[1, 2, 3], [{'id': 1}], []])
def test_no_bare_id_or_incomplete_snapshot_fallback(bad):
    with pytest.raises(integrity.BallotIntegrityError):
        integrity.candidate_set_digest(9, bad)


@pytest.mark.parametrize('field,value', [('name', None), ('description', None),
    ('display_order', True), ('display_order', 1.5), ('election_id', True),
    ('id', True), ('name', '\ud800')])
def test_corrupt_metadata_is_rejected(field, value):
    candidates = snapshot(9, [1, 2])
    candidates[0][field] = value
    with pytest.raises(integrity.BallotIntegrityError):
        integrity.candidate_set_digest(9, candidates)


def historical_v1(payload, purpose):
    """Build a genuine old-format MAC; unsupported v1 must not be re-certified."""
    data = json.loads(payload)
    data['version'] = 1
    legacy = {'election_id': data['election_id'], 'candidate_ids': sorted(data['ranking'])}
    canonical = json.dumps(legacy, sort_keys=True, separators=(',', ':')).encode()
    data['candidate_set_digest'] = hashlib.sha256(b'evp-sec08:candidate-set:v1\0' + canonical).hexdigest()
    payload = json.dumps(data, sort_keys=True, separators=(',', ':'))
    label = f'evp-sec08:{purpose}:v1'.encode()
    subkey = hmac.digest(bytes.fromhex('11' * 32), label + b':key', 'sha256')
    tag = hmac.new(subkey, label + b'\0' + payload.encode(), hashlib.sha256).hexdigest()
    return {'payload': payload, 'tag': tag}, data


def test_genuine_v1_review_rejected(app, client, login):
    login()
    envelope = review_fields(client.post(URL, data=RANKS))
    old, _ = historical_v1(envelope['payload'], 'submission')
    assert client.post(URL + '/confirm', data=old).status_code == 400
    with app.app_context():
        assert db.session.scalar(db.select(Ballot)) is None


def test_v1_evidence_blocks_tally_and_new_submissions_without_rewriting_data(app, client, login, grant_eligibility):
    login()
    from tests.ballot_helpers import cast_vote
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        cast_vote(voter, db.session.get(Election, 1), [1, 2, 3])
        evidence = db.session.scalar(db.select(BallotIntegrity))
        old, data = historical_v1(evidence.payload, 'storage')
        evidence.version = 1
        evidence.candidate_set_digest = data['candidate_set_digest']
        evidence.payload, evidence.tag = old['payload'], old['tag']
        db.session.commit()
    grant_eligibility('demo-voter2')
    login('demo-voter2', 'TEST-ONLY-long-voter2-pass')
    response = client.post(URL, data=RANKS)
    assert response.status_code == 409
    assert b'temporarily unavailable' in response.data
    login('demo-admin', 'TEST-ONLY-long-admin-pass')
    response = client.get('/admin/elections/1/results')
    assert response.status_code == 409
    assert b'Total votes recorded' not in response.data
    with app.app_context():
        evidence = db.session.scalar(db.select(BallotIntegrity))
        assert evidence.payload == old['payload'] and evidence.tag == old['tag']
        assert evidence.version == 1
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1


def test_review_render_uses_prepared_snapshot_even_if_metadata_changes_after_commit(app, client, login, monkeypatch):
    from evp.services.ballot_submission import prepare_identity_separated_ballot as prepare_ballot
    login()

    def change_after_preparation(*args, **kwargs):
        prepared = prepare_ballot(*args, **kwargs)
        change_metadata('name')
        return prepared

    monkeypatch.setattr('evp.voter.routes.prepare_ballot', change_after_preparation)
    response = client.post(URL, data=RANKS)
    assert b'<li>Alex Example</li>' in response.data
    assert b'Different candidate' not in response.data
    assert client.post(URL + '/confirm', data=review_fields(response)).status_code == 400


def test_unchanged_metadata_remains_verifiable_across_reads(app, client, login):
    login()
    post_ballot(client, URL, data=RANKS)
    with app.app_context():
        digest = current_candidate_digest(1)
        evidence = db.session.scalar(db.select(BallotEvidence))
        assert evidence.version == 2 and evidence.candidate_set_digest == digest
    login('demo-admin', 'TEST-ONLY-long-admin-pass')
    for _ in range(2):
        assert client.get('/admin/elections/1/results').status_code == 200


def test_result_render_uses_verified_labels_without_post_commit_orm_reads(app, client, login, monkeypatch):
    from evp.services import audit
    login()
    post_ballot(client, URL, data=RANKS)
    login('demo-admin', 'TEST-ONLY-long-admin-pass')
    record = audit.record

    def change_after_verified_commit(action, *args, **kwargs):
        result = record(action, *args, **kwargs)
        if action == 'election.results_view':
            change_metadata('name')
        return result

    monkeypatch.setattr(audit, 'record', change_after_verified_commit)
    response = client.get('/admin/elections/1/results')
    assert response.status_code == 200
    assert b'Alex Example' in response.data
    assert b'Different candidate' not in response.data
    # The next read must detect the now-changed database rather than reuse results.
    assert client.get('/admin/elections/1/results').status_code == 409
