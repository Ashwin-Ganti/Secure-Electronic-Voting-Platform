"""SEC08 increment 1: authentication primitives, not acceptance/tally integration."""
import hashlib
import hmac
import json
from dataclasses import FrozenInstanceError

import pytest
from flask import Flask

from evp import create_app
from evp.services import ballot_integrity as integrity

KEY = '11' * 32  # Public test-only key, never use outside tests.
OTHER_KEY = '22' * 32
NOW = 2_000_000_000


def snapshot(election_id, ids):
    return [dict(id=candidate, election_id=election_id, name=f'Candidate {candidate}',
                 description='Test description', display_order=candidate) for candidate in ids]


@pytest.fixture
def configured():
    app = Flask(__name__)
    app.config.update(SECRET_KEY='test-session-only', AUDIT_HMAC_KEY='test-audit-only',
                      BALLOT_INTEGRITY_KEY=KEY, BALLOT_INTEGRITY_KEY_ID='v1',
                      BALLOT_INTEGRITY_VERIFICATION_KEYS=None)
    with app.app_context():
        yield app


@pytest.fixture
def fields():
    return dict(election_id=9, voter_id=12,
                candidate_set_digest=integrity.candidate_set_digest(9, snapshot(9, [31, 7, 44])),
                ranking=[31, 7, 44], session_binding='ab' * 32, nonce='cd' * 32,
                issued_at=NOW, expires_at=NOW + 300)


def verify(envelope, fields, **changes):
    context = dict(election_id=fields['election_id'], voter_id=fields['voter_id'],
                   session_binding=fields['session_binding'],
                   candidate_digest=fields['candidate_set_digest'], now=NOW)
    context.update(changes)
    return integrity.verify_submission(**envelope, **context)


def storage_fields(fields):
    return {key: fields[key] for key in ('election_id', 'voter_id', 'candidate_set_digest', 'ranking')} | dict(
        vote_id=57, first_choice_id=fields['ranking'][0], nonce_digest='ef' * 32, accepted_at=NOW)


def test_unmodified_roundtrip_and_immutable_result(configured, fields):
    envelope = integrity.seal_submission(fields)
    result = verify(envelope, fields)
    assert result.ranking == (31, 7, 44)
    assert result.election_id == 9
    with pytest.raises(FrozenInstanceError):
        result.voter_id = 99
    fields['ranking'].reverse()
    assert result.ranking == (31, 7, 44)


def test_canonical_order_and_independent_mac_calculation(configured, fields):
    envelope = integrity.seal_submission(fields)
    assert integrity.seal_submission(dict(reversed(list(fields.items())))) == envelope
    label = b'evp-sec08:submission:v2'
    subkey = hmac.digest(bytes.fromhex(KEY), label + b':key', 'sha256')
    expected = hmac.new(subkey, label + b'\0' + envelope['payload'].encode(), hashlib.sha256).hexdigest()
    assert envelope['tag'] == expected
    assert ': ' not in envelope['payload']


@pytest.mark.parametrize('field,value', [
    ('version', 3), ('key_id', 'other'), ('election_id', 10), ('voter_id', 13),
    ('candidate_set_digest', 'ff' * 32), ('ranking', [7, 31, 44]),
    ('session_binding', 'ac' * 32), ('nonce', 'ce' * 32),
    ('issued_at', NOW + 1), ('expires_at', NOW + 299),
])
def test_mutation_of_every_authenticated_submission_field_fails(configured, fields, field, value):
    envelope = integrity.seal_submission(fields)
    data = json.loads(envelope['payload'])
    data[field] = value
    envelope['payload'] = json.dumps(data, sort_keys=True, separators=(',', ':'))
    with pytest.raises(integrity.BallotIntegrityError, match='^Ballot verification failed.$'):
        verify(envelope, fields)


@pytest.mark.parametrize('context', [
    {'election_id': 10}, {'voter_id': 13}, {'session_binding': 'ac' * 32},
    {'candidate_digest': 'ff' * 32}, {'election_id': True},
])
def test_valid_token_cannot_cross_context(configured, fields, context):
    with pytest.raises(integrity.BallotIntegrityError):
        verify(integrity.seal_submission(fields), fields, **context)


@pytest.mark.parametrize('offset,accepted', [(-30, True), (-31, False), (299, True), (300, False)])
def test_time_boundaries(configured, fields, offset, accepted):
    envelope = integrity.seal_submission(fields)
    if accepted:
        assert verify(envelope, fields, now=NOW + offset).ranking
    else:
        with pytest.raises(integrity.BallotIntegrityError):
            verify(envelope, fields, now=NOW + offset)


@pytest.mark.parametrize('payload', [
    '{}', '[]', 'null', 'not json', '{"ranking":[NaN]}',
    '{"election_id":9,"election_id":10}', '[' * 1100 + ']' * 1100,
    'x' * 65537, '\ud800',
])
def test_malformed_payloads_fail_safely(configured, fields, payload):
    with pytest.raises(integrity.BallotIntegrityError):
        verify({'payload': payload, 'tag': '00' * 32}, fields)


def test_noncanonical_and_duplicate_key_encodings_rejected(configured, fields):
    envelope = integrity.seal_submission(fields)
    for payload in (' ' + envelope['payload'], envelope['payload'].replace('{', '{"version":1,', 1)):
        with pytest.raises(integrity.BallotIntegrityError):
            verify({**envelope, 'payload': payload}, fields)


@pytest.mark.parametrize('tag', ['', 'a', 'zz' * 32, 'AA' * 32, '00' * 32, None])
def test_bad_tags_rejected(configured, fields, tag):
    envelope = integrity.seal_submission(fields)
    with pytest.raises(integrity.BallotIntegrityError):
        verify({**envelope, 'tag': tag}, fields)


@pytest.mark.parametrize('change', [
    {'ranking': [31, 31, 44]}, {'ranking': []}, {'ranking': [True, 7, 44]},
    {'ranking': [31.0, 7, 44]}, {'ranking': [31, -7, 44]},
    {'ranking': list(range(1, 1002))}, {'extra': 1}, {'election_id': True},
    {'voter_id': 0}, {'nonce': 'short'}, {'version': 1}, {'key_id': 'client-selected'},
    {'issued_at': 1.0}, {'expires_at': NOW}, {'expires_at': NOW + 301},
])
def test_signer_rejects_invalid_schema(configured, fields, change):
    with pytest.raises(integrity.BallotIntegrityError):
        integrity.seal_submission({**fields, **change})


@pytest.mark.parametrize('count', [1, 2, 7, 1000])
def test_dynamic_candidate_rankings(configured, fields, count):
    fields['ranking'] = list(range(count, 0, -1))
    fields['candidate_set_digest'] = integrity.candidate_set_digest(9, snapshot(9, fields['ranking']))
    assert verify(integrity.seal_submission(fields), fields).ranking == tuple(fields['ranking'])


def test_candidate_digest_binds_membership_independent_of_input_order():
    digest = integrity.candidate_set_digest(9, snapshot(9, [31, 7, 44]))
    assert digest == integrity.candidate_set_digest(9, snapshot(9, [44, 31, 7]))
    assert digest != integrity.candidate_set_digest(10, snapshot(10, [31, 7, 44]))
    assert digest != integrity.candidate_set_digest(9, snapshot(9, [31, 7, 45]))
    with pytest.raises(integrity.BallotIntegrityError):
        integrity.candidate_set_digest(9, snapshot(9, [31, 31]))


def test_new_nonces_are_random_hex():
    values = {integrity.new_nonce() for _ in range(10)}
    assert len(values) == 10
    assert all(len(bytes.fromhex(value)) == 32 for value in values)


@pytest.mark.parametrize('key', [None, '', 'short', 'zz' * 32, 'AA' * 32, b'x' * 32])
def test_missing_or_invalid_key_has_safe_operational_error(configured, fields, key):
    configured.config['BALLOT_INTEGRITY_KEY'] = key
    with pytest.raises(integrity.BallotIntegrityConfigurationError) as error:
        integrity.seal_submission(fields)
    assert str(error.value) == 'Ballot integrity key configuration is unavailable or invalid.'


@pytest.mark.parametrize('settings', [
    {'BALLOT_INTEGRITY_KEY_ID': '../invalid'},
    {'BALLOT_INTEGRITY_VERIFICATION_KEYS': 'not JSON'},
    {'BALLOT_INTEGRITY_VERIFICATION_KEYS': '[]'},
    {'BALLOT_INTEGRITY_VERIFICATION_KEYS': '{"old":"a","old":"b"}'},
    {'BALLOT_INTEGRITY_VERIFICATION_KEYS': {'v1': OTHER_KEY}},
    {'BALLOT_INTEGRITY_VERIFICATION_KEYS': {str(i): KEY for i in range(9)}},
    {'AUDIT_HMAC_KEY': KEY}, {'SECRET_KEY': KEY},
])
def test_bad_key_configuration_rejected(configured, fields, settings):
    configured.config.update(settings)
    with pytest.raises(integrity.BallotIntegrityConfigurationError):
        integrity.seal_submission(fields)


def test_wrong_key_and_rotation(configured, fields):
    old = integrity.seal_submission(fields)
    configured.config.update(BALLOT_INTEGRITY_KEY=OTHER_KEY, BALLOT_INTEGRITY_KEY_ID='v2')
    with pytest.raises(integrity.BallotIntegrityError):
        verify(old, fields)
    configured.config['BALLOT_INTEGRITY_VERIFICATION_KEYS'] = json.dumps({'v1': KEY})
    assert verify(old, fields).key_id == 'v1'
    fresh = integrity.seal_submission(fields)
    assert verify(fresh, fields).key_id == 'v2'
    configured.config['BALLOT_INTEGRITY_VERIFICATION_KEYS'] = None
    with pytest.raises(integrity.BallotIntegrityError):
        verify(old, fields)
    # Same key ID with a different secret cannot verify the old tag either.
    configured.config['BALLOT_INTEGRITY_KEY_ID'] = 'v1'
    with pytest.raises(integrity.BallotIntegrityError):
        verify(old, fields)


def test_storage_roundtrip_requires_independent_expected_fields(configured, fields):
    expected = storage_fields(fields)
    envelope = integrity.seal_storage(expected)
    assert integrity.verify_storage(**envelope, expected_fields=expected) == (31, 7, 44)
    assert integrity.verify_storage(**envelope, expected_fields=dict(reversed(list(expected.items()))))
    with pytest.raises(integrity.BallotIntegrityError):
        integrity.verify_storage(**envelope, expected_fields=None)


@pytest.mark.parametrize('field,value', [
    ('election_id', 10), ('voter_id', 13), ('vote_id', 58), ('first_choice_id', 7),
    ('ranking', [7, 31, 44]), ('candidate_set_digest', 'ff' * 32),
    ('nonce_digest', 'ed' * 32), ('accepted_at', NOW + 1),
])
def test_changed_storage_rows_fail(configured, fields, field, value):
    expected = storage_fields(fields)
    envelope = integrity.seal_storage(expected)
    with pytest.raises(integrity.BallotIntegrityError):
        integrity.verify_storage(**envelope, expected_fields={**expected, field: value})


def test_submission_cannot_be_reused_as_storage_evidence(configured, fields):
    submission = integrity.seal_submission(fields)
    stored_fields = storage_fields(fields)
    stored = integrity.seal_storage(stored_fields)
    with pytest.raises(integrity.BallotIntegrityError):
        integrity.verify_storage(**submission, expected_fields=stored_fields)
    with pytest.raises(integrity.BallotIntegrityError):
        verify(stored, fields)
    # Same message/key yields different MACs under the two purpose domains.
    assert integrity._tag(bytes.fromhex(KEY), 'submission', stored['payload']) != stored['tag']


def test_mac_comparison_uses_constant_time_primitive(configured, fields, monkeypatch):
    envelope = integrity.seal_submission(fields)
    original = hmac.compare_digest
    compared = []

    def comparison(left, right):
        compared.append((left, right))
        return original(left, right)

    monkeypatch.setattr(integrity.hmac, 'compare_digest', comparison)
    verify(envelope, fields)
    assert any(left == envelope['tag'] for left, _ in compared)


def test_existing_app_remains_usable_without_ballot_key():
    app = create_app({'TESTING': True, 'SECRET_KEY': 'test-session-only',
                      'SQLALCHEMY_DATABASE_URI': 'sqlite://', 'BALLOT_INTEGRITY_KEY': None})
    assert app is not None
    with app.app_context(), pytest.raises(integrity.BallotIntegrityConfigurationError):
        integrity._keys()


@pytest.mark.parametrize('size', [65535, 65536, 65537])
def test_exact_payload_byte_boundary_before_json_parsing(configured, fields, monkeypatch, size):
    parsed = []
    def parse(value):
        parsed.append(True)
        raise integrity.BallotIntegrityError()
    monkeypatch.setattr(integrity, '_parse_json', parse)
    with pytest.raises(integrity.BallotIntegrityError):
        verify({'payload': 'x' * size, 'tag': '00' * 32}, fields)
    # Exact-size malformed data reaches schema parsing; one byte over never does.
    assert bool(parsed) == (size <= 65536)


def test_multibyte_limit_is_bytes_not_character_count(configured, fields, monkeypatch):
    def must_not_parse(value):
        raise AssertionError('Oversized UTF-8 content reached parsing')
    monkeypatch.setattr(integrity, '_parse_json', must_not_parse)
    payload = '\u20ac' * 21846  # 21,846 characters but 65,538 UTF-8 bytes.
    assert len(payload) < integrity.MAX_PAYLOAD_BYTES
    with pytest.raises(integrity.BallotIntegrityError):
        verify({'payload': payload, 'tag': '00' * 32}, fields)
