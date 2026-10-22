"""SEC08 authentication primitives used by reviewed acceptance and stored verification.

A MAC authenticates server-issued data, not voter intent. Verification here does
not consume nonces or authorize storage: those require the acceptance transaction.
Never log payloads, tags, bindings or keys from this module.
"""
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass

from flask import current_app

VERSION = 2  # v1 authenticated only candidate IDs, not their displayed meaning.
MAX_PAYLOAD_BYTES = 65536
MAX_CANDIDATES = 1000
MAX_LIFETIME_SECONDS = 300
CLOCK_SKEW_SECONDS = 30
MAX_INTEGER = 2**63 - 1
HEX_256 = re.compile(r"[0-9a-f]{64}\Z")
KEY_ID = re.compile(r"[A-Za-z0-9_-]{1,32}\Z")
CONTEXT_FIELDS = {"version", "key_id", "election_id", "voter_id", "candidate_set_digest", "ranking"}
SUBMISSION_FIELDS = CONTEXT_FIELDS | {"session_binding", "nonce", "issued_at", "expires_at"}
STORAGE_FIELDS = CONTEXT_FIELDS | {"vote_id", "first_choice_id", "nonce_digest", "accepted_at"}
PURPOSES = {"submission": SUBMISSION_FIELDS, "storage": STORAGE_FIELDS}
SEPARATED_STORAGE_FIELDS = {
    "ballot_id", "election_id", "first_choice_id", "ranking", "candidate_set_digest",
}


class BallotIntegrityError(ValueError):
    """Untrusted or modified ballot data; safe generic message only."""

    def __init__(self):
        super().__init__("Ballot verification failed.")


class BallotIntegrityConfigurationError(RuntimeError):
    """Missing/malformed operational configuration, not a voter failure."""

    def __init__(self):
        super().__init__("Ballot integrity key configuration is unavailable or invalid.")


@dataclass(frozen=True)
class VerifiedSubmission:
    version: int
    key_id: str
    election_id: int
    voter_id: int
    candidate_set_digest: str
    ranking: tuple[int, ...]
    session_binding: str
    nonce: str
    issued_at: int
    expires_at: int


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise BallotIntegrityError()
        result[key] = value
    return result


def _reject_constant(value):
    raise BallotIntegrityError()


def _parse_json(value):
    try:
        return json.loads(value, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except (ValueError, TypeError, RecursionError):
        raise BallotIntegrityError() from None


def _keys():
    """Load explicit hex keys; no fallback to session/audit keys and no generation."""
    try:
        active_id = current_app.config.get("BALLOT_INTEGRITY_KEY_ID", "v1")
        active_hex = current_app.config.get("BALLOT_INTEGRITY_KEY")
        retired = current_app.config.get("BALLOT_INTEGRITY_VERIFICATION_KEYS") or {}
        if isinstance(retired, str):
            retired = _parse_json(retired)
        if not isinstance(retired, dict) or len(retired) > 8:
            raise ValueError()
        if not isinstance(active_id, str) or not KEY_ID.fullmatch(active_id):
            raise ValueError()
        if active_id in retired and retired[active_id] != active_hex:
            raise ValueError()
        configured = dict(retired)
        configured[active_id] = active_hex
        keys = {}
        for key_id, value in configured.items():
            if (not isinstance(key_id, str) or not KEY_ID.fullmatch(key_id)
                    or not isinstance(value, str) or not HEX_256.fullmatch(value)):
                raise ValueError()
            # Prevent accidental direct reuse of other configured secret strings.
            if value in (current_app.config.get("SECRET_KEY"), current_app.config.get("AUDIT_HMAC_KEY")):
                raise ValueError()
            keys[key_id] = bytes.fromhex(value)
        return active_id, keys
    except (ValueError, TypeError):
        raise BallotIntegrityConfigurationError() from None


def _integer(value, minimum=1):
    return type(value) is int and minimum <= value <= MAX_INTEGER


def _hex(value):
    return isinstance(value, str) and HEX_256.fullmatch(value) is not None


def _validate(data, purpose):
    if not isinstance(data, dict) or set(data) != PURPOSES[purpose]:
        raise BallotIntegrityError()
    if type(data["version"]) is not int or data["version"] != VERSION:
        raise BallotIntegrityError()
    if not isinstance(data["key_id"], str) or not KEY_ID.fullmatch(data["key_id"]):
        raise BallotIntegrityError()
    if not _integer(data["election_id"]) or not _integer(data["voter_id"]):
        raise BallotIntegrityError()
    if not _hex(data["candidate_set_digest"]):
        raise BallotIntegrityError()
    ranking = data["ranking"]
    if (not isinstance(ranking, list) or not 1 <= len(ranking) <= MAX_CANDIDATES
            or any(not _integer(candidate) for candidate in ranking)
            or len(set(ranking)) != len(ranking)):
        raise BallotIntegrityError()
    if purpose == "submission":
        if not _hex(data["nonce"]) or not _hex(data["session_binding"]):
            raise BallotIntegrityError()
        if (not _integer(data["issued_at"], 0) or not _integer(data["expires_at"], 0)
                or not 0 < data["expires_at"] - data["issued_at"] <= MAX_LIFETIME_SECONDS):
            raise BallotIntegrityError()
    elif (not _integer(data["vote_id"]) or not _integer(data["first_choice_id"])
          or data["first_choice_id"] != ranking[0] or not _hex(data["nonce_digest"])
          or not _integer(data["accepted_at"], 0)):
        raise BallotIntegrityError()


def _canonical(data):
    try:
        encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    except (TypeError, ValueError, RecursionError):
        raise BallotIntegrityError() from None
    if len(encoded.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise BallotIntegrityError()
    return encoded


def _tag(key, purpose, payload):
    label = f"evp-sec08:{purpose}:v{VERSION}".encode("ascii")
    subkey = hmac.digest(key, label + b":key", "sha256")
    return hmac.new(subkey, label + b"\x00" + payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _seal(fields, purpose):
    active_id, keys = _keys()
    if not isinstance(fields, dict) or "version" in fields or "key_id" in fields:
        raise BallotIntegrityError()
    data = {**fields, "version": VERSION, "key_id": active_id}
    _validate(data, purpose)
    payload = _canonical(data)
    return {"payload": payload, "tag": _tag(keys[active_id], purpose, payload)}


def _verify(payload, tag, purpose):
    # Bound input before parsing. All rejected input shares a safe error message.
    if not isinstance(payload, str) or len(payload) > MAX_PAYLOAD_BYTES or not _hex(tag):
        raise BallotIntegrityError()
    try:
        if len(payload.encode("utf-8")) > MAX_PAYLOAD_BYTES:
            raise BallotIntegrityError()
    except UnicodeError:
        raise BallotIntegrityError() from None
    data = _parse_json(payload)
    _validate(data, purpose)
    if _canonical(data) != payload:
        raise BallotIntegrityError()
    _, keys = _keys()
    key = keys.get(data["key_id"])
    if key is None or not hmac.compare_digest(tag, _tag(key, purpose, payload)):
        raise BallotIntegrityError()
    return data


def new_nonce():
    """A 256-bit random value; acceptance must track consumption server-side."""
    return secrets.token_hex(32)


def candidate_set_digest(election_id, candidates):
    """v2 binds IDs, election membership, names, descriptions and display order.

    Input collection order is irrelevant; the explicit display_order values are
    authenticated. Bare ID lists are rejected to prevent accidental v1 fallback.
    """
    fields = {"id", "election_id", "name", "description", "display_order"}
    if (not _integer(election_id) or not isinstance(candidates, (list, tuple))
            or not 1 <= len(candidates) <= MAX_CANDIDATES):
        raise BallotIntegrityError()
    for candidate in candidates:
        if (not isinstance(candidate, dict) or set(candidate) != fields
                or not _integer(candidate["id"]) or type(candidate["election_id"]) is not int
                or candidate["election_id"] != election_id
                or not isinstance(candidate["name"], str) or not candidate["name"]
                or not isinstance(candidate["description"], str)
                or type(candidate["display_order"]) is not int
                or not -MAX_INTEGER <= candidate["display_order"] <= MAX_INTEGER):
            raise BallotIntegrityError()
        try:
            candidate["name"].encode("utf-8")
            candidate["description"].encode("utf-8")
        except UnicodeError:
            raise BallotIntegrityError() from None
    if len({candidate["id"] for candidate in candidates}) != len(candidates):
        raise BallotIntegrityError()
    data = {"version": VERSION, "election_id": election_id,
            "candidates": sorted(candidates, key=lambda candidate: candidate["id"])}
    # Metadata is hashed, not embedded in the envelope. Stream canonical JSON so
    # 1,000 candidates/long descriptions need not fit the 64-KiB envelope limit.
    digest = hashlib.sha256(b"evp-sec08:candidate-set:v2\x00")
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    for chunk in encoder.iterencode(data):
        digest.update(chunk.encode("utf-8"))
    return digest.hexdigest()


def seal_submission(fields):
    """Authenticate validated server review fields; never take fields on trust."""
    return _seal(fields, "submission")


def verify_submission(payload, tag, *, election_id, voter_id, session_binding,
                      candidate_digest, now=None):
    data = _verify(payload, tag, "submission")
    current_time = int(time.time()) if now is None else now
    if (not _integer(current_time, 0) or not _integer(election_id) or not _integer(voter_id)
            or not _hex(session_binding) or not _hex(candidate_digest)
            or data["election_id"] != election_id or data["voter_id"] != voter_id
            or not hmac.compare_digest(data["session_binding"], session_binding)
            or not hmac.compare_digest(data["candidate_set_digest"], candidate_digest)
            or data["issued_at"] > current_time + CLOCK_SKEW_SECONDS
            or current_time >= data["expires_at"]):
        raise BallotIntegrityError()
    return VerifiedSubmission(**{**data, "ranking": tuple(data["ranking"])})


def seal_storage(fields):
    """Authenticate reconstructed accepted-record fields with a separate purpose."""
    return _seal(fields, "storage")


def verify_storage(payload, tag, *, expected_fields):
    """Compare authenticated content with independently reconstructed DB values.

    Do not pass the stored payload itself as expected_fields. The tally gate
    must reconstruct these fields from the actual Vote/Preference rows.
    """
    if not isinstance(expected_fields, dict):
        raise BallotIntegrityError()
    data = _verify(payload, tag, "storage")
    expected = {**expected_fields, "version": data["version"], "key_id": data["key_id"]}
    if "version" in expected_fields or "key_id" in expected_fields:
        raise BallotIntegrityError()
    _validate(expected, "storage")
    if not hmac.compare_digest(_canonical(expected), payload):
        raise BallotIntegrityError()
    return tuple(data["ranking"])


def _separated_storage_data(fields, version, key_id):
    """SEC-06 exact allowlist: stored authentication must contain no voter context."""
    if (not isinstance(fields, dict) or set(fields) != SEPARATED_STORAGE_FIELDS
            or type(version) is not int or version != VERSION
            or not isinstance(key_id, str) or not KEY_ID.fullmatch(key_id)
            or not _hex(fields['ballot_id']) or not _integer(fields['election_id'])
            or not _integer(fields['first_choice_id']) or not _hex(fields['candidate_set_digest'])):
        raise BallotIntegrityError()
    ranking = fields['ranking']
    if (not isinstance(ranking, list) or not 1 <= len(ranking) <= MAX_CANDIDATES
            or any(not _integer(candidate) for candidate in ranking)
            or len(set(ranking)) != len(ranking) or ranking[0] != fields['first_choice_id']):
        raise BallotIntegrityError()
    return {**fields, 'version': version, 'key_id': key_id}


def seal_identity_separated_storage(fields):
    """SEC-06 reuse SEC08 keys/MAC with a distinct purpose and no stored payload."""
    key_id, keys = _keys()
    data = _separated_storage_data(fields, VERSION, key_id)
    return {'version': VERSION, 'key_id': key_id,
            'tag': _tag(keys[key_id], 'identity-separated-storage', _canonical(data))}


def verify_identity_separated_storage(fields, *, version, key_id, tag):
    """Authenticate reconstructed ballot rows, never an identity-bearing envelope."""
    data = _separated_storage_data(fields, version, key_id)
    if not _hex(tag):
        raise BallotIntegrityError()
    _, keys = _keys()
    key = keys.get(key_id)
    if key is None or not hmac.compare_digest(
            _tag(key, 'identity-separated-storage', _canonical(data)), tag):
        raise BallotIntegrityError()
    return tuple(fields['ranking'])
