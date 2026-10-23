"""Secret-free incident records for server logs, including pre-Flask rejection.

No request objects, exception messages, identities, IPs, URLs or ballot fields.
These records complement SEC12; server logs themselves are not HMAC protected.
"""
from datetime import datetime, timezone
import json
import logging

LOGGER = logging.getLogger('evp.security.events')
REASONS = {
    'voting.authorisation_rejected': {'invalid_or_expired_authorisation'},
    'integrity.submission_rejected': {'verification_failed', 'election_integrity_failed', 'request_too_large'},
    'integrity.tally_blocked': {'verification_failed'},
    'integrity.stored_ballot_failed': {'verification_failed'},
    'integrity.verification_unavailable': {'configuration_or_storage_unavailable'},
    'integrity.submission_conflict': {'submission_conflict'},
    'security.csrf_rejected': {'invalid_csrf'},
    'application.error': {'unhandled_error'},
    'transport.request_rejected': {'invalid_host', 'plaintext_write', 'invalid_scheme',
                                   'secured_configuration_changed'},
    'audit.chain_verification_failed': {'chain_verification_failed'},
    'audit.persistence_failed': {'audit_write_failed'},
}


def validate(action, reason, status, election_id=None):
    if (action not in REASONS or reason not in REASONS[action]
            or type(status) is not int or not 400 <= status <= 599
            or election_id is not None and (type(election_id) is not int or election_id < 1)):
        raise ValueError('Invalid security event fields.')


def emit(action, reason, status, election_id=None):
    validate(action, reason, status, election_id)
    event = dict(detected_at=datetime.now(timezone.utc).isoformat(timespec='microseconds'),
                 action=action, reason=reason, status=status)
    if election_id is not None:
        event['election_id'] = election_id
    LOGGER.warning(json.dumps(event, sort_keys=True))
