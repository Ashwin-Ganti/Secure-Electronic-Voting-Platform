"""SEC07/08 acceptance and SEC10 admission with real SQLCipher failures."""
from pathlib import Path

import pytest

from evp.extensions import db
from evp.services import audit
from tests.transport_helpers import dispose, seeded_secured_app
from tests.test_sec02_acceptance import (
    service_review,
    test_sec02_insert_failure_rolls_back_claim_and_allows_retry,
    test_sec02_participation_constraint_maps_to_duplicate_even_without_friendly_check,
    test_sec02_write_lock_contention_fails_safely_then_retry_succeeds,
    test_sec02_unrelated_operational_error_is_not_reported_as_busy,
)


@pytest.fixture(params=['plaintext', 'sqlcipher'])
def app(tmp_path, test_account_hashes, request):
    application = seeded_secured_app(tmp_path, test_account_hashes,
                                    encrypted=request.param == 'sqlcipher')
    yield application
    dispose(application)


def test_runtime_missing_encrypted_store_fails_closed_without_recreation(tmp_path,
                                                                       test_account_hashes,
                                                                       caplog):
    app = seeded_secured_app(tmp_path, test_account_hashes, encrypted=True)
    with app.app_context():
        path = db.engine.url.database
    dispose(app)
    source = Path(path)
    source.rename(source.with_suffix('.offline'))
    try:
        browser = app.test_client()
        # A legitimate session lookup forces a fresh encrypted connection.
        with browser.session_transaction() as session:
            session['user_id'] = 1
        response = browser.get('/voter/')
        assert response.status_code == 503
        assert response.headers['Cache-Control'] == 'no-store'
        assert str(source).encode() not in response.data
        assert not source.exists()
        with app.app_context():
            assert audit.security_failure('integrity.tally_blocked', 'verification_failed') is False
        evidence = caplog.text
        assert 'configuration_or_storage_unavailable' in evidence
        assert 'audit_write_failed' in evidence
        assert str(source) not in evidence
        # SEC10 admission still runs before database access during an outage.
        assert browser.post('/login', base_url='http://evp.test:5443',
                            data={'password': 'synthetic-secret'}).status_code == 403
    finally:
        dispose(app)
