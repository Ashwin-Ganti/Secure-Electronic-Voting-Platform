"""Opt-in SEC11 acceptance through real gateway/upstream TLS and encrypted stores."""

import os
import sqlite3
import subprocess

import pytest

from tests.test_gateway_tls import isolated_deployment
from tests.test_transport_live_workflows import test_full_protected_workflow_over_verified_tls as protected_workflow

pytestmark = pytest.mark.skipif(os.environ.get('SEC11_DOCKER_TESTS') != '1',
                                reason='Set SEC11_DOCKER_TESTS=1 for isolated encrypted TLS workflows.')


@pytest.fixture(scope='module')
def encrypted_deployment(tmp_path_factory, test_account_hashes):
    yield from isolated_deployment(tmp_path_factory, test_account_hashes, encrypted=True)


def test_protected_workflow_and_restart_on_encrypted_pair(encrypted_deployment):
    protected_workflow(encrypted_deployment)
    for name in ('application.sqlite', 'registry.sqlite'):
        path = encrypted_deployment.instance / name
        assert b'demo-voter1' not in path.read_bytes()
        assert b'DEMO-ELECTOR-001' not in path.read_bytes()
        with sqlite3.connect(path) as plain:
            with pytest.raises(sqlite3.DatabaseError):
                plain.execute('SELECT name FROM sqlite_master').fetchall()


def test_wrong_mounted_key_fails_without_replacing_data(encrypted_deployment):
    deployment = encrypted_deployment
    paths = [deployment.instance / name for name in ('application.sqlite', 'registry.sqlite')]
    before = [p.read_bytes() for p in paths]
    wrong = deployment.instance.parent / 'wrong-test-only.key'
    wrong.write_text('77' * 32)
    environment = dict(deployment.env, SEC11_APPLICATION_KEY_FILE=str(wrong))
    result = subprocess.run([*deployment.command, 'run', '--rm', '--no-deps', 'app',
        'python', '-m', 'flask', '--app', 'evp', 'verify-ballots'], env=environment,
        capture_output=True, text=True, timeout=60)
    assert result.returncode != 0
    assert 'no plaintext fallback' in result.stdout + result.stderr
    assert before == [p.read_bytes() for p in paths]
    for secret in ('55' * 32, '66' * 32, '77' * 32):
        assert secret not in result.stdout + result.stderr


def test_missing_key_mount_never_created(encrypted_deployment):
    deployment = encrypted_deployment
    missing = deployment.instance.parent / 'missing-storage-key' / 'application.key'
    environment = dict(deployment.env, SEC11_APPLICATION_KEY_FILE=str(missing))
    result = subprocess.run([*deployment.command, 'run', '--rm', '--no-deps', 'app'],
                            env=environment, capture_output=True, text=True, timeout=60)
    assert result.returncode != 0
    assert 'does not exist' in result.stderr.lower()
    assert not missing.exists() and not missing.parent.exists()
