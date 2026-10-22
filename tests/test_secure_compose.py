"""Inspect effective Compose settings without starting services or reading .env."""
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope='module')
def configuration():
    if shutil.which('docker') is None:
        pytest.skip('Docker Compose CLI is required for configuration checks.')
    probe = subprocess.run(['docker', 'compose', 'version'], capture_output=True)
    if probe.returncode:
        pytest.skip('Docker Compose plugin is unavailable.')
    env = dict(os.environ, SECRET_KEY='compose-test-only-secret',
               SEC10_CERT_DIR=str(ROOT / 'local-certs'),
               SEC10_INSTANCE_DIR=str(ROOT / 'instance/docker'), AUDIT_HMAC_KEY='',
               BALLOT_INTEGRITY_KEY='', BALLOT_INTEGRITY_VERIFICATION_KEYS='')
    result = subprocess.run(['docker', 'compose', '--env-file', os.devnull,
                             '-f', str(ROOT / 'compose.secure.yaml'),
                             'config', '--format', 'json'], env=env, check=True,
                            capture_output=True, text=True)
    return json.loads(result.stdout)


def test_only_gateway_publishes_loopback_ports(configuration):
    app, gateway = [configuration['services'][name] for name in ('app', 'gateway')]
    assert not app.get('ports')
    assert gateway['image'] == 'caddy:2.11.7-alpine'
    assert {(port['host_ip'], int(port['published']), port['target'])
            for port in gateway['ports']} == {('127.0.0.1', 5443, 5443), ('127.0.0.1', 5080, 5080)}
    assert app['build']['target'] == 'secured'
    assert configuration['networks']['protected']['internal'] is True
    for service in (app, gateway):
        assert set(service['networks']) == ({'protected'} if service is app else {'edge', 'protected'})
        assert not service.get('network_mode')
        assert not service.get('privileged')


def test_scoped_read_only_certificates_and_preserved_binds(configuration):
    for name, service in configuration['services'].items():
        mounts = service['volumes']
        for mount in mounts:
            if mount['target'].startswith('/run/tls/'):
                assert mount['read_only'] is True
                # Older Compose serializers omit false-valued bind options.
                # The live gateway test also checks actual missing-source behavior.
                assert mount.get('bind', {}).get('create_host_path', False) is False
                assert mount['source'].endswith(('tls.key', 'tls.crt', 'ca.crt'))
                assert '/ca/ca.key' not in mount['source']
                assert f'/{"gateway" if name == "app" else "app"}/' not in mount['source']
        assert not any(mount['target'] == '/run/tls' for mount in mounts)
    app = configuration['services']['app']
    assert app['environment']['DATABASE_URL'] == 'sqlite:///evp.sqlite'
    assert app['environment']['CITIZEN_REGISTRY_DATABASE_URL'] == 'sqlite:///citizen_registry.sqlite'
    assert app['environment']['SEC10_TRANSPORT_MODE'] == 'secured'
    assert app['environment']['SEC10_HTTPS_ORIGIN'] == 'https://evp.test:5443'
    assert app['environment']['FLASK_DEBUG'] == '0'
    assert next(mount for mount in app['volumes'] if mount['target'] == '/app/instance')['source'].endswith('/instance/docker')
