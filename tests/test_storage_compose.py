"""Check the effective encrypted overlay without reading .env or starting services."""

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope='module')
def encrypted_compose(tmp_path_factory):
    if shutil.which('docker') is None:
        pytest.skip('Docker Compose CLI is required for overlay checks.')
    if subprocess.run(['docker', 'compose', 'version'], capture_output=True).returncode:
        pytest.skip('Docker Compose plugin is unavailable.')
    root = tmp_path_factory.mktemp('storage-compose')
    env = dict(os.environ, SECRET_KEY='storage-compose-test-only', SEC11_INSTANCE_DIR=str(root / 'data'),
        SEC11_APPLICATION_KEY_FILE=str(root / 'keys/application.key'),
        SEC11_REGISTRY_KEY_FILE=str(root / 'keys/registry.key'), SEC10_CERT_DIR=str(root / 'tls'))
    command = ['docker', 'compose', '--env-file', os.devnull, '-f', str(ROOT / 'compose.secure.yaml'),
               '-f', str(ROOT / 'compose.encrypted.yaml'), 'config', '--format', 'json']
    result = subprocess.run(command, env=env, capture_output=True, text=True, check=True)
    return json.loads(result.stdout), command, env


def test_encrypted_overlay_requires_both_binds_and_disables_creation(encrypted_compose):
    config, _, _ = encrypted_compose
    app = config['services']['app']
    values = app['environment']
    assert values['STORAGE_ENCRYPTION_MODE'] == 'sqlcipher'
    assert values['STORAGE_ALLOW_CREATE'] == 'false'
    assert values['DATABASE_URL'] == 'sqlite:////app/instance/application.sqlite'
    assert values['CITIZEN_REGISTRY_DATABASE_URL'] == 'sqlite:////app/instance/registry.sqlite'
    assert values['SEC10_TRANSPORT_MODE'] == 'secured'
    assert app['build']['target'] == 'secured'
    assert not app.get('ports')
    assert not app.get('command')  # No seed/init/reset chain hidden in the overlay.


def test_storage_keys_only_mounted_read_only_on_app(encrypted_compose):
    config, _, env = encrypted_compose
    app, gateway = config['services']['app'], config['services']['gateway']
    mounts = {v['target']: v for v in app['volumes']}
    for target, setting in (('/run/storage/application.key', 'SEC11_APPLICATION_KEY_FILE'),
                            ('/run/storage/registry.key', 'SEC11_REGISTRY_KEY_FILE')):
        mount = mounts[target]
        assert mount['source'] == env[setting]
        assert mount['read_only'] is True
        assert mount.get('bind', {}).get('create_host_path', False) is False
    assert mounts['/app/instance']['source'] == env['SEC11_INSTANCE_DIR']
    assert mounts['/app/instance'].get('bind', {}).get('create_host_path', False) is False
    assert '/run/storage' not in mounts
    assert not any(v['target'].startswith('/run/storage') or v['target'] == '/app/instance'
                   for v in gateway['volumes'])
    assert not any(key.startswith('STORAGE_') for key in gateway.get('environment', {}))


@pytest.mark.parametrize('setting', ['SEC11_INSTANCE_DIR', 'SEC11_APPLICATION_KEY_FILE', 'SEC11_REGISTRY_KEY_FILE'])
def test_missing_host_setting_rejected(encrypted_compose, setting):
    _, command, environment = encrypted_compose
    env = dict(environment)
    env.pop(setting)
    result = subprocess.run(command, env=env, capture_output=True, text=True)
    assert result.returncode != 0
