"""Opt-in real Caddy -> Gunicorn TLS tests; never use live .env or instance data.

SEC10_DOCKER_TESTS=1 python -m pytest -q tests/test_gateway_tls.py
"""
import http.client
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import subprocess
import time
import uuid
from urllib.parse import urlencode

import pytest

from scripts.generate_tls_certs import generate

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(os.environ.get('SEC10_DOCKER_TESTS') != '1',
                                reason='Set SEC10_DOCKER_TESTS=1 for isolated Docker TLS checks.')


class Deployment:
    def __init__(self, command, env, certs, config):
        self.command, self.env, self.certs, self.config = command, env, certs, config
        self.https_port = self.http_port = None

    def compose(self, *args):
        result = subprocess.run([*self.command, *args], env=self.env,
                                capture_output=True, text=True, timeout=300)
        assert result.returncode == 0, result.stderr
        return result.stdout

    def restart_gateway(self):
        self.compose('restart', 'gateway')
        # Docker may reassign ephemeral published ports on restart.
        self.https_port = int(self.compose('port', 'gateway', '5443').strip().rsplit(':', 1)[1])
        self.http_port = int(self.compose('port', 'gateway', '5080').strip().rsplit(':', 1)[1])

    def rows(self, query, parameters=(), *, registry=False):
        """Read only synthetic fixture state; no production diagnostics endpoint."""
        if getattr(self, 'encrypted', False):
            from sqlcipher3 import dbapi2 as driver
            path = self.instance / ('registry.sqlite' if registry else 'application.sqlite')
            key_path = self.env['SEC11_REGISTRY_KEY_FILE' if registry else 'SEC11_APPLICATION_KEY_FILE']
            key = bytes.fromhex(Path(key_path).read_text().strip())
        else:
            driver = sqlite3
            path = self.instance / ('citizen_registry.sqlite' if registry else 'evp.sqlite')
            key = None
        connection = driver.connect(path.as_uri() + '?mode=ro', uri=True)
        try:
            if key is not None:
                connection.execute('PRAGMA key = "x\'' + key.hex() + '\'"')
            return connection.execute(query, parameters).fetchall()
        finally:
            connection.close()

    def mutate(self, statement):
        # Controlled tampering of disposable fixtures occurs inside the container
        # through its actual keyed engine, avoiding host/VM page-cache differences.
        self.compose('exec', '-T', 'app', 'python', '-c',
            'from evp import create_app\nfrom evp.extensions import db\nfrom sqlalchemy import text\n'
            'app=create_app()\nwith app.app_context():\n'
            f'    db.session.execute(text({statement!r}))\n    db.session.commit()\n')

    def request(self, path='/login', method='GET', encrypted=True, host=None, extra='', version=None, data=None):
        port = self.https_port if encrypted else self.http_port
        raw = socket.create_connection(('127.0.0.1', port), timeout=5)
        if encrypted:
            context = ssl.create_default_context(cafile=str(self.certs / 'ca/ca.crt'))
            if version is not None:
                context.minimum_version = context.maximum_version = version
            raw = context.wrap_socket(raw, server_hostname='evp.test')
        with raw:
            host = host or ('evp.test:5443' if encrypted else 'evp.test:5080')
            body = urlencode(data).encode() if data is not None else b''
            raw.sendall((f'{method} {path} HTTP/1.1\r\nHost: {host}\r\n'
                         f'{extra}Connection: close\r\nContent-Type: application/x-www-form-urlencoded\r\n'
                         f'Content-Length: {len(body)}\r\n\r\n').encode() + body)
            response = http.client.HTTPResponse(raw)
            response.begin()
            return response.status, dict(response.getheaders()), response.read()

    def wait_for(self, status):
        deadline = time.monotonic() + 15
        last = None
        while time.monotonic() < deadline:
            try:
                last = self.request()
                if last[0] == status:
                    return
            except (OSError, http.client.HTTPException) as error:
                last = str(error)
            time.sleep(0.2)
        pytest.fail(f'Gateway did not return expected status {status}; last={last!r}.\n' + self.compose('logs', '--no-color'))


@pytest.fixture(scope='module')
def deployment(tmp_path_factory):
    yield from isolated_deployment(tmp_path_factory)


def isolated_deployment(tmp_path_factory, hashes=None, *, encrypted=False):
    folder = tmp_path_factory.mktemp('gateway-tls')
    certs = folder / 'certificates'
    generate(certs)
    wrong = folder / 'wrong-certificates'
    generate(wrong)
    instance = folder / 'instance'
    instance.mkdir()
    dbfiles = [instance / name for name in (('application.sqlite', 'registry.sqlite') if encrypted
                                            else ('evp.sqlite', 'citizen_registry.sqlite'))]
    if not encrypted:
        for path in dbfiles:
            with sqlite3.connect(path) as connection:
                connection.execute('CREATE TABLE preserved (value TEXT)')
                connection.execute("INSERT INTO preserved VALUES ('synthetic existing record')")
    storage_paths = {}
    if hashes is not None:
        from tests.transport_helpers import seeded_secured_app, dispose
        seeded = seeded_secured_app(instance, hashes, secret='gateway-test-only-secret', encrypted=encrypted)
        if encrypted:
            from evp.extensions import db
            storage_paths = {'SEC11_INSTANCE_DIR': str(instance),
                'SEC11_APPLICATION_KEY_FILE': seeded.config['STORAGE_APPLICATION_KEY_FILE'],
                'SEC11_REGISTRY_KEY_FILE': seeded.config['STORAGE_REGISTRY_KEY_FILE']}
            with seeded.app_context():
                for engine in db.engines.values():
                    with engine.begin() as connection:
                        connection.exec_driver_sql('CREATE TABLE preserved (value TEXT)')
                        connection.exec_driver_sql("INSERT INTO preserved VALUES ('synthetic existing record')")
        dispose(seeded)
    before = [path.read_bytes() for path in dbfiles]
    config = folder / 'Caddyfile'
    config.write_text((ROOT / 'deploy/Caddyfile').read_text())
    override = folder / 'override.yaml'
    override.write_text('services:\n  gateway:\n    ports: !override\n'
                        '      - "127.0.0.1::5443"\n      - "127.0.0.1::5080"\n'
                        '    volumes:\n      - type: bind\n'
                        f'        source: {json.dumps(str(config))}\n'
                        '        target: /etc/caddy/Caddyfile\n        read_only: true\n'
                        '      - type: bind\n'
                        f'        source: {json.dumps(str(wrong / "ca/ca.crt"))}\n'
                        '        target: /run/tls/wrong-ca.crt\n        read_only: true\n')
    env = dict(os.environ, SECRET_KEY='gateway-test-only-secret',
               SEC10_CERT_DIR=str(certs), SEC10_INSTANCE_DIR=str(instance),
               AUDIT_HMAC_KEY='', BALLOT_INTEGRITY_KEY='33' * 32 if hashes is not None else '',
               BALLOT_INTEGRITY_KEY_ID='v1',
               BALLOT_INTEGRITY_VERIFICATION_KEYS='', **storage_paths)
    command = ['docker', 'compose', '--env-file', os.devnull, '-p', 'sec10-test-' + uuid.uuid4().hex[:12],
               '-f', str(ROOT / 'compose.secure.yaml')]
    if encrypted:
        command.extend(['-f', str(ROOT / 'compose.encrypted.yaml')])
    command.extend(['-f', str(override)])
    deployed = Deployment(command, env, certs, config)
    deployed.instance = instance
    deployed.encrypted = encrypted
    try:
        deployed.compose('up', '--build', '-d')
        deployed.https_port = int(deployed.compose('port', 'gateway', '5443').strip().rsplit(':', 1)[1])
        deployed.http_port = int(deployed.compose('port', 'gateway', '5080').strip().rsplit(':', 1)[1])
        deployed.wait_for(200)
        yield deployed
    finally:
        deployed.compose('down', '--volumes', '--remove-orphans')
        if hashes is None:
            assert [path.read_bytes() for path in dbfiles] == before
        else:
            for registry in (False, True):
                assert deployed.rows('SELECT value FROM preserved', registry=registry) == [('synthetic existing record',)]


def test_missing_certificate_source_is_not_created(deployment, tmp_path):
    missing = tmp_path / 'missing-certificates'
    env = dict(deployment.env, SEC10_CERT_DIR=str(missing))
    result = subprocess.run([*deployment.command, 'run', '--rm', '--no-deps', 'app'],
                            env=env, capture_output=True, text=True, timeout=60)
    assert result.returncode != 0
    assert 'does not exist' in result.stderr.lower(), result.stderr
    assert not missing.exists(), 'Compose must not create missing certificate sources.'


@pytest.mark.parametrize('version', [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_verified_gateway_and_upstream(deployment, version):
    status, headers, body = deployment.request(extra='X-Forwarded-Proto: http\r\nForwarded: proto=http;host=evil.example\r\n', version=version)
    assert status == 200 and b'Log in' in body
    assert headers['Strict-Transport-Security'] == 'max-age=300'
    status, headers, _ = deployment.request('/register')
    assert status == 200
    assert 'Secure' in headers['Set-Cookie'] and 'HttpOnly' in headers['Set-Cookie']
    app = deployment.compose('ps', '-q', 'app').strip()
    inspected = subprocess.run(['docker', 'inspect', app], check=True, capture_output=True, text=True)
    ports = json.loads(inspected.stdout)[0]['NetworkSettings']['Ports']
    assert not ports or all(value is None for value in ports.values())


@pytest.mark.parametrize('method', ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE'])
def test_plaintext_policy_without_upstream(deployment, method):
    status, headers, _ = deployment.request('/login?sensitive-test-marker', method, encrypted=False,
                                           extra='X-Forwarded-Proto: https\r\n')
    assert 'Set-Cookie' not in headers and 'Strict-Transport-Security' not in headers
    assert headers['Cache-Control'] == 'no-store'
    if method in ('GET', 'HEAD'):
        assert status == 302 and headers['Location'] == 'https://evp.test:5443/'
    else:
        assert status == 403 and 'Location' not in headers


@pytest.mark.parametrize('encrypted', [False, True])
def test_host_rejected(deployment, encrypted):
    status, headers, _ = deployment.request(encrypted=encrypted, host='evil.example')
    assert status == 400 and 'Location' not in headers


@pytest.mark.parametrize('replacement', ['tls_server_name wrong.example',
                                         'tls_trust_pool file /run/tls/wrong-ca.crt'])
def test_wrong_upstream_identity_fails_closed(deployment, replacement):
    original = (ROOT / 'deploy/Caddyfile').read_text()
    source = 'tls_server_name app' if replacement.startswith('tls_server_name') else 'tls_trust_pool file /run/tls/ca.crt'
    try:
        deployment.config.write_text(original.replace(source, replacement))
        deployment.restart_gateway()
        deployment.wait_for(502)
        status, headers, body = deployment.request('/login?sensitive-test-marker')
        assert status == 502 and b'Log in' not in body
        assert b'temporarily unavailable' in body
        assert headers['Strict-Transport-Security'] == 'max-age=300'
        # The HTTP landing policy remains independent of upstream availability.
        assert deployment.request(method='POST', encrypted=False)[0] == 403
        logs = deployment.compose('logs', '--no-color')
        assert 'sensitive-test-marker' not in logs
    finally:
        deployment.config.write_text(original)
        deployment.restart_gateway()
        deployment.wait_for(200)


@pytest.mark.parametrize('trusted,hostname', [(False, 'evp.test'), (True, 'wrong.example')])
def test_gateway_certificate_requires_trust_and_hostname(deployment, trusted, hostname):
    context = ssl.create_default_context(cafile=str(deployment.certs / 'ca/ca.crt') if trusted else None)
    with socket.create_connection(('127.0.0.1', deployment.https_port), timeout=5) as raw:
        with pytest.raises(ssl.SSLError):
            context.wrap_socket(raw, server_hostname=hostname)


@pytest.mark.parametrize('version', [ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1])
def test_gateway_rejects_obsolete_tls(deployment, version):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with pytest.warns(DeprecationWarning):
        context.minimum_version = version
    with pytest.warns(DeprecationWarning):
        context.maximum_version = version
    context.set_ciphers('DEFAULT:@SECLEVEL=0')
    with socket.create_connection(('127.0.0.1', deployment.https_port), timeout=5) as raw:
        with pytest.raises(ssl.SSLError):
            context.wrap_socket(raw, server_hostname='evp.test')


def test_read_only_smoke_command(deployment):
    import sys
    command = [sys.executable, str(ROOT / 'scripts/check_tls_deployment.py'),
               '--ca', str(deployment.certs / 'ca/ca.crt'),
               '--https-port', str(deployment.https_port), '--http-port', str(deployment.http_port)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=20)
    assert result.returncode == 0 and 'PASS:' in result.stdout
    # No CA file means failure, never an implicit insecure retry.
    result = subprocess.run([*command, '--ca', str(deployment.certs / 'missing.crt')],
                            capture_output=True, text=True, timeout=20)
    assert result.returncode != 0 and 'No trust bypass' in result.stderr
