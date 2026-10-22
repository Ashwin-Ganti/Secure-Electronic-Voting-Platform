"""Real TLS listener tests with disposable trust and isolated SQLite binds."""
import os
import socket
import sqlite3
import ssl
import subprocess
import sys
import time

import pytest

from evp.security.serve import tls_context
from scripts.generate_tls_certs import generate


@pytest.fixture(scope='module')
def certificates(tmp_path_factory):
    folder = tmp_path_factory.mktemp('tls') / 'certificates'
    generate(folder)
    return folder


def test_generation_refuses_existing_destination(certificates):
    before = (certificates / 'ca/ca.key').read_bytes()
    with pytest.raises(FileExistsError):
        generate(certificates)
    assert (certificates / 'ca/ca.key').read_bytes() == before
    assert (certificates / 'app/tls.key').stat().st_mode & 0o077 == 0


def test_context_checks_trust_hostname_and_matching_key(certificates):
    cert = certificates / 'app/tls.crt'
    key = certificates / 'app/tls.key'
    ca = certificates / 'ca/ca.crt'
    context = tls_context(cert, key, ca, 'app')
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    with pytest.raises(subprocess.CalledProcessError):
        tls_context(cert, key, ca, 'wrong.example')
    with pytest.raises(ssl.SSLError):
        tls_context(cert, certificates / 'gateway/tls.key', ca, 'app')
    with pytest.raises(ValueError):
        tls_context(cert, key.with_name('missing.key'), ca, 'app')


def test_context_rejects_exposed_key(certificates, tmp_path):
    key = tmp_path / 'exposed.key'
    key.write_bytes((certificates / 'app/tls.key').read_bytes())
    key.chmod(0o644)
    with pytest.raises(ValueError):
        tls_context(certificates / 'app/tls.crt', key, certificates / 'ca/ca.crt', 'app')


@pytest.fixture(scope='module')
def listener(certificates, tmp_path_factory):
    folder = tmp_path_factory.mktemp('tls-listener')
    paths = [folder / 'application.sqlite', folder / 'registry.sqlite']
    for path in paths:
        with sqlite3.connect(path) as connection:
            connection.execute('CREATE TABLE preserved (value TEXT)')
            connection.execute("INSERT INTO preserved VALUES ('existing synthetic data')")
    before = [path.read_bytes() for path in paths]
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    env = dict(os.environ, SECRET_KEY='TLS-test-only-secret', FLASK_DEBUG='0',
               SEC10_TRANSPORT_MODE='secured', SEC10_HTTPS_ORIGIN=f'https://app:{port}',
               DATABASE_URL=f'sqlite:///{paths[0]}',
               CITIZEN_REGISTRY_DATABASE_URL=f'sqlite:///{paths[1]}',
               GUNICORN_CMD_ARGS='--bind=127.0.0.1:1 --reload')
    command = [sys.executable, '-m', 'evp.security.serve', '--cert',
               str(certificates / 'app/tls.crt'), '--key', str(certificates / 'app/tls.key'),
               '--ca', str(certificates / 'ca/ca.crt'), '--bind', f'127.0.0.1:{port}']
    log = folder / 'server.log'
    with log.open('w') as output:
        process = subprocess.Popen(command, env=env, stdout=output, stderr=output)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    pytest.fail('TLS server exited: ' + log.read_text())
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                pytest.fail('TLS listener did not become ready.')
            yield port
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
    assert [path.read_bytes() for path in paths] == before
    # Request queries are not logged by this launcher.
    assert 'sensitive-test-marker' not in log.read_text()


@pytest.mark.parametrize('version', [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_verified_real_https(listener, certificates, version):
    context = ssl.create_default_context(cafile=str(certificates / 'ca/ca.crt'))
    context.minimum_version = context.maximum_version = version
    with socket.create_connection(('127.0.0.1', listener), timeout=3) as raw:
        with context.wrap_socket(raw, server_hostname='app') as secure:
            secure.sendall((f'GET /register?sensitive-test-marker HTTP/1.1\r\n'
                            f'Host: app:{listener}\r\nX-Forwarded-Proto: http\r\n'
                            'Connection: close\r\n\r\n').encode())
            response = b''
            while chunk := secure.recv(65536):
                response += chunk
    assert b'200 OK' in response
    assert b'Strict-Transport-Security: max-age=300' in response
    cookie = next(line for line in response.split(b'\r\n') if line.lower().startswith(b'set-cookie:'))
    assert b'Secure' in cookie and b'HttpOnly' in cookie


def test_plaintext_cannot_reach_app(listener):
    with socket.create_connection(('127.0.0.1', listener), timeout=3) as raw:
        raw.sendall(b'POST /login HTTP/1.1\r\nHost: app\r\nContent-Length: 0\r\n\r\n')
        try:
            response = raw.recv(1024)
        except ConnectionResetError:
            response = b''
    assert b'HTTP/' not in response


@pytest.mark.parametrize('trusted,hostname', [(False, 'app'), (True, 'wrong.example')])
def test_untrusted_ca_and_wrong_hostname_fail(listener, certificates, trusted, hostname):
    context = ssl.create_default_context(cafile=str(certificates / 'ca/ca.crt') if trusted else None)
    with socket.create_connection(('127.0.0.1', listener), timeout=3) as raw:
        with pytest.raises(ssl.SSLCertVerificationError):
            context.wrap_socket(raw, server_hostname=hostname)


@pytest.mark.parametrize('version', [ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1])
def test_obsolete_tls_rejected(listener, version):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with pytest.warns(DeprecationWarning):
        context.minimum_version = version
    with pytest.warns(DeprecationWarning):
        context.maximum_version = version
    context.set_ciphers('DEFAULT:@SECLEVEL=0')
    with socket.create_connection(('127.0.0.1', listener), timeout=3) as raw:
        with pytest.raises(ssl.SSLError):
            context.wrap_socket(raw, server_hostname='app')


def test_missing_certificates_fail_launch(tmp_path):
    env = dict(os.environ, SEC10_TRANSPORT_MODE='secured', FLASK_DEBUG='0')
    result = subprocess.run([sys.executable, '-m', 'evp.security.serve',
                             '--cert', str(tmp_path / 'missing'), '--key', str(tmp_path / 'missing'),
                             '--ca', str(tmp_path / 'missing')], env=env, capture_output=True)
    assert result.returncode != 0
    assert b'No HTTP fallback' in result.stderr


def test_expired_certificate_rejected(certificates, tmp_path):
    expired = tmp_path / 'expired.crt'
    subprocess.run(['openssl', 'x509', '-in', str(certificates / 'app/tls.crt'),
                    '-CA', str(certificates / 'ca/ca.crt'),
                    '-CAkey', str(certificates / 'ca/ca.key'), '-set_serial', '123456',
                    '-days', '0', '-out', str(expired)], check=True, capture_output=True)
    time.sleep(1.1)  # The zero-day fixture is now expired on OpenSSL 3.x.
    with pytest.raises(subprocess.CalledProcessError):
        tls_context(expired, certificates / 'app/tls.key', certificates / 'ca/ca.crt', 'app')


@pytest.mark.parametrize('mode,debug', [('development', '0'), ('secured', '1')])
def test_launcher_rejects_development_and_debug(certificates, mode, debug):
    env = dict(os.environ, SEC10_TRANSPORT_MODE=mode, FLASK_DEBUG=debug)
    result = subprocess.run([sys.executable, '-m', 'evp.security.serve',
                             '--cert', str(certificates / 'app/tls.crt'),
                             '--key', str(certificates / 'app/tls.key'),
                             '--ca', str(certificates / 'ca/ca.crt')], env=env, capture_output=True)
    assert result.returncode != 0
    assert b'No HTTP fallback' in result.stderr
