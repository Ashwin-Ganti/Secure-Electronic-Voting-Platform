"""Explicit TLS-only application launcher: python -m evp.security.serve --help."""
import argparse
import os
from pathlib import Path
import ssl
import stat
import subprocess


def tls_context(cert, key, ca, hostname):
    """Validate trust, expiry, server purpose, hostname and key before binding."""
    cert, key, ca = map(Path, (cert, key, ca))
    if not all(path.is_file() for path in (cert, key, ca)):
        raise ValueError('Missing TLS files.')
    if stat.S_IMODE(key.stat().st_mode) & 0o077:
        raise ValueError('TLS private key must not be accessible to group or others.')
    subprocess.run(['openssl', 'verify', '-CAfile', str(ca), '-purpose', 'sslserver',
                    '-verify_hostname', hostname, str(cert)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key, password=lambda: '')
    return context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cert', required=True)
    parser.add_argument('--key', required=True)
    parser.add_argument('--ca', required=True)
    parser.add_argument('--tls-name', default='app')
    parser.add_argument('--bind', default='127.0.0.1:5444')
    args = parser.parse_args()
    try:
        if os.environ.get('SEC10_TRANSPORT_MODE') != 'secured':
            raise ValueError('Explicit secured mode required.')
        if os.environ.get('FLASK_DEBUG', '0').lower() not in ('0', 'false'):
            raise ValueError('Debug is forbidden.')
        context = tls_context(args.cert, args.key, args.ca, args.tls_name)
        from evp import create_app
        app = create_app()
        from gunicorn.app.base import BaseApplication

        class TLSServer(BaseApplication):
            def load_config(self):
                # No general Gunicorn CLI/env overrides or plaintext fallback.
                settings = dict(bind=args.bind, workers=1, worker_class='sync',
                                certfile=args.cert, keyfile=args.key,
                                secure_scheme_headers={}, forwarded_allow_ips='',
                                forwarder_headers='', accesslog=None, loglevel='error',
                                ssl_context=lambda conf, default: context)
                for name, value in settings.items():
                    self.cfg.set(name, value)

            def load(self):
                return app

        TLSServer().run()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        parser.exit(1, 'Secured launch failed: check mode, origin, debug, TLS files, '
                    'key permissions, certificate trust/hostname/expiry and bind. '
                    'No HTTP fallback was started.\n')


if __name__ == '__main__':
    main()
