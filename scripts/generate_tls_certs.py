"""Generate disposable SEC10 test certificates; never install system trust."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def generate(destination):
    destination = Path(destination)
    # Exclusive creation prevents accidental replacement, including symlinks.
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    previous = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory() as temporary:
            temporary = Path(temporary)

            def openssl(*args):
                subprocess.run(['openssl', *map(str, args)], check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30)

            ca = destination / 'ca'
            ca.mkdir(mode=0o700)
            config = temporary / 'ca.cnf'
            config.write_text('''[req]
distinguished_name=dn
x509_extensions=ca
prompt=no
[dn]
CN=EVP SEC10 LOCAL TEST CA
[ca]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
''')
            openssl('req', '-new', '-x509', '-newkey', 'rsa:3072', '-nodes',
                    '-sha256', '-days', '365', '-config', config,
                    '-keyout', ca / 'ca.key', '-out', ca / 'ca.crt')
            for service, hostname in [('gateway', 'evp.test'), ('app', 'app')]:
                folder = destination / service
                folder.mkdir(mode=0o700)
                request = temporary / f'{service}.csr'
                extension = temporary / f'{service}.cnf'
                extension.write_text(f'''basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:{hostname}
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
''')
                openssl('req', '-new', '-newkey', 'rsa:3072', '-nodes', '-sha256',
                        '-subj', f'/CN={hostname}', '-keyout', folder / 'tls.key',
                        '-out', request)
                openssl('x509', '-req', '-in', request, '-CA', ca / 'ca.crt',
                        '-CAkey', ca / 'ca.key', '-CAcreateserial', '-days', '30',
                        '-sha256', '-extfile', extension, '-out', folder / 'tls.crt')
    finally:
        os.umask(previous)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default='local-certs', type=Path)
    args = parser.parse_args()
    try:
        generate(args.output)
    except (OSError, subprocess.SubprocessError):
        parser.exit(1, 'Certificate generation failed; existing files are never replaced. '
                    'Inspect the destination before retrying with a new directory.\n')
    print('Local test certificates created. No system trust was installed. '
          'Keep the CA private key offline and out of containers.')


if __name__ == '__main__':
    main()
