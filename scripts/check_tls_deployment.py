"""Read-only SEC10 local gateway smoke check; no credentials or ballots submitted."""
import argparse
import http.client
from pathlib import Path
import socket
import ssl


def check(ca, *, address='127.0.0.1', https_port=5443, http_port=5080):
    context = ssl.create_default_context(cafile=str(ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    def request(encrypted, method, path):
        port = https_port if encrypted else http_port
        raw = socket.create_connection((address, port), timeout=5)
        version = None
        if encrypted:
            raw = context.wrap_socket(raw, server_hostname='evp.test')
            version = raw.version()
        with raw:
            authority = 'evp.test:5443' if encrypted else 'evp.test:5080'
            raw.sendall((f'{method} {path} HTTP/1.1\r\nHost: {authority}\r\n'
                         'Connection: close\r\nContent-Length: 0\r\n\r\n').encode())
            response = http.client.HTTPResponse(raw)
            response.begin()
            result = response.status, dict(response.getheaders()), response.read()
        return result, version

    (status, headers, _), version = request(True, 'GET', '/login')
    if status != 200 or headers.get('Strict-Transport-Security') != 'max-age=300':
        raise ValueError('Unexpected HTTPS response.')
    (status, headers, _), _ = request(False, 'GET', '/login?discard-this-query')
    if (status != 302 or headers.get('Location') != 'https://evp.test:5443/'
            or 'Set-Cookie' in headers or 'Strict-Transport-Security' in headers):
        raise ValueError('Unexpected plaintext navigation response.')
    (status, headers, _), _ = request(False, 'POST', '/login')
    if status != 403 or 'Location' in headers or 'Set-Cookie' in headers:
        raise ValueError('Unexpected plaintext write response.')
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ca', type=Path, default=Path('local-certs/ca/ca.crt'))
    parser.add_argument('--connect-address', default='127.0.0.1')
    parser.add_argument('--https-port', type=int, default=5443)
    parser.add_argument('--http-port', type=int, default=5080)
    args = parser.parse_args()
    try:
        version = check(args.ca, address=args.connect_address,
                        https_port=args.https_port, http_port=args.http_port)
    except (OSError, ValueError, http.client.HTTPException):
        parser.exit(1, 'SEC10 smoke check failed: verify services, ports, CA, hostname, '
                    'certificate validity and gateway policy. No trust bypass was used.\n')
    print(f'PASS: certificate-verified {version}; HTTPS response, fixed HTTP redirect '
          'and plaintext POST rejection verified. No credentials or ballots submitted.')


if __name__ == '__main__':
    main()
