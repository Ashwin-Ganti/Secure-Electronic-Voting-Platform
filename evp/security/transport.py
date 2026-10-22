"""SEC10 transport admission policy. TLS sockets/certificates belong to the server.

WSGI interception deliberately precedes Flask sessions, routing, auth and DB work.
Forwarded headers are never treated as proof of encryption. The secured server
must supply the genuine socket scheme and disable forwarded-scheme overrides.
"""
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from werkzeug.wrappers import Request, Response

from .events import emit


class TransportConfigurationError(RuntimeError):
    def __init__(self):
        super().__init__('Invalid SEC10 secured-transport configuration.')


@dataclass(frozen=True)
class TransportPolicy:
    origin: str
    hostname: str
    port: int
    hsts_max_age: int


def _authority(value):
    if (not isinstance(value, str) or not value or len(value) > 320
            or any(ord(char) < 33 or ord(char) > 126 for char in value)
            or any(char in value for char in '/\\@?#%') or value.endswith(':')):
        raise ValueError()
    parsed = urlsplit('//' + value)
    hostname = parsed.hostname
    port = parsed.port
    if not hostname or port == 0 or parsed.username is not None:
        raise ValueError()
    try:
        hostname = ipaddress.ip_address(hostname).compressed
    except ValueError:
        if len(hostname) > 253 or any(not re.fullmatch(
                r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                for label in hostname.split('.')):
            raise ValueError()
    return hostname, port


def _policy(app):
    try:
        origin = app.config.get('SEC10_HTTPS_ORIGIN')
        if (not isinstance(origin, str) or not origin
                or any(ord(char) < 33 or ord(char) > 126 for char in origin)
                or '?' in origin or '#' in origin):
            raise ValueError()
        parsed = urlsplit(origin)
        if parsed.scheme != 'https' or parsed.path not in ('', '/'):
            raise ValueError()
        host, port = _authority(parsed.netloc)
        port = port or 443
        authority = f'[{host}]' if ':' in host else host
        if port != 443:
            authority += f':{port}'
        age = app.config.get('SEC10_HSTS_MAX_AGE', 300)
        if isinstance(age, str) and re.fullmatch(r'[0-9]{1,8}', age):
            age = int(age)
        if type(age) is not int or not 1 <= age <= 31536000 or app.debug:
            raise ValueError()
        # Reject conflicting existing host policy rather than widening it.
        trusted = app.config.get('TRUSTED_HOSTS')
        if trusted is not None and (not isinstance(trusted, (list, tuple)) or list(trusted) != [host]):
            raise ValueError()
        return TransportPolicy(f'https://{authority}', host, port, age)
    except (ValueError, TypeError, AttributeError):
        raise TransportConfigurationError() from None


class _TransportMiddleware:
    def __init__(self, downstream, app, policy):
        self.downstream = downstream
        self.app = app
        self.policy = policy

    def __call__(self, environ, start_response):
        def deny(message, status, reason):
            # Preserve admission before Flask/session/DB; stderr event only.
            emit('transport.request_rejected', reason, status)
            return Response(message, status=status, content_type='text/plain; charset=utf-8',
                            headers={'Cache-Control': 'no-store'})(environ, start_response)

        # CLI/debug configuration can change after factory initialization. Never
        # silently downgrade if a later setting disables the secured policy.
        if (self.app.debug or self.app.config.get('SESSION_COOKIE_SECURE') is not True
                or self.app.config.get('SESSION_COOKIE_HTTPONLY') is not True):
            return deny('Secured transport is temporarily unavailable.', 503, 'secured_configuration_changed')
        try:
            host, port = _authority(Request(environ).host)
        except (ValueError, TypeError):
            return deny('Invalid request host.', 400, 'invalid_host')
        if host != self.policy.hostname:
            return deny('Invalid request host.', 400, 'invalid_host')
        scheme = environ.get('wsgi.url_scheme')
        if scheme != 'https':
            if scheme == 'http' and environ.get('REQUEST_METHOD') in ('GET', 'HEAD'):
                return Response('', status=302, headers={
                    'Location': self.policy.origin + '/', 'Cache-Control': 'no-store'
                })(environ, start_response)
            return deny('HTTPS is required.', 403, 'plaintext_write' if scheme == 'http' else 'invalid_scheme')
        if (port or 443) != self.policy.port:
            return deny('Invalid request host.', 400, 'invalid_host')

        def secured_response(status, headers, exc_info=None):
            # Also protects HTTPS redirects/errors, including session save output.
            headers = [(key, value) for key, value in headers
                       if key.lower() != 'strict-transport-security']
            headers.append(('Strict-Transport-Security', f'max-age={self.policy.hsts_max_age}'))
            return start_response(status, headers, exc_info)

        return self.downstream(environ, secured_response)


def init_app(app):
    """Install once. Development mode preserves the framework's existing defaults."""
    if 'sec10_transport' in app.extensions:
        raise TransportConfigurationError()
    mode = app.config.get('SEC10_TRANSPORT_MODE', 'development')
    if mode not in ('development', 'secured'):
        raise TransportConfigurationError()
    if mode == 'development':
        app.extensions['sec10_transport'] = None
        return
    policy = _policy(app)
    # Enforced policy, not suggestions that a weaker config can override.
    app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
                      TRUSTED_HOSTS=[policy.hostname], PREFERRED_URL_SCHEME='https')
    app.wsgi_app = _TransportMiddleware(app.wsgi_app, app, policy)
    app.extensions['sec10_transport'] = policy
