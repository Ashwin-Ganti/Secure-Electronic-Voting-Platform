"""SEC10 policy tests. WSGI HTTPS flags are not real TLS handshake evidence."""
import pytest
from flask import Flask, abort, session

from evp import create_app
from evp.extensions import db
from evp.security.transport import TransportConfigurationError, init_app

ORIGIN = 'https://evp.test:5443'


def make_policy_app(**settings):
    app = Flask(__name__)
    app.config.update(TESTING=True, SECRET_KEY='transport-test-only',
                      SEC10_TRANSPORT_MODE='secured', SEC10_HTTPS_ORIGIN=ORIGIN)
    app.config.update(settings)
    reached = []
    init_app(app)

    @app.before_request
    def sentinel():
        reached.append(True)

    @app.route('/probe', methods=['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
    def probe():
        session['probe'] = 'test-only'
        return 'protected test response'

    @app.get('/permanent')
    def permanent():
        session.permanent = True
        session['probe'] = 'test-only'
        return 'permanent test session'

    return app, reached


@pytest.mark.parametrize('method', ['GET', 'HEAD'])
def test_plaintext_navigation_redirects_to_fixed_origin_without_query_or_session(method):
    app, reached = make_policy_app()
    response = app.test_client().open('/probe?code=secret-value', method=method,
                                      base_url='http://evp.test:5080')
    assert response.status_code == 302
    assert response.headers['Location'] == ORIGIN + '/'
    assert 'secret-value' not in str(response.headers) + response.get_data(as_text=True)
    assert 'Set-Cookie' not in response.headers
    assert 'Strict-Transport-Security' not in response.headers
    assert response.headers['Cache-Control'] == 'no-store'
    assert reached == []


@pytest.mark.parametrize('method', ['POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE'])
def test_plaintext_writes_rejected_without_downstream_work(method):
    app, reached = make_policy_app()
    response = app.test_client().open('/probe', method=method, base_url='http://evp.test:5080',
                                      data='password=DO-NOT-REFLECT')
    assert response.status_code == 403
    assert 'Location' not in response.headers and 'Set-Cookie' not in response.headers
    assert b'DO-NOT-REFLECT' not in response.data
    assert reached == []


@pytest.mark.parametrize('headers', [
    {'X-Forwarded-Proto': 'https'}, {'Forwarded': 'proto=https;host=evp.test'},
    {'X-Forwarded-Host': 'evp.test:5443', 'X-Forwarded-Proto': 'https'},
    {'X-Forwarded-For': '127.0.0.1', 'X-Forwarded-Protocol': 'ssl'},
])
def test_forwarded_headers_cannot_make_plaintext_secure(headers):
    app, reached = make_policy_app()
    response = app.test_client().post('/probe', base_url='http://evp.test:5080', headers=headers)
    assert response.status_code == 403
    assert reached == []


@pytest.mark.parametrize('host', ['evil.test', 'evp.test.evil.test', 'evp.test.',
    'evp.test@evil.test', 'evp.test:99999', 'evp.test%0d', 'evp_test'])
def test_untrusted_host_is_rejected_without_redirect(host):
    app, reached = make_policy_app()
    response = app.test_client().get('/probe', base_url='http://evp.test:5080',
                                      environ_overrides={'HTTP_HOST': host})
    assert response.status_code == 400
    assert 'Location' not in response.headers and 'Set-Cookie' not in response.headers
    assert reached == []


def test_admitted_https_has_secure_cookie_hsts_and_normal_body():
    app, reached = make_policy_app(SESSION_COOKIE_SECURE=False, SESSION_COOKIE_HTTPONLY=False,
                                   SESSION_COOKIE_SAMESITE='Lax')
    response = app.test_client().get('/probe', base_url=ORIGIN)
    assert response.status_code == 200 and reached == [True]
    assert response.data == b'protected test response'
    cookie = response.headers['Set-Cookie']
    assert '; Secure' in cookie and '; HttpOnly' in cookie and '; SameSite=Lax' in cookie
    assert response.headers['Strict-Transport-Security'] == 'max-age=300'
    assert app.config['PREFERRED_URL_SCHEME'] == 'https'


def test_hsts_on_https_errors_but_not_invalid_authority():
    app, _ = make_policy_app()
    client = app.test_client()
    assert client.get('/missing', base_url=ORIGIN).headers['Strict-Transport-Security'] == 'max-age=300'
    response = client.get('/probe', base_url='https://evp.test:9999')
    assert response.status_code == 400
    assert 'Strict-Transport-Security' not in response.headers


def test_spoofed_forwarded_host_does_not_change_https_host_or_scheme():
    app, reached = make_policy_app()
    response = app.test_client().get('/probe', base_url=ORIGIN,
        headers={'X-Forwarded-Host': 'evil.test', 'X-Forwarded-Proto': 'http'})
    assert response.status_code == 200 and reached


def test_plaintext_rejection_does_not_refresh_permanent_cookie():
    app, reached = make_policy_app()
    client = app.test_client()
    client.get('/permanent', base_url=ORIGIN)
    reached.clear()
    response = client.post('/probe', base_url='http://evp.test:5080')
    assert response.status_code == 403
    assert 'Set-Cookie' not in response.headers and reached == []


@pytest.mark.parametrize('mode', [None, '', 'secure', 'production', True, 'SECURED'])
def test_unknown_mode_fails_startup(mode):
    with pytest.raises(TransportConfigurationError):
        make_policy_app(SEC10_TRANSPORT_MODE=mode)


@pytest.mark.parametrize('origin', [None, '', 'http://evp.test', 'https://user:pass@evp.test',
    'https://evp.test/login', 'https://evp.test?secret=x', 'https://evp.test?',
    'https://evp.test#x', ' https://evp.test', 'https://evp.test\n',
    'https://evp.test\\evil', 'https://evp.test:0', 'https://evp.test:99999',
    'https://evp.test:', 'https://evp.test.', 'https://evp_test', 'https:///evp.test'])
def test_invalid_origin_is_safe_configuration_failure(origin):
    with pytest.raises(TransportConfigurationError) as error:
        make_policy_app(SEC10_HTTPS_ORIGIN=origin)
    assert str(error.value) == 'Invalid SEC10 secured-transport configuration.'


@pytest.mark.parametrize('age', [0, -1, 31536001, True, 3.5, 'invalid', None])
def test_invalid_hsts_lifetime_rejected(age):
    with pytest.raises(TransportConfigurationError):
        make_policy_app(SEC10_HSTS_MAX_AGE=age)


def test_origin_normalization_and_explicit_string_lifetime():
    app, _ = make_policy_app(SEC10_HTTPS_ORIGIN='https://EVP.TEST:443/', SEC10_HSTS_MAX_AGE='600')
    response = app.test_client().get('/', base_url='http://evp.test')
    assert response.headers['Location'] == 'https://evp.test/'
    assert app.test_client().get('/missing', base_url='https://evp.test').headers['Strict-Transport-Security'] == 'max-age=600'


@pytest.mark.parametrize('change', [{'DEBUG': True}, {'TRUSTED_HOSTS': ['evil.test']},
                                   {'TRUSTED_HOSTS': ['.evp.test']}])
def test_debug_or_conflicting_host_policy_fails_startup(change):
    with pytest.raises(TransportConfigurationError):
        make_policy_app(**change)


@pytest.mark.parametrize('setting,value', [('DEBUG', True), ('SESSION_COOKIE_SECURE', False),
                                          ('SESSION_COOKIE_HTTPONLY', False)])
def test_later_configuration_downgrade_fails_closed(setting, value):
    app, reached = make_policy_app()
    app.config[setting] = value
    response = app.test_client().get('/probe', base_url=ORIGIN)
    assert response.status_code == 503 and reached == []
    assert 'Set-Cookie' not in response.headers


def test_development_preserves_http_and_does_not_install_hsts():
    app, reached = make_policy_app(SEC10_TRANSPORT_MODE='development', SEC10_HTTPS_ORIGIN=None)
    response = app.test_client().get('/probe', base_url='http://localhost:5000')
    assert response.status_code == 200 and reached == [True]
    assert not app.config['SESSION_COOKIE_SECURE']
    assert 'Strict-Transport-Security' not in response.headers
    assert 'Strict-Transport-Security' not in app.test_client().get('/probe', base_url='https://localhost').headers


def test_duplicate_initialization_is_rejected():
    app, _ = make_policy_app()
    with pytest.raises(TransportConfigurationError):
        init_app(app)


@pytest.fixture
def secured_factory(tmp_path):
    # SEC-01: isolate both binds even when a transport test should never reach DB.
    return create_app({'TESTING': True, 'SECRET_KEY': 'transport-factory-test-only',
        'SEC10_TRANSPORT_MODE': 'secured', 'SEC10_HTTPS_ORIGIN': ORIGIN,
                      'TRUST_PROXY_HEADERS': False,
        'SQLALCHEMY_DATABASE_URI': f'sqlite:///{tmp_path / "app.sqlite"}',
        'SQLALCHEMY_BINDS': {'registry': f'sqlite:///{tmp_path / "registry.sqlite"}'}})


@pytest.mark.parametrize('path', ['/login', '/register', '/mfa', '/mfa/setup', '/password',
    '/voter/card', '/voter/elections/1', '/voter/elections/1/confirm',
    '/admin/voters/1/eligibility', '/admin/elections/1/status', '/admin/elections/1/release'])
def test_factory_plaintext_guard_precedes_auth_csrf_and_db(secured_factory, monkeypatch, path):
    def forbidden(*args, **kwargs):
        raise AssertionError('Transport rejection reached database/session/authentication work')
    monkeypatch.setattr(db.session, 'get', forbidden)
    monkeypatch.setattr(db.session, 'execute', forbidden)
    monkeypatch.setattr(secured_factory.session_interface, 'open_session', forbidden)
    response = secured_factory.test_client().post(path, base_url='http://evp.test:5080',
                                                  data={'password': 'do-not-process'})
    assert response.status_code == 403
    assert 'Set-Cookie' not in response.headers


def test_factory_https_still_enforces_authentication(secured_factory):
    response = secured_factory.test_client().get('/admin/', base_url=ORIGIN)
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/login')
    assert response.headers['Strict-Transport-Security'] == 'max-age=300'
