"""SEC10 acceptance: real sessions and protected workflows through both TLS hops."""
from http.cookies import SimpleCookie
import os
import re
from types import SimpleNamespace

import pyotp
import pytest

from tests.ballot_helpers import review_fields
from tests.test_gateway_tls import isolated_deployment

pytestmark = pytest.mark.skipif(os.environ.get('SEC10_DOCKER_TESTS') != '1',
                                reason='Set SEC10_DOCKER_TESTS=1 for real HTTPS workflow acceptance.')


class Browser:
    """Tiny test browser: accept only HTTPS cookies, never follow HTTP redirects."""
    def __init__(self, deployment):
        self.deployment = deployment
        self.cookie = ''

    def request(self, path, *, data=None):
        assert path.startswith('/') and not path.startswith('//')
        extra = f'Cookie: {self.cookie}\r\n' if self.cookie else ''
        response = self.deployment.request(path, method='POST' if data is not None else 'GET',
                                           data=data, extra=extra)
        headers = response[1]
        assert headers['Strict-Transport-Security'] == 'max-age=300'
        if 'Location' in headers:
            assert headers['Location'].startswith('/') and not headers['Location'].startswith('//')
        if 'Set-Cookie' in headers:
            cookies = SimpleCookie()
            cookies.load(headers['Set-Cookie'])
            if 'session' in cookies:
                assert cookies['session']['secure'] and cookies['session']['httponly']
                self.cookie = 'session=' + cookies['session'].value
        return response

    def form(self, page, data, *, action=None):
        status, _, body = self.request(page)
        assert status == 200
        token = re.search(rb'name="csrf_token" value="([^"]+)"', body)
        assert token is not None
        return self.request(action or page, data={**data, 'csrf_token': token.group(1).decode()})


def rows(deployment, query, parameters=()):
    return deployment.rows(query, parameters)


def login(browser, username, password):
    status, headers, _ = browser.request('/login', data={'username': username, 'password': password})
    assert status == 302 and headers['Location'] == '/mfa'
    # Exercise the actual access gate before completing MFA.
    assert browser.request('/voter/elections/1')[1]['Location'] == '/login'
    status, headers, _ = browser.request('/mfa')
    path = headers.get('Location', '/mfa')
    assert path in ('/mfa', '/mfa/setup')
    if path == '/mfa/setup':
        assert browser.request(path)[0] == 200
    secret = rows(browser.deployment, 'SELECT m.secret FROM mfa_credential m '
                  'JOIN user u ON u.id=m.user_id WHERE u.username=?', (username,))[0][0]
    # A valid authenticator code, with no session injection or replay reset.
    status, _, _ = browser.request(path, data={'code': pyotp.TOTP(secret).now()})
    assert status == 302


@pytest.fixture
def workflow(tmp_path_factory, test_account_hashes):
    yield from isolated_deployment(tmp_path_factory, test_account_hashes)


def test_full_protected_workflow_over_verified_tls(workflow):
    url = '/voter/elections/1'
    ranking = {'rank_1': '2', 'rank_2': '1', 'rank_3': '3'}
    voter = Browser(workflow)
    login(voter, 'demo-voter1', 'TEST-ONLY-long-voter1-pass')
    assert voter.request(url)[0] == 200
    # Plaintext stays rejected even when a client deliberately supplies its cookie.
    status, headers, _ = workflow.request(url, method='POST', encrypted=False, data=ranking,
                                         extra=f'Cookie: {voter.cookie}\r\nX-Forwarded-Proto: https\r\n')
    assert status == 403 and 'Set-Cookie' not in headers and 'Location' not in headers
    assert rows(workflow, 'SELECT count(*) FROM vote') == [(0,)]
    for name in ('voter2', 'voter3'):
        denied = Browser(workflow)
        login(denied, 'demo-' + name, f'TEST-ONLY-long-{name}-pass')
        assert denied.request(url)[0] == 403
        assert denied.request(url, data=ranking)[0] == 403
        assert denied.request(url + '/confirm', data={'payload': '{}', 'tag': '00' * 32})[0] == 403
        if name == 'voter3':
            # Existing password/CSRF policy, submitted through the rendered form.
            values = {'current_password': 'TEST-ONLY-long-voter3-pass',
                      'new_password': 'quiet silver rivers beyond distant mountains',
                      'confirm_password': 'quiet silver rivers beyond distant mountains'}
            assert denied.request('/password', data=values)[0] == 403
            assert denied.form('/password', values)[1]['Location'] == '/login'
            assert denied.request('/login', data={'username': 'demo-voter3',
                                   'password': values['new_password']})[1]['Location'] == '/mfa'
            assert denied.request(url)[1]['Location'] == '/login'
    status, _, page = voter.request(url)
    assert status == 200
    issued = review_fields(SimpleNamespace(data=page))
    status, _, body = voter.request(url, data=ranking | issued)
    assert status == 200
    fields = review_fields(SimpleNamespace(data=body))
    assert set(fields) == {'payload', 'tag', 'csrf_token', 'authorisation_token'}
    assert voter.request(url + '/confirm', data={**fields, 'tag': '00' * 32})[0] == 400
    assert rows(workflow, 'SELECT count(*) FROM vote') == [(0,)]
    from urllib.parse import urlsplit
    accepted = voter.request(url + '/confirm', data=fields)
    assert urlsplit(accepted[1]['Location']).path == url + '/confirmation'
    receipt = urlsplit(accepted[1]['Location']).fragment.removeprefix('receipt=')
    assert re.fullmatch('[0-9a-f]{32}', receipt)
    public = Browser(workflow)
    assert b'Ballot Verified' in public.request('/voter/verify', data={'receipt_code': receipt})[2]
    assert b'Vote recorded' in voter.request(url + '/confirmation')[2]
    assert voter.request(url + '/confirm', data=fields)[0] == 409
    assert rows(workflow, 'SELECT count(*) FROM vote') == [(1,)]
    assert rows(workflow, 'SELECT count(*) FROM ballot_integrity') == [(1,)]
    assert voter.request(url + '/results')[1]['Location'] == '/voter/'
    assert voter.request('/admin/elections/1/release', data={})[0] == 403
    admin = Browser(workflow)
    login(admin, 'demo-admin', 'TEST-ONLY-long-admin-pass')
    assert admin.request('/admin/elections/1/status', data={'status': 'closed'})[0] == 302
    approval_id = rows(workflow, 'SELECT id FROM approval_request WHERE state=?', ('pending',))[0][0]
    admin.request(f'/admin/approvals/{approval_id}/approve', data={})
    assert rows(workflow, 'SELECT status FROM election WHERE id=1') == [('open',)]
    second = Browser(workflow)
    login(second, 'demo-admin2', 'TEST-ONLY-long-admin-pass')
    second.request(f'/admin/approvals/{approval_id}/approve', data={})
    assert rows(workflow, 'SELECT status,results_released FROM election WHERE id=1') == [('closed', 0)]
    assert voter.request(url + '/results')[1]['Location'] == '/voter/'
    assert second.request('/admin/elections/1/release', data={})[0] == 302
    status, _, body = voter.request(url + '/results')
    assert status == 200 and b'Official Election Results' in body
    if getattr(workflow, 'encrypted', False):
        workflow.compose('restart', 'app')
        workflow.wait_for(200)
        assert voter.request(url + '/results')[0] == 200
        assert b'Ballot Verified' in public.request('/voter/verify', data={'receipt_code': receipt})[2]
    # Controlled corruption of a disposable fixture must still block both tallies.
    # Mutate inside the container: active SQLite locking/page-cache semantics
    # must not depend on cross-OS Docker Desktop bind-mount synchronization.
    workflow.mutate("UPDATE ballot_integrity SET tag='tampered'")
    for browser, path in ((voter, url + '/results'), (second, '/admin/elections/1/results')):
        status, _, body = browser.request(path)
        assert status == 409 and b'Blair Example' not in body and b'Alex Example' not in body, path
    # An already-released publication is idempotent. Explicitly make this a
    # fresh publication attempt in the disposable fixture, then verify its gate.
    workflow.mutate('UPDATE election SET results_released=0 WHERE id=1')
    assert second.request('/admin/elections/1/release', data={})[0] == 409
    logs = workflow.compose('logs', '--no-color')
    for value in ('TEST-ONLY-long-', 'quiet silver rivers', fields['payload'], fields['tag']):
        assert value not in logs
