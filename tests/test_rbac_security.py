"""SEC-04 adversarial HTTP tests; both database binds remain isolated by pytest."""
import re

import pytest
from sqlalchemy import event
from sqlalchemy.orm.attributes import set_committed_value

from evp.extensions import db
from evp.models import AuthenticatedSession, User
from evp.security import permissions
from evp.security.permissions import Access, RoutePolicy
from evp.voter import routes as voter_routes
from tests.test_rbac_integration import remove_permission
from tests.test_rbac_routes import ADMIN, business_state, route_cases
from tests.test_session_timeouts import stored, token_for


def csrf_token(client):
    page = client.get('/password')
    assert page.status_code == 200
    token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)
    assert token is not None
    return token.group(1).decode()


@pytest.mark.parametrize('path,method', route_cases('admin') + route_cases('voter') + [
    pytest.param('/password', 'GET', id='account-password-GET'),
    pytest.param('/password', 'POST', id='account-password-POST'),
])
def test_each_protected_operation_requires_its_specific_grant(app, client, login, monkeypatch, path, method):
    role = 'admin' if path.startswith('/admin/') else 'voter'
    login(*(ADMIN if role == 'admin' else ('demo-voter1', 'TEST-ONLY-long-voter1-pass')))
    data = {'title': 'Forbidden', 'action': 'approve'}
    if method == 'POST':
        # A genuine token prevents a missing-CSRF rejection from masking a
        # missing permission check on registry/account mutation routes.
        data['csrf_token'] = csrf_token(client)
    endpoint, _ = app.url_map.bind('localhost').match(path, method=method)
    permission = permissions.route_policy(endpoint, method).permission
    assert permission is not None
    remove_permission(monkeypatch, role, permission)
    before = business_state(app)
    response = client.open(path, method=method, data=data)
    assert response.status_code == 403
    assert business_state(app) == before
    # Losing one operation never removes unrelated account grants.
    other = '/password' if not path.startswith('/password') else '/voter/'
    assert client.get(other).status_code == 200


@pytest.mark.parametrize('channel', ['query', 'form', 'headers', 'cookies', 'session_extras'])
@pytest.mark.parametrize('path,method', [
    ('/admin/elections/new', 'GET'), ('/admin/elections/new', 'POST'),
    ('/admin/elections/1/status', 'POST'), ('/admin/voters/3/eligibility', 'POST'),
])
def test_client_role_and_permission_claims_cannot_elevate_voter(app, client, login, channel, path, method):
    login()
    csrf = csrf_token(client)
    claims = {'role': 'admin', 'permissions': 'admin.election.create', 'is_admin': 'true',
              'required_role': 'admin', 'permission': 'admin.voter.eligibility.review'}
    data = {'title': 'Forbidden client claim', 'status': 'closed', 'election_id': '1',
            'action': 'approve', 'csrf_token': csrf}
    query, headers = {}, {}
    if channel == 'query':
        query = claims
    elif channel == 'form':
        data.update(claims)
    elif channel == 'headers':
        headers = {'X-Role': 'admin', 'X-Permissions': claims['permissions'], 'X-User-ID': '1'}
    elif channel == 'cookies':
        for key, value in claims.items():
            client.set_cookie(key, value)
    else:
        # Even correctly signed extra fields are not a substitute for DB role.
        # Keep the real authenticated identity and server session unchanged.
        with client.session_transaction() as state:
            state.update(claims)
    before = business_state(app)
    response = client.open(path, method=method, data=data, query_string=query, headers=headers)
    assert response.status_code == 403
    assert business_state(app) == before
    assert client.get('/voter/').status_code == 200


@pytest.mark.parametrize('unsupported_role', ['unknown_role', 'ADMIN', '', None])
@pytest.mark.parametrize('path,method', [
    ('/admin/', 'GET'), ('/admin/elections/new', 'POST'),
    ('/voter/', 'GET'), ('/voter/elections/1/confirm', 'POST'),
])
def test_unsupported_loaded_role_gets_no_http_privilege(app, client, login, unsupported_role, path, method):
    login()
    token = token_for(client)
    with client.session_transaction() as state:
        actor_id = state['user_id']
    before = business_state(app)

    def unsupported_account(target, context, *args):
        if target.id == actor_id:
            set_committed_value(target, 'role', unsupported_role)

    # SQLite correctly rejects these roles on disk. Simulate an unsupported role
    # returned by persistence (e.g. a future role) without disabling constraints,
    # modifying stored rows, or bypassing authentication/session/RBAC guards.
    event.listen(User, 'load', unsupported_account)
    event.listen(User, 'refresh', unsupported_account)
    try:
        response = client.open(path, method=method, data={'title': 'Forbidden unknown role'})
    finally:
        event.remove(User, 'load', unsupported_account)
        event.remove(User, 'refresh', unsupported_account)
    assert response.status_code == 302 and response.headers['Location'] == '/login'
    with client.session_transaction() as state:
        assert 'user_id' not in state and 'mfa_verified' not in state
    assert stored(app, token)[1] is not None
    after = business_state(app)
    # Invalidating the authentication session is intentional; application and
    # registry business rows must not change, including the real stored role.
    before.pop((None, AuthenticatedSession.__tablename__))
    after.pop((None, AuthenticatedSession.__tablename__))
    assert after == before


@pytest.mark.parametrize('path,method', route_cases('admin'))
def test_pending_mfa_blocks_every_admin_operation(app, client, path, method):
    response = client.post('/login', data={'username': ADMIN[0], 'password': ADMIN[1]})
    assert response.headers['Location'] == '/mfa'
    before = business_state(app)
    response = client.open(path, method=method, data={'title': 'Forbidden pending MFA', 'status': 'closed'})
    assert response.status_code == 302 and response.headers['Location'] == '/login'
    assert business_state(app) == before


@pytest.mark.parametrize('verified', ['true', 1])
@pytest.mark.parametrize('path,method', [('/admin/', 'GET'), ('/admin/elections/new', 'POST')])
def test_truthy_mfa_flag_is_not_completed_mfa(app, client, login, verified, path, method):
    login(*ADMIN)
    with client.session_transaction() as state:
        state['mfa_verified'] = verified
    before = business_state(app)
    response = client.open(path, method=method, data={'title': 'Forbidden malformed MFA'})
    assert response.status_code == 403
    assert business_state(app) == before


@pytest.mark.parametrize('kind', ['missing_endpoint', 'ambiguous_public', 'unknown_access'])
@pytest.mark.parametrize('path,method', [
    ('/admin/', 'GET'), ('/admin/', 'HEAD'), ('/admin/elections/new', 'POST'),
])
def test_malformed_route_policy_cannot_become_public(app, client, login, monkeypatch, kind, path, method):
    login(*ADMIN)
    endpoint, _ = app.url_map.bind('localhost').match(path, method=method)
    policies = dict(permissions.ROUTE_POLICIES)
    if kind == 'missing_endpoint':
        policies.pop(endpoint)
    else:
        methods = dict(policies[endpoint])
        methods[method] = (RoutePolicy(access=Access.PUBLIC, permission='admin.unmapped')
                           if kind == 'ambiguous_public' else RoutePolicy(access='unknown'))
        policies[endpoint] = methods
    monkeypatch.setattr(permissions, 'ROUTE_POLICIES', policies)
    before = business_state(app)
    response = client.open(path, method=method, data={'title': 'Forbidden policy'})
    assert response.status_code == 403
    assert business_state(app) == before


@pytest.mark.parametrize('username', ['demo-voter1', 'demo-voter2'])
@pytest.mark.parametrize('path,method', [
    ('/voter/elections/1', 'GET'), ('/voter/elections/1', 'POST'),
    ('/voter/elections/1/confirm', 'POST'),
])
def test_ballot_permission_denial_precedes_eligibility_and_submission(
        app, client, login, monkeypatch, username, path, method):
    login(username, f'TEST-ONLY-long-{username.removeprefix("demo-")}-pass')
    endpoint, _ = app.url_map.bind('localhost').match(path, method=method)
    remove_permission(monkeypatch, 'voter', permissions.route_policy(endpoint, method).permission)

    def must_not_execute(*args, **kwargs):
        pytest.fail('Permission denial reached election eligibility or ballot processing')

    monkeypatch.setattr(voter_routes, 'check_eligibility', must_not_execute)
    monkeypatch.setattr(voter_routes, 'prepare_ballot', must_not_execute)
    monkeypatch.setattr(voter_routes, 'cast_vote', must_not_execute)
    before = business_state(app)
    response = client.open(path, method=method, data={'rank_1': '1', 'eligible': 'true'})
    assert response.status_code == 403
    assert b'name="rank_1"' not in response.data
    assert business_state(app) == before


def test_password_update_cannot_target_another_account(app, client, login, form_post):
    login('demo-voter3', 'TEST-ONLY-long-voter3-pass')
    with app.app_context():
        other = db.session.scalar(db.select(User).where(User.username == 'demo-voter1'))
        other_id, other_hash = other.id, other.password_hash
    new_password = 'TEST-ONLY-ownership-password-replacement'
    response = form_post('/password', data={
        'user_id': str(other_id), 'username': 'demo-voter1', 'role': 'admin',
        'current_password': 'TEST-ONLY-long-voter3-pass',
        'new_password': new_password, 'confirm_password': new_password,
    })
    assert response.status_code == 302 and response.headers['Location'] == '/login'
    with app.app_context():
        other = db.session.get(User, other_id)
        owner = db.session.scalar(db.select(User).where(User.username == 'demo-voter3'))
        assert other.password_hash == other_hash
        assert owner.check_password(new_password) and owner.role == 'voter'
    assert client.get('/voter/').headers['Location'] == '/login'
