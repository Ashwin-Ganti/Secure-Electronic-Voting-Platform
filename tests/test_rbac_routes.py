from tests.ballot_helpers import ballot_post
"""SEC-04 checkpoint 2: real route/method enforcement before view mutations."""
import re

import pytest
from flask import url_for
from sqlalchemy.exc import SQLAlchemyError

from evp import create_app
from evp.extensions import db
from evp.models import Candidate, Election, Vote
from evp.security import permissions
from evp.security.permissions import Access, Permission as P, RoutePolicy
from evp.services import audit
from tests.ballot_helpers import review_fields


ADMIN = ('demo-admin', 'TEST-ONLY-long-admin-pass')


def route_cases(blueprint):
    """Discover protected GET/POST operations, retaining unclassified routes.

    Explicit public workflows such as SEC-18 lookup have separate access tests.
    An endpoint's blueprint name alone never makes it a protected operation.
    """
    inventory = create_app({
        'TESTING': True, 'SECRET_KEY': 'route-inventory-only-secret',
        'SQLALCHEMY_DATABASE_URI': 'sqlite://', 'SQLALCHEMY_BINDS': {'registry': 'sqlite://'},
    })
    values = {'user_id': 3, 'election_id': 1, 'request_id': 1, 'alert_id': 1, 'action': 'approve'}
    cases = []
    with inventory.test_request_context():
        for rule in sorted(inventory.url_map.iter_rules(), key=lambda item: item.endpoint):
            if not rule.endpoint.startswith(blueprint + '.'):
                continue
            path = url_for(rule.endpoint, **{argument: values[argument] for argument in rule.arguments})
            for method in sorted(rule.methods - {'HEAD', 'OPTIONS'}):
                policy = permissions.route_policy(rule.endpoint, method)
                if policy is not None and policy.access is Access.PUBLIC:
                    continue
                cases.append(pytest.param(path, method, id=f'{rule.endpoint}-{method}'))
    return cases


def business_state(app):
    # Denial must preserve all business rows AND authoritative session activity.
    # SEC12/SEC14 security records are the intentional audit/monitoring exception.
    ignored = {'audit_log', 'audit_chain_head', 'security_alert'}
    state = {}
    with app.app_context():
        for bind, metadata in db.metadatas.items():
            with db.engines[bind].connect() as connection:
                for table in metadata.sorted_tables:
                    if table.name not in ignored:
                        state[bind, table.name] = connection.execute(
                            db.select(table).order_by(*table.primary_key.columns)).all()
    return state


@pytest.mark.parametrize('actor', ['anonymous', 'voter'])
@pytest.mark.parametrize('path,method', route_cases('admin'))
def test_admin_operations_deny_direct_requests_before_business_mutation(app, client, login, actor, path, method):
    data = {'title': 'Forbidden election', 'name': 'Forbidden candidate',
            'status': 'closed', 'action': 'approve', 'election_id': '1'}
    if actor == 'voter':
        login()
        # Supply a genuine session token so admin card/review denial cannot
        # pass just because a CSRF token was missing or invalid.
        response = client.get('/password')
        assert response.status_code == 200
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        assert match is not None
        data['csrf_token'] = match.group(1).decode()
    before = business_state(app)
    response = client.open(path, method=method, data=data)
    assert response.status_code == (302 if actor == 'anonymous' else 403)
    if actor == 'anonymous':
        assert response.headers['Location'] == '/login'
    assert business_state(app) == before


@pytest.mark.parametrize('path,method', route_cases('voter'))
def test_administrator_cannot_execute_voter_operations(app, client, login, path, method):
    login(*ADMIN)
    before = business_state(app)
    response = client.open(path, method=method, data={'rank_1': '1', 'user_id': '2'})
    assert response.status_code == 403
    assert business_state(app) == before


@pytest.mark.parametrize('path,method', [('/voter/', 'GET'), ('/voter/card', 'POST'),
    ('/voter/elections/1', 'GET'), ('/voter/elections/1/confirm', 'POST'), ('/password', 'POST')])
def test_anonymous_protected_voter_and_account_requests_require_login(client, path, method):
    response = client.open(path, method=method)
    assert response.status_code == 302
    assert response.headers['Location'] == '/login'


def test_authorised_admin_can_create_and_manage_election_and_candidate(app, client, login):
    login(*ADMIN)
    assert client.get('/admin/elections/new').status_code == 200
    response = client.post('/admin/elections/new', data={'title': 'RBAC permitted election'})
    assert response.status_code == 302
    with app.app_context():
        election_id = db.session.scalar(db.select(Election.id).where(Election.title == 'RBAC permitted election'))
        assert election_id is not None
    base = f'/admin/elections/{election_id}'
    assert client.get(base).status_code == 200
    assert client.get(base + '/candidates/new').status_code == 200
    assert client.post(base + '/candidates/new', data={'name': 'Fictional permitted candidate'}).status_code == 302
    with app.app_context():
        assert db.session.scalar(db.select(Candidate.name).where(Candidate.election_id == election_id)) == 'Fictional permitted candidate'


def test_authorised_voter_can_view_pages_and_prepare_review(app, client, login):
    login()
    for path in ('/voter/', '/voter/card', '/voter/elections/1'):
        assert client.get(path).status_code == 200
    response = ballot_post(client, '/voter/elections/1', data={'rank_1': '1', 'rank_2': '2', 'rank_3': '3'})
    assert response.status_code == 200
    assert set(review_fields(response)) == {'payload', 'tag', 'csrf_token', 'authorisation_token'}
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 0


@pytest.mark.parametrize('kind', ['missing_method', 'empty_permission', 'unknown_permission', 'unmapped_grant'])
def test_admin_role_cannot_bypass_missing_or_ungranted_permission(app, client, login, monkeypatch, kind):
    login(*ADMIN)
    if kind == 'unmapped_grant':
        monkeypatch.setattr(permissions, 'ROLE_PERMISSIONS', {
            **permissions.ROLE_PERMISSIONS,
            'admin': permissions.ROLE_PERMISSIONS['admin'] - {P.ADMIN_ELECTION_CREATE},
        })
    else:
        methods = dict(permissions.ROUTE_POLICIES['admin.create_election'])
        if kind == 'missing_method':
            methods.pop('POST')
        elif kind == 'empty_permission':
            methods['POST'] = RoutePolicy()
        else:
            methods['POST'] = RoutePolicy(permission='admin.undefined')
        monkeypatch.setattr(permissions, 'ROUTE_POLICIES', {
            **permissions.ROUTE_POLICIES, 'admin.create_election': methods,
        })
    before = business_state(app)
    response = client.post('/admin/elections/new', data={'title': 'Must not be created'})
    assert response.status_code == 403
    assert b'admin.undefined' not in response.data
    assert business_state(app) == before
    assert client.get('/admin/').status_code == 200  # Other explicit permissions still work.


@pytest.mark.parametrize('actor', ['anonymous', 'admin'])
@pytest.mark.parametrize('method', ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
def test_new_undecorated_endpoint_denies_by_default(app, client, login, actor, method):
    executed = []

    def unreviewed_operation():
        executed.append(True)
        return 'Must never execute'

    app.add_url_rule('/admin/unreviewed', 'admin.unreviewed', unreviewed_operation,
                     methods=['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])
    if actor == 'admin':
        login(*ADMIN)
    before = business_state(app)
    response = client.open('/admin/unreviewed', method=method)
    assert response.status_code == (302 if actor == 'anonymous' else 403)
    assert executed == []
    assert business_state(app) == before


def test_automatic_options_does_not_authorise_a_custom_options_handler(app, client, login, monkeypatch):
    executed = []

    def custom_options():
        executed.append(True)
        return 'Must never execute'

    app.add_url_rule('/custom-options', 'custom_options', custom_options,
                     methods=['OPTIONS'], provide_automatic_options=False)
    monkeypatch.setattr(permissions, 'ROUTE_POLICIES', {
        **permissions.ROUTE_POLICIES,
        'custom_options': {'OPTIONS': permissions.ROUTE_POLICIES['admin.dashboard']['OPTIONS']},
    })
    login(*ADMIN)
    assert client.options('/custom-options').status_code == 403
    assert executed == []


@pytest.mark.parametrize('path', ['/admin/', '/admin/elections/new', '/login', '/static/css/style.css'])
def test_known_automatic_options_remains_available_without_executing_view(client, path):
    response = client.options(path)
    assert response.status_code == 200
    assert 'OPTIONS' in response.headers['Allow']


def test_public_login_registration_assets_and_routing_defaults_remain_usable(client):
    assert client.get('/login').status_code == 200
    assert client.get('/register').status_code == 200
    assert client.get('/static/css/style.css').status_code == 200
    assert client.head('/static/css/style.css').status_code == 200
    assert client.post('/logout').headers['Location'] == '/login'
    assert client.get('/missing-route').status_code == 404
    assert client.post('/admin/').status_code == 405


def test_head_request_uses_get_permission(client, login):
    login()
    assert client.head('/admin/').status_code == 403
    assert client.head('/voter/').status_code == 200


@pytest.mark.parametrize('failure', [audit.AuditLogError, SQLAlchemyError])
def test_denial_audit_failure_never_falls_through_to_admin_action(app, client, login, monkeypatch, failure):
    login()
    before = business_state(app)

    def unavailable(*args, **kwargs):
        raise failure('private audit/storage diagnostic')

    monkeypatch.setattr(audit, 'record', unavailable)
    response = client.post('/admin/elections/new', data={'title': 'Must not execute'})
    assert response.status_code == 503
    assert b'private audit/storage diagnostic' not in response.data
    assert response.headers['Cache-Control'] == 'no-store'
    assert business_state(app) == before
