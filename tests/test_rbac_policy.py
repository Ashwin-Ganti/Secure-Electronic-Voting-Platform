"""SEC-04 checkpoint 1: decisions and actual Flask policy inventory.

These tests do not claim HTTP enforcement of the new policy yet. Unknown-role
principals are lightweight test objects: no SQLite constraints are disabled.
"""
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from evp import create_app
from evp.security.permissions import (
    Access, Permission as P, ROLE_PERMISSIONS, ROUTE_POLICIES, RoutePolicy,
    can_access_route, has_permission, role_has_permission, route_policy,
)


@pytest.fixture
def policy_app(tmp_path):
    # Route introspection needs no seeded records or actual database connection.
    return create_app({
        'TESTING': True, 'SECRET_KEY': 'rbac-policy-test-only-secret',
        'SQLALCHEMY_DATABASE_URI': f'sqlite:///{tmp_path / "application.sqlite"}',
        'SQLALCHEMY_BINDS': {'registry': f'sqlite:///{tmp_path / "registry.sqlite"}'},
    })


@pytest.mark.parametrize('role,permission,allowed', [
    ('voter', P.VOTER_DASHBOARD_READ, True),
    ('voter', P.VOTER_CARD_LINK, True),
    ('voter', P.VOTER_BALLOT_SUBMIT, True),
    ('voter', P.VOTER_RESULTS_READ, True),
    ('voter', P.ADMIN_DASHBOARD_READ, False),
    ('voter', P.ADMIN_ELECTION_CREATE, False),
    ('voter', P.ADMIN_ELIGIBILITY_REVIEW, False),
    ('admin', P.ADMIN_DASHBOARD_READ, True),
    ('admin', P.ADMIN_ELECTION_CREATE, True),
    ('admin', P.ADMIN_CANDIDATE_CREATE, True),
    ('admin', P.ADMIN_APPROVAL_DECIDE, True),
    ('admin', P.ADMIN_RESULTS_RELEASE, True),
    ('admin', P.ADMIN_AUDIT_READ, True),
    ('admin', P.ADMIN_ALERT_ACKNOWLEDGE, True),
    ('admin', P.VOTER_DASHBOARD_READ, False),
    ('admin', P.VOTER_BALLOT_SUBMIT, False),
    ('admin', P.VOTER_CARD_LINK, False),
    ('voter', P.ACCOUNT_PASSWORD_UPDATE, True),
    ('admin', P.ACCOUNT_PASSWORD_UPDATE, True),
])
def test_explicit_role_permission_decisions(role, permission, allowed):
    user = SimpleNamespace(id=1, role=role)
    assert role_has_permission(role, permission) is allowed
    assert has_permission(user, permission, mfa_verified=True) is allowed


@pytest.mark.parametrize('role', ['unknown_role', 'mfa_pending', 'ADMIN', 'Voter', '', None, [], {}])
@pytest.mark.parametrize('permission', [P.ADMIN_DASHBOARD_READ, P.VOTER_BALLOT_SUBMIT,
                                        P.ACCOUNT_PASSWORD_UPDATE])
def test_unknown_missing_or_malformed_roles_deny(role, permission):
    assert not role_has_permission(role, permission)
    assert not has_permission(SimpleNamespace(id=1, role=role), permission, mfa_verified=True)


@pytest.mark.parametrize('permission', [None, '', '*', 'admin.future_operation',
                                        'ADMIN_DASHBOARD_READ', [], {}, 1])
@pytest.mark.parametrize('role', ['voter', 'admin'])
def test_unknown_missing_or_malformed_permissions_deny(role, permission):
    assert not has_permission(SimpleNamespace(id=1, role=role), permission, mfa_verified=True)


@pytest.mark.parametrize('role,permission', [
    ('voter', P.VOTER_BALLOT_SUBMIT), ('admin', P.ADMIN_DASHBOARD_READ),
])
@pytest.mark.parametrize('verified', [False, None, '', 'true', 1])
def test_required_mfa_must_be_completed(role, permission, verified):
    assert not has_permission(SimpleNamespace(id=1, role=role), permission, mfa_verified=verified)


@pytest.mark.parametrize('user', [None, SimpleNamespace(id=None, role='admin'),
    SimpleNamespace(id=0, role='admin'), SimpleNamespace(id=-1, role='admin'),
    SimpleNamespace(id=True, role='admin'), SimpleNamespace(id=1)])
def test_missing_authenticated_principal_denies(user):
    assert not has_permission(user, P.ADMIN_DASHBOARD_READ, mfa_verified=True)


def test_canonical_permission_string_is_accepted():
    assert has_permission(SimpleNamespace(id=1, role='admin'),
                          'admin.dashboard.read', mfa_verified=True)


def test_permission_and_route_declarations_are_immutable():
    with pytest.raises(TypeError):
        ROLE_PERMISSIONS['unknown_role'] = frozenset(P)
    with pytest.raises(AttributeError):
        ROLE_PERMISSIONS['voter'].add(P.ADMIN_DASHBOARD_READ)
    with pytest.raises(TypeError):
        ROUTE_POLICIES['admin.future'] = {}
    with pytest.raises(TypeError):
        ROUTE_POLICIES['admin.dashboard']['GET'] = RoutePolicy(access=Access.PUBLIC)


def test_every_registered_route_and_method_has_an_explicit_policy(policy_app):
    registered = {(rule.endpoint, method)
                  for rule in policy_app.url_map.iter_rules() for method in rule.methods}
    classified = {(endpoint, method) for endpoint, methods in ROUTE_POLICIES.items()
                  for method in methods}
    assert registered == classified, {
        'missing_policies': registered - classified,
        'stale_policies': classified - registered,
    }
    used_permissions = set()
    for rule in policy_app.url_map.iter_rules():
        for method in rule.methods:
            policy = route_policy(rule.endpoint, method)
            if policy.access is Access.AUTOMATIC_OPTIONS:
                assert method == 'OPTIONS' and rule.provide_automatic_options
            elif policy.access is Access.PERMISSION:
                assert isinstance(policy.permission, P)
                assert any(role_has_permission(role, policy.permission) for role in ROLE_PERMISSIONS)
                used_permissions.add(policy.permission)
        if 'HEAD' in rule.methods:
            assert route_policy(rule.endpoint, 'HEAD') == route_policy(rule.endpoint, 'GET')
    assert used_permissions == set(P)


def test_documented_inventory_matches_registered_paths_and_methods(policy_app):
    document = (Path(__file__).resolve().parents[1] / 'SEC04_POLICY.md').read_text()
    documented = {
        endpoint: (path, frozenset(methods.strip().split(', ')))
        for endpoint, path, methods in re.findall(
            r'^\| `([^`]+)` \| `([^`]+)` \| ([^|]+) \|', document, re.MULTILINE)
    }
    actual = {rule.endpoint: (rule.rule, frozenset(rule.methods - {'HEAD', 'OPTIONS'}))
              for rule in policy_app.url_map.iter_rules()}
    assert documented == actual


def test_only_explicit_public_workflows_have_public_application_methods():
    public = {endpoint for endpoint, methods in ROUTE_POLICIES.items()
              if any(policy.access is Access.PUBLIC for policy in methods.values())}
    assert public == {'index', 'static', 'auth.login', 'auth.register', 'auth.forgot_password',
                      'auth.mfa_verify', 'auth.mfa_setup', 'auth.logout', 'voter.verify_receipt', 'health.live', 'health.ready'}


@pytest.mark.parametrize('endpoint,method', [
    ('index', 'GET'), ('static', 'GET'), ('static', 'HEAD'),
    ('health.live', 'GET'), ('health.live', 'HEAD'),
    ('health.ready', 'GET'), ('health.ready', 'HEAD'),
    ('auth.login', 'GET'), ('auth.login', 'POST'),
    ('auth.register', 'GET'), ('auth.register', 'POST'),
    ('auth.forgot_password', 'GET'), ('auth.forgot_password', 'HEAD'),
    ('auth.forgot_password', 'POST'),
    ('voter.verify_receipt', 'GET'), ('voter.verify_receipt', 'HEAD'),
    ('voter.verify_receipt', 'POST'),
    ('auth.mfa_verify', 'POST'), ('auth.mfa_setup', 'GET'), ('auth.logout', 'POST'),
])
def test_public_workflow_decisions_allow_anonymous_and_pending_mfa(endpoint, method):
    assert can_access_route(None, endpoint, method)
    assert can_access_route(SimpleNamespace(id=1, role='admin'), endpoint, method,
                            mfa_verified=False)


@pytest.mark.parametrize('role', ['voter', 'admin'])
def test_password_permissions_support_restricted_authenticated_accounts(role):
    user = SimpleNamespace(id=1, role=role)
    assert can_access_route(user, 'auth.change_password', 'GET', mfa_verified=True)
    assert can_access_route(user, 'auth.change_password', 'POST', mfa_verified=True)
    assert not can_access_route(None, 'auth.change_password', 'GET')
    assert not can_access_route(user, 'auth.change_password', 'POST', mfa_verified=False)
    # The factory still confines weak-password sessions to update/logout. This
    # helper grants no exemption from that independent password-policy guard.


@pytest.mark.parametrize('endpoint,method,permission', [
    ('voter.card', 'GET', P.VOTER_CARD_READ),
    ('voter.card', 'POST', P.VOTER_CARD_LINK),
    ('voter.election_detail', 'GET', P.VOTER_BALLOT_READ),
    ('voter.election_detail', 'POST', P.VOTER_BALLOT_REVIEW),
    ('voter.confirm_ballot', 'POST', P.VOTER_BALLOT_SUBMIT),
])
def test_voter_operations_have_specific_method_permissions(endpoint, method, permission):
    assert route_policy(endpoint, method).permission is permission
    assert can_access_route(SimpleNamespace(id=1, role='voter'), endpoint, method, mfa_verified=True)
    assert not can_access_route(SimpleNamespace(id=2, role='admin'), endpoint, method, mfa_verified=True)


@pytest.mark.parametrize('endpoint,method', [
    (None, 'GET'), ('admin.future', 'POST'), ('voter.future', 'GET'),
    ('admin.dashboard', 'DELETE'), ('auth.logout', 'GET'), ('index', 'POST'),
    ('admin.dashboard', None), ([], 'GET'), ('admin.dashboard', {}),
])
def test_unclassified_endpoints_and_methods_deny_even_administrators(endpoint, method):
    assert route_policy(endpoint, method) is None
    assert not can_access_route(SimpleNamespace(id=1, role='admin'), endpoint, method,
                                mfa_verified=True, automatic_options=True)


def test_new_registered_admin_endpoint_gets_no_implicit_permission(policy_app):
    policy_app.add_url_rule('/admin/future', 'admin.future', lambda: 'unreviewed', methods=['POST'])
    rule = next(rule for rule in policy_app.url_map.iter_rules() if rule.endpoint == 'admin.future')
    for method in rule.methods:
        assert not can_access_route(SimpleNamespace(id=1, role='admin'), rule.endpoint,
                                    method, mfa_verified=True, automatic_options=True)


def test_options_metadata_is_distinct_from_authorising_an_explicit_handler():
    assert can_access_route(None, 'admin.dashboard', 'OPTIONS', automatic_options=True)
    assert not can_access_route(None, 'admin.dashboard', 'OPTIONS', automatic_options=False)
    assert not can_access_route(None, 'admin.future', 'OPTIONS', automatic_options=True)
    assert not can_access_route(None, 'admin.dashboard', 'POST', automatic_options=True)


def test_empty_or_unknown_protected_permission_declaration_denies(monkeypatch):
    # Exercise malformed/missing declarations, not only unknown route names.
    monkeypatch.setattr('evp.security.permissions.ROUTE_POLICIES', {
        'admin.empty': {'POST': RoutePolicy()},
        'admin.unknown': {'POST': RoutePolicy(permission='admin.unmapped')},
        'admin.ambiguous': {'POST': RoutePolicy(access=Access.PUBLIC,
                                               permission=P.ADMIN_ELECTION_CREATE)},
    })
    user = SimpleNamespace(id=1, role='admin')
    for endpoint in ('admin.empty', 'admin.unknown', 'admin.ambiguous'):
        assert not can_access_route(user, endpoint, 'POST', mfa_verified=True)
