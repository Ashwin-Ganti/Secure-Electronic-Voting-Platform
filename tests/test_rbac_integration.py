from tests.ballot_helpers import ballot_post, prepare_ballot
"""SEC-04 integration with existing sessions, ownership and security services."""
from datetime import timedelta
import json

import pytest

from evp.cli import DEMO_CARD_CODES
from evp.extensions import db
from evp.models import AuditLog, Election, User, VoterRegistryLink
from evp.security import permissions
from evp.security.permissions import Permission as P, RoutePolicy
from evp.services import approvals, audit, ballot_submission, registry, voting
from evp.services.ballot_integrity import new_nonce
from tests.ballot_helpers import review_fields
from tests.conftest import complete_mfa
from tests.test_password_policy import set_existing_password
from tests.test_rbac_routes import ADMIN, business_state
from tests.test_session_timeouts import account, clock, stored, token_for


def user(name):
    return db.session.scalar(db.select(User).where(User.username == name))


def remove_permission(monkeypatch, role, permission):
    grants = dict(permissions.ROLE_PERMISSIONS)
    grants[role] = grants[role] - {permission}
    monkeypatch.setattr(permissions, 'ROLE_PERMISSIONS', grants)


@pytest.mark.parametrize('role,seconds,permission', [
    ('admin', 180, P.ADMIN_DASHBOARD_READ), ('voter', 600, P.VOTER_DASHBOARD_READ),
])
@pytest.mark.parametrize('expired', [False, True])
def test_declared_route_without_legacy_marker_obeys_session_policy(
        app, client, login, clock, monkeypatch, role, seconds, permission, expired):
    calls = []
    app.add_url_rule('/rbac-session', 'rbac_session', lambda: calls.append(True) or 'OK')
    monkeypatch.setattr(permissions, 'ROUTE_POLICIES', {
        **permissions.ROUTE_POLICIES, 'rbac_session': {'GET': RoutePolicy(permission=permission)},
    })
    login(*account(role))
    token = token_for(client)
    clock['now'] += timedelta(seconds=seconds if expired else 1)
    response = client.get('/rbac-session')
    assert response.status_code == (302 if expired else 200)
    assert calls == ([] if expired else [True])
    activity, revoked = stored(app, token)
    if expired:
        assert response.headers['Location'] == '/login'
        assert revoked is not None
    else:
        assert activity == clock['now'] and revoked is None


def test_permission_denial_and_public_options_do_not_extend_session(app, client, login, clock, monkeypatch):
    login(*ADMIN)
    token = token_for(client)
    before = stored(app, token)
    clock['now'] += timedelta(seconds=1)
    remove_permission(monkeypatch, 'admin', P.ADMIN_DASHBOARD_READ)
    assert client.get('/admin/').status_code == 403
    for path in ('/admin/', '/password', '/'):
        assert client.options(path).status_code == 200
    assert stored(app, token) == before


def test_pending_mfa_cannot_execute_admin_mutation(app, client):
    response = client.post('/login', data={'username': ADMIN[0], 'password': ADMIN[1]})
    assert response.headers['Location'] == '/mfa'
    before = business_state(app)
    response = client.post('/admin/elections/new', data={'title': 'Pending MFA election'})
    assert response.status_code == 302 and response.headers['Location'] == '/login'
    assert business_state(app) == before
    assert complete_mfa(app, client, ADMIN[0]).status_code == 200
    assert client.post('/admin/elections/new', data={'title': 'Completed MFA election'}).status_code == 302
    with app.app_context():
        assert db.session.scalar(db.select(Election).where(Election.title == 'Completed MFA election')) is not None


def test_weak_password_restriction_precedes_permission_and_csrf(app, client, login, monkeypatch):
    set_existing_password(app, 'oldweak', ADMIN[0])
    assert login(ADMIN[0], 'oldweak').request.path == '/password'
    remove_permission(monkeypatch, 'admin', P.ADMIN_ELIGIBILITY_REVIEW)
    before = business_state(app)
    response = client.post('/admin/voters/3/eligibility', data={'action': 'approve', 'election_id': 1})
    assert response.status_code == 302 and response.headers['Location'] == '/password'
    assert business_state(app) == before
    assert client.get('/password').status_code == 200


def test_authorised_admin_still_requires_registry_csrf(app, client, login, form_post):
    login(*ADMIN)
    before = business_state(app)
    data = {'action': 'approve', 'election_id': '1'}
    assert client.post('/admin/voters/3/eligibility', data=data).status_code == 403
    assert business_state(app) == before
    response = form_post('/admin/voters/3', action='/admin/voters/3/eligibility', data=data)
    assert response.status_code == 302
    login('demo-voter2', 'TEST-ONLY-long-voter2-pass')
    assert client.get('/voter/elections/1').status_code == 200


def test_voter_card_target_is_authenticated_owner(app, client, login, form_post):
    login('demo-voter3', 'TEST-ONLY-long-voter3-pass')
    with app.app_context():
        owner_id, other_id = user('demo-voter3').id, user('demo-voter1').id
        other_card = db.session.get(VoterRegistryLink, other_id).elector_reference
    response = form_post('/voter/card', data={
        'user_id': other_id, 'role': 'admin', 'approved': 'true',
        'elector_reference': 'DEMO-ELECTOR-004',
        'verification_code': DEMO_CARD_CODES['DEMO-ELECTOR-004'],
    })
    assert response.status_code == 302
    with app.app_context():
        assert db.session.get(VoterRegistryLink, owner_id).elector_reference == 'DEMO-ELECTOR-004'
        assert db.session.get(VoterRegistryLink, other_id).elector_reference == other_card
    # A card link grants neither election eligibility nor permission to target others.
    assert client.get('/voter/elections/1').status_code == 403


def test_permission_removal_between_review_and_acceptance_blocks_ballot(app, client, login, monkeypatch):
    login()
    review = ballot_post(client, '/voter/elections/1', data={'rank_1': 1, 'rank_2': 2, 'rank_3': 3})
    envelope = review_fields(review)
    assert set(envelope) == {'payload', 'tag', 'csrf_token', 'authorisation_token'}
    before = business_state(app)
    remove_permission(monkeypatch, 'voter', P.VOTER_BALLOT_SUBMIT)
    assert ballot_post(client, '/voter/elections/1/confirm', data=envelope).status_code == 403
    assert business_state(app) == before


def test_denial_preserves_audit_chain_without_submitted_secrets(app, client, login):
    login()
    token = token_for(client)
    response = client.post('/admin/elections/new?password=query-secret', data={
        'password': 'form-secret', 'verification_code': 'code-secret',
        'payload': 'ballot-secret', 'auth_session_token': token,
    }, headers={'X-Role': 'admin', 'X-Permission': 'header-secret'})
    assert response.status_code == 403
    with app.app_context():
        entry = db.session.scalar(db.select(AuditLog).where(AuditLog.action == 'access.denied'))
        assert entry.outcome == 'denied' and entry.actor_role == 'voter'
        assert json.loads(entry.details) == {'path': '/admin/elections/new', 'required_role': 'admin'}
        rows = str(db.session.execute(db.select(AuditLog.__table__)).all())
        assert all(secret not in rows for secret in (
            'query-secret', 'form-secret', 'code-secret', 'ballot-secret', 'header-secret', token,
        ))
        assert audit.verify_chain().ok


@pytest.mark.parametrize('operation,permission', [
    ('request', P.ADMIN_STATUS_REQUEST), ('approve', P.ADMIN_APPROVAL_DECIDE),
    ('reject', P.ADMIN_APPROVAL_DECIDE), ('cancel', P.ADMIN_APPROVAL_DECIDE),
    ('release', P.ADMIN_RESULTS_RELEASE), ('review', P.ADMIN_ELIGIBILITY_REVIEW),
    ('link', P.ADMIN_VOTER_CARD_LINK),
])
@pytest.mark.parametrize('actor_kind', ['permission_removed', 'forged_voter', 'missing'])
def test_admin_services_require_stored_actor_and_specific_permission(
        app, monkeypatch, second_admin, operation, permission, actor_kind):
    with app.app_context():
        admin = user('demo-admin')
        election = db.session.get(Election, 1)
        pending = approvals.request_status_change(election, 'closed', admin)
        election.status = 'closed' if operation == 'release' else 'open'
        db.session.commit()
        if actor_kind == 'permission_removed':
            actor = user('demo-admin2') if operation in ('approve', 'reject') else admin
            remove_permission(monkeypatch, 'admin', permission)
        elif actor_kind == 'forged_voter':
            actor = User(id=user('demo-voter1').id, role='admin', username='forged')
        else:
            actor = None
        target = user('demo-voter3')
        calls = {
            'request': lambda: approvals.request_status_change(election, 'draft', actor),
            'approve': lambda: approvals.approve(pending, actor),
            'reject': lambda: approvals.reject(pending, actor),
            'cancel': lambda: approvals.cancel(pending, actor),
            'release': lambda: voting.release_election_results(actor, election),
            'review': lambda: registry.review_voter_eligibility(actor, target, election, approved=True),
            'link': lambda: registry.link_voter_card(actor, target, 'DEMO-ELECTOR-004',
                                                   DEMO_CARD_CODES['DEMO-ELECTOR-004']),
        }
        before = business_state(app)
        with pytest.raises((approvals.ApprovalError, registry.RegistryValidationError, PermissionError)):
            calls[operation]()
        db.session.rollback()
        assert business_state(app) == before


@pytest.mark.parametrize('operation,permission', [('prepare', P.VOTER_BALLOT_REVIEW), ('accept', P.VOTER_BALLOT_SUBMIT)])
def test_ballot_service_checks_specific_permission_under_existing_lock(app, monkeypatch, operation, permission):
    with app.app_context():
        voter_id = user('demo-voter1').id
        binding = new_nonce()
        envelope, _ = prepare_ballot(voter_id, 1, [1, 2, 3], binding)
        before = business_state(app)
        remove_permission(monkeypatch, 'voter', permission)
        with pytest.raises(ballot_submission.BallotConflict, match='Only voters'):
            if operation == 'prepare':
                prepare_ballot(voter_id, 1, [1, 2, 3], binding)
            else:
                ballot_submission.accept_ballot(voter_id, 1, **envelope, session_binding=binding)
        assert business_state(app) == before
