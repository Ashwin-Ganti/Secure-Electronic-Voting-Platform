"""SEC-04 explicit role permissions and endpoint/method policy.

The central request guard applies these decisions after the existing identity,
session and password restrictions. Other callers must resolve the trusted
database user and validate authentication/session restrictions first.
Permission grants never substitute for SEC-01 or object/business validation.
"""

from dataclasses import dataclass
from enum import Enum, StrEnum
from types import MappingProxyType

from ..services.mfa import requires_mfa


class Permission(StrEnum):
    ACCOUNT_PASSWORD_READ = "account.password.read"
    ACCOUNT_PASSWORD_UPDATE = "account.password.update"

    VOTER_DASHBOARD_READ = "voter.dashboard.read"
    VOTER_CARD_READ = "voter.card.read"
    VOTER_CARD_LINK = "voter.card.link"
    VOTER_BALLOT_READ = "voter.ballot.read"
    VOTER_BALLOT_REVIEW = "voter.ballot.review"
    VOTER_BALLOT_SUBMIT = "voter.ballot.submit"
    VOTER_CONFIRMATION_READ = "voter.confirmation.read"
    VOTER_RESULTS_READ = "voter.results.read"

    ADMIN_DASHBOARD_READ = "admin.dashboard.read"
    ADMIN_ELECTION_CREATE = "admin.election.create"
    ADMIN_ELECTION_READ = "admin.election.read"
    ADMIN_CANDIDATE_CREATE = "admin.candidate.create"
    ADMIN_STATUS_REQUEST = "admin.election.status.request"
    ADMIN_APPROVAL_READ = "admin.approval.read"
    ADMIN_APPROVAL_DECIDE = "admin.approval.decide"
    ADMIN_VOTER_READ = "admin.voter.read"
    ADMIN_VOTER_CARD_LINK = "admin.voter.card.link"
    ADMIN_ELIGIBILITY_REVIEW = "admin.voter.eligibility.review"
    ADMIN_RESULTS_READ = "admin.results.read"
    ADMIN_RESULTS_RELEASE = "admin.results.release"
    ADMIN_AUDIT_READ = "admin.audit.read"
    ADMIN_ALERT_READ = "admin.alert.read"
    ADMIN_ALERT_ACKNOWLEDGE = "admin.alert.acknowledge"


_ACCOUNT_PERMISSIONS = frozenset({
    Permission.ACCOUNT_PASSWORD_READ, Permission.ACCOUNT_PASSWORD_UPDATE,
})

# SEC-04 — Explicit grants only: no wildcard, blueprint-derived permissions or
# automatic grants for new enum members. Administrators are not ballot voters.
ROLE_PERMISSIONS = MappingProxyType({
    "voter": _ACCOUNT_PERMISSIONS | frozenset({
        Permission.VOTER_DASHBOARD_READ,
        Permission.VOTER_CARD_READ, Permission.VOTER_CARD_LINK,
        Permission.VOTER_BALLOT_READ, Permission.VOTER_BALLOT_REVIEW,
        Permission.VOTER_BALLOT_SUBMIT, Permission.VOTER_CONFIRMATION_READ,
        Permission.VOTER_RESULTS_READ,
    }),
    "admin": _ACCOUNT_PERMISSIONS | frozenset({
        Permission.ADMIN_DASHBOARD_READ, Permission.ADMIN_ELECTION_CREATE,
        Permission.ADMIN_ELECTION_READ, Permission.ADMIN_CANDIDATE_CREATE,
        Permission.ADMIN_STATUS_REQUEST, Permission.ADMIN_APPROVAL_READ,
        Permission.ADMIN_APPROVAL_DECIDE, Permission.ADMIN_VOTER_READ,
        Permission.ADMIN_VOTER_CARD_LINK, Permission.ADMIN_ELIGIBILITY_REVIEW,
        Permission.ADMIN_RESULTS_READ, Permission.ADMIN_RESULTS_RELEASE,
        Permission.ADMIN_AUDIT_READ, Permission.ADMIN_ALERT_READ,
        Permission.ADMIN_ALERT_ACKNOWLEDGE,
    }),
})


def role_has_permission(role, permission):
    """Pure role decision; neither a role label nor this helper authenticates.

    Exact names are required. Reject malformed/unhashable values as well as
    missing roles/permissions instead of allowing fallback access.
    """
    if not isinstance(role, str) or not isinstance(permission, str):
        return False
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


def has_permission(user, permission, *, mfa_verified=False):
    """Evaluate a trusted resolved user, with existing MFA state supplied by caller.

    Pending MFA has no authenticated g.user and receives no permission. The
    defensive verified-state check also refuses a user object without completed
    required MFA. This does not verify passwords, TOTP or session deadlines.
    """
    if user is None:
        return False
    user_id = getattr(user, "id", None)
    if type(user_id) is not int or user_id <= 0:
        return False
    if not role_has_permission(getattr(user, "role", None), permission):
        return False
    return not requires_mfa(user) or mfa_verified is True


class Access(Enum):
    PUBLIC = "public"
    PERMISSION = "permission"
    AUTOMATIC_OPTIONS = "automatic_options"


@dataclass(frozen=True)
class RoutePolicy:
    # An empty declaration denies, rather than accidentally becoming public.
    access: Access = Access.PERMISSION
    permission: Permission | None = None


_PUBLIC = RoutePolicy(access=Access.PUBLIC)
_AUTOMATIC_OPTIONS = RoutePolicy(access=Access.AUTOMATIC_OPTIONS)


def _get(policy):
    # HEAD has the same permission as GET. OPTIONS grants only Flask's
    # automatic metadata response, never an explicitly implemented handler.
    return MappingProxyType({"GET": policy, "HEAD": policy, "OPTIONS": _AUTOMATIC_OPTIONS})


def _post(policy):
    return MappingProxyType({"POST": policy, "OPTIONS": _AUTOMATIC_OPTIONS})


def _get_post(get_policy, post_policy):
    return MappingProxyType({**_get(get_policy), "POST": post_policy})


# SEC-04 — Every endpoint and application method is named. A new route/method
# has no policy and denies by default, even under an existing admin blueprint.
ROUTE_POLICIES = MappingProxyType({
    "index": _get(_PUBLIC),
    "static": _get(_PUBLIC),
    # SEC-19 — Monitoring is public and never grants authenticated activity.
    "health.live": _get(_PUBLIC),
    "health.ready": _get(_PUBLIC),
    "auth.login": _get_post(_PUBLIC, _PUBLIC),
    "auth.register": _get_post(_PUBLIC, _PUBLIC),
    # SEC-04 / FEA-005 — Recovery must be reachable before authentication.
    # Public routing retains the handler's CSRF, TOTP and password-policy checks.
    "auth.forgot_password": _get_post(_PUBLIC, _PUBLIC),
    "auth.mfa_verify": _get_post(_PUBLIC, _PUBLIC),
    "auth.mfa_setup": _get_post(_PUBLIC, _PUBLIC),
    # Logout must remain available to anonymous and MFA-pending browsers too.
    "auth.logout": _post(_PUBLIC),
    "auth.change_password": _get_post(
        RoutePolicy(permission=Permission.ACCOUNT_PASSWORD_READ),
        RoutePolicy(permission=Permission.ACCOUNT_PASSWORD_UPDATE)),
    "voter.dashboard": _get(RoutePolicy(permission=Permission.VOTER_DASHBOARD_READ)),
    # SEC-04 / SEC-18 — Receipt lookup is public by design; a voter blueprint
    # name does not make this an authenticated ballot or administration operation.
    "voter.verify_receipt": _get_post(_PUBLIC, _PUBLIC),
    "voter.card": _get_post(
        RoutePolicy(permission=Permission.VOTER_CARD_READ),
        RoutePolicy(permission=Permission.VOTER_CARD_LINK)),
    "voter.election_detail": _get_post(
        RoutePolicy(permission=Permission.VOTER_BALLOT_READ),
        RoutePolicy(permission=Permission.VOTER_BALLOT_REVIEW)),
    "voter.confirm_ballot": _post(RoutePolicy(permission=Permission.VOTER_BALLOT_SUBMIT)),
    "voter.confirmation": _get(RoutePolicy(permission=Permission.VOTER_CONFIRMATION_READ)),
    "voter.results": _get(RoutePolicy(permission=Permission.VOTER_RESULTS_READ)),
    "admin.dashboard": _get(RoutePolicy(permission=Permission.ADMIN_DASHBOARD_READ)),
    "admin.create_election": _get_post(
        RoutePolicy(permission=Permission.ADMIN_ELECTION_CREATE),
        RoutePolicy(permission=Permission.ADMIN_ELECTION_CREATE)),
    "admin.manage_election": _get(RoutePolicy(permission=Permission.ADMIN_ELECTION_READ)),
    "admin.create_candidate": _get_post(
        RoutePolicy(permission=Permission.ADMIN_CANDIDATE_CREATE),
        RoutePolicy(permission=Permission.ADMIN_CANDIDATE_CREATE)),
    "admin.change_status": _post(RoutePolicy(permission=Permission.ADMIN_STATUS_REQUEST)),
    "admin.approval_list": _get(RoutePolicy(permission=Permission.ADMIN_APPROVAL_READ)),
    "admin.decide_approval": _post(RoutePolicy(permission=Permission.ADMIN_APPROVAL_DECIDE)),
    "admin.voters": _get(RoutePolicy(permission=Permission.ADMIN_VOTER_READ)),
    "admin.voter_detail": _get(RoutePolicy(permission=Permission.ADMIN_VOTER_READ)),
    "admin.link_card": _post(RoutePolicy(permission=Permission.ADMIN_VOTER_CARD_LINK)),
    "admin.review_eligibility": _post(RoutePolicy(permission=Permission.ADMIN_ELIGIBILITY_REVIEW)),
    "admin.results": _get(RoutePolicy(permission=Permission.ADMIN_RESULTS_READ)),
    "admin.release_results": _post(RoutePolicy(permission=Permission.ADMIN_RESULTS_RELEASE)),
    "admin.audit_log": _get(RoutePolicy(permission=Permission.ADMIN_AUDIT_READ)),
    "admin.alert_list": _get(RoutePolicy(permission=Permission.ADMIN_ALERT_READ)),
    "admin.acknowledge_alert": _post(RoutePolicy(permission=Permission.ADMIN_ALERT_ACKNOWLEDGE)),
})


def route_policy(endpoint, method):
    """Return an explicit declaration, or None (deny) for unclassified input."""
    if not isinstance(endpoint, str) or not isinstance(method, str):
        return None
    return ROUTE_POLICIES.get(endpoint, {}).get(method.upper())


def can_access_route(user, endpoint, method, *, mfa_verified=False, automatic_options=False):
    """Reusable policy decision, without request side effects or database writes.

    For OPTIONS, the caller must supply the matched Flask rule's trusted
    provide_automatic_options flag. Explicit OPTIONS handlers require a policy
    of their own. Public auth workflows retain their own pending-MFA, card,
    CSRF and credential checks; public classification does not bypass those.
    """
    policy = route_policy(endpoint, method)
    if policy is None:
        return False
    if policy.access is Access.PUBLIC:
        return policy.permission is None
    if policy.access is Access.AUTOMATIC_OPTIONS:
        return policy.permission is None and automatic_options is True
    if policy.access is not Access.PERMISSION:
        return False
    return has_permission(user, policy.permission, mfa_verified=mfa_verified)
