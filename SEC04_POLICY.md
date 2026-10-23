# SEC-04 role-based access control — Issue #11

Requirement: server-side deny-by-default access so users perform only functions
permitted by their assigned role. Priority High; complexity Medium.

## Selected Part Two solution and architecture

`evp/security/permissions.py` defines an immutable static role-permission map,
explicit endpoint/method classification and reusable decision helpers. It adds
no database schema, dependency, role or IAM system. Central HTTP enforcement in
`evp/security/enforcement.py` now runs after the factory's authentication,
session and password guards, before blueprint handlers, view decorators and
privileged side effects. Missing policies deny at runtime, including for new
routes with no decorator. The old role decorators retain only expected-role
audit metadata; they no longer implement a second authorisation policy.
Static permission grants keep the two existing roles and make each new
operation require an explicit policy review. Template visibility, blueprint
membership and client role claims grant no authority.

```mermaid
flowchart TD
    A[Matched HTTP request] --> B[Resolve stored user and credential/MFA state]
    B --> C[SEC-05 server session validity]
    C --> D[Required password update restriction]
    D --> E[SEC-04 endpoint and method permission]
    E --> F[Existing CSRF validation where implemented]
    F --> G[SEC-01 eligibility and object/business checks]
    G --> H[Operation and existing audit/transaction rules]
```

This is the actual factory order: the existing credential/MFA binding check
precedes session evaluation; password restrictions follow session validity.
Explicit public routes may have no authenticated user, but retain their own
authentication, pending-MFA, registration and form validations. Unmatched URLs
and unsupported methods retain Flask's 404/405 handling.

## Role-permission matrix

Anonymous visitors and pending-MFA browsers have only explicit public access.
Unknown roles have no protected grants. Both recognised roles must complete
their existing MFA and satisfy session/password restrictions.

| Permission | Voter | Administrator |
| --- | --- | --- |
| `account.password.read` | Own account | Own account |
| `account.password.update` | Own account | Own account |
| `voter.dashboard.read` | Yes | No |
| `voter.card.read` | Own account | No |
| `voter.card.link` | Own account | No |
| `voter.ballot.read` | Plus SEC-01 | No |
| `voter.ballot.review` | Plus SEC-01/SEC08 | No |
| `voter.ballot.submit` | Plus SEC-01/SEC-02/SEC08 | No |
| `voter.confirmation.read` | Own participation | No |
| `voter.results.read` | Released, verified results | No |
| `admin.dashboard.read` | No | Yes |
| `admin.election.create` | No | Yes |
| `admin.election.read` | No | Yes |
| `admin.candidate.create` | No | Existing candidate freeze rules |
| `admin.election.status.request` | No | SEC13 request only |
| `admin.approval.read` | No | Yes |
| `admin.approval.decide` | No | SEC13 requester/decider rules |
| `admin.voter.read` | No | Yes |
| `admin.voter.card.link` | No | Verified assisted linking |
| `admin.voter.eligibility.review` | No | SEC-01 authority/demographic rules |
| `admin.results.read` | No | Verified results |
| `admin.results.release` | No | SEC17 closed election and SEC08 verification |
| `admin.audit.read` | No | Existing chain verification |
| `admin.alert.read` | No | Yes |
| `admin.alert.acknowledge` | No | Yes |

## Permission decisions

- The stored `User.role` remains exactly `voter` or `admin`. Unknown/missing
  roles receive no protected permissions; there is no default voter role.
- Grants are explicit. Adding an enum member or admin endpoint grants nothing
  automatically. Administrators have no voter ballot/card/dashboard permission.
- Both roles have `account.password.read` and `account.password.update` for
  their own password workflow. No other account-editing operation exists.
- `role_has_permission` evaluates only a trusted role/permission pair.
  `has_permission` additionally requires a resolved user ID and completed MFA
  where the existing MFA service requires it (currently both roles).
- MFA pending is authentication state, not a third role. A pending user has no
  authenticated principal and no protected permission.
- `route_policy` returns no declaration for an unknown endpoint or method;
  `can_access_route` denies it. Empty protected declarations and unknown
  permissions also deny. Public access must be explicitly declared.
- GET and HEAD share permission. Automatic OPTIONS is a separate metadata-only
  classification: allow it only when Flask's matched rule supplies
  `provide_automatic_options=True`. Explicit OPTIONS handlers require their own
  reviewed policy. Static assets retain explicit public GET/HEAD access.
- These helpers do not authenticate passwords, verify TOTP, refresh sessions,
  inspect client claims, write audit entries or grant SEC-01 eligibility.

## Complete route inventory and intended policy

There are 30 registered endpoints. Methods below are application methods;
HEAD inherits GET and all current routes provide automatic OPTIONS as above.
Permission names are the exact declarations in the policy module.

| Endpoint | URL | Methods | Policy / expected role |
| --- | --- | --- | --- |
| `health.live` | `/health/live` | GET | Public process liveness; no user lookup or session refresh |
| `health.ready` | `/health/ready` | GET | Public dependency readiness; no user lookup or session refresh |
| `index` | `/` | GET | Public routing entry; existing handler redirects to login/dashboard |
| `static` | `/static/<path:filename>` | GET | Public assets |
| `auth.login` | `/login` | GET, POST | Public authentication flow |
| `auth.register` | `/register` | GET, POST | Public verified synthetic-card registration; existing CSRF and password policy |
| `auth.forgot_password` | `/forgot-password` | GET, POST | Public recovery entry; existing CSRF, authenticator verification and password policy; authenticated users redirect to password update |
| `auth.mfa_verify` | `/mfa` | GET, POST | Public entry to existing server-validated pending-MFA flow |
| `auth.mfa_setup` | `/mfa/setup` | GET, POST | Public entry to existing server-validated pending-MFA enrollment |
| `auth.logout` | `/logout` | POST | Public session termination, including anonymous/pending-MFA browsers |
| `auth.change_password` | `/password` | GET, POST | `account.password.read` / `account.password.update`; voter or admin, own credentials |
| `voter.dashboard` | `/voter/` | GET | `voter.dashboard.read`; voter |
| `voter.verify_receipt` | `/voter/verify` | GET, POST | Public SEC-18 receipt lookup; no voter-role grant required; does not display voter identity or choices |
| `voter.card` | `/voter/card` | GET, POST | `voter.card.read` / `voter.card.link`; voter, own account |
| `voter.election_detail` | `/voter/elections/<int:election_id>` | GET, POST | `voter.ballot.read` / `voter.ballot.review`; voter plus SEC-01 |
| `voter.confirm_ballot` | `/voter/elections/<int:election_id>/confirm` | POST | `voter.ballot.submit`; voter plus SEC-01/SEC-02/SEC08 |
| `voter.confirmation` | `/voter/elections/<int:election_id>/confirmation` | GET | `voter.confirmation.read`; voter, own recorded participation and SEC08 verification |
| `voter.results` | `/voter/elections/<int:election_id>/results` | GET | `voter.results.read`; voter, SEC17 release and SEC08 verification |
| `admin.dashboard` | `/admin/` | GET | `admin.dashboard.read`; admin |
| `admin.create_election` | `/admin/elections/new` | GET, POST | `admin.election.create`; admin |
| `admin.manage_election` | `/admin/elections/<int:election_id>` | GET | `admin.election.read`; admin |
| `admin.create_candidate` | `/admin/elections/<int:election_id>/candidates/new` | GET, POST | `admin.candidate.create`; admin, existing candidate-freeze rule |
| `admin.change_status` | `/admin/elections/<int:election_id>/status` | POST | `admin.election.status.request`; admin, creates SEC13 request |
| `admin.approval_list` | `/admin/approvals` | GET | `admin.approval.read`; admin |
| `admin.decide_approval` | `/admin/approvals/<int:request_id>/<action>` | POST | `admin.approval.decide`; admin, SEC13 approve/reject/cancel ownership rules |
| `admin.voters` | `/admin/voters` | GET | `admin.voter.read`; admin |
| `admin.voter_detail` | `/admin/voters/<int:user_id>` | GET | `admin.voter.read`; admin, voter account required |
| `admin.link_card` | `/admin/voters/<int:user_id>/card` | POST | `admin.voter.card.link`; admin, verified card and CSRF |
| `admin.review_eligibility` | `/admin/voters/<int:user_id>/eligibility` | POST | `admin.voter.eligibility.review`; admin, SEC-01 demographic/authority checks and CSRF |
| `admin.results` | `/admin/elections/<int:election_id>/results` | GET | `admin.results.read`; admin, SEC08 verification |
| `admin.release_results` | `/admin/elections/<int:election_id>/release` | POST | `admin.results.release`; admin, existing SEC17 workflow |
| `admin.audit_log` | `/admin/audit` | GET | `admin.audit.read`; admin, existing chain verification |
| `admin.alert_list` | `/admin/alerts` | GET | `admin.alert.read`; admin |
| `admin.acknowledge_alert` | `/admin/alerts/<int:alert_id>/acknowledge` | POST | `admin.alert.acknowledge`; admin |

"Public" classifies the RBAC boundary only. It does not exempt authentication
flows from their existing credential, pending-MFA, session, card or CSRF checks.
Logout remains public at this boundary so a partial login can be cleared.
The existing central session guard may still reject an expired credential.

## Existing controls and integration

The inspected baseline includes SEC-01, SEC-02, SEC-05, voter/admin MFA, password
policy, SEC08, SEC12, SEC13, SEC14 and SEC17. SEC-05 now uses the central route
classification to identify protected activity, including future explicitly
declared routes without the legacy decorator. Its defaults remain admin 180
seconds and voter 600 seconds. Denials and automatic OPTIONS do not extend
activity. The legacy `required_session_role` marker remains audit metadata only.

The intended request order is authenticated identity and credential/MFA checks,
SEC-05 session validity, password-update restrictions, SEC-04 permission, then
SEC-01 eligibility where applicable and existing operation/object validation.
Weak-password sessions must retain only the existing password-update/logout
flow. Public MFA routes still require server-controlled pending authentication.

Voter card and ballot handlers select ownership from `g.user`. Assisted admin
card linking verifies card credentials. Registry linking/review, SEC13 status
request/decision and SEC17 publication services refresh the stored actor and
check the specific central permission before changes. Ballot review/acceptance
check their respective permissions under the existing SEC-02 write lock before
SEC-01 and SEC08 validations. SEC13 requester/decider boundaries remain intact.
These internal APIs take trusted caller-selected identities; role permission is
not authentication. HTTP MFA, session, password and CSRF checks remain at the
request boundary. No unsigned ballot path or eligibility shortcut is added.

Audit denial integration reuses `access.denied` so the existing SEC14 rule
continues to receive compatible events, without logging credentials, session
tokens, verification codes or ballot choices.

## Coverage checks

`tests/test_rbac_policy.py` tests role/permission decisions, invalid and missing
input, completed-MFA requirements, public/account classifications and immutable
grants. It compares every registered endpoint/method to the declarations and
every documented URL/application method to Flask's actual route map. New or
stale routes/methods fail coverage checks; adding a new admin route cannot
silently inherit a permission. `tests/test_rbac_routes.py` exercises HTTP
enforcement: unauthenticated requests redirect to login, authenticated denials
return 403, and valid requests retain normal behavior. Audit failure returns a
generic 503 without executing the view. Existing `access.denied` events and
SEC14 monitoring remain in use. Denial clears the pending session-activity
marker. Business state remains unchanged; audit/monitoring records are the
intentional exception. Unmatched URLs/methods retain Flask's 404/405 behavior.

`tests/test_rbac_integration.py` covers policy-driven session expiry/activity,
permission denial without session extension, pending MFA, required password
updates, real CSRF submission, authenticated card ownership and service-level
denial for forged actors or removed permissions. Existing SEC-01, SEC-02, SEC08,
MFA, password, session, audit, approval and publication regression suites remain
the source of detailed checks for those controls.

`tests/test_rbac_security.py` adds 102 adversarial HTTP cases: removal of the
specific grant for every protected GET/POST operation, client role/permission
claims in query/form/header/cookie/session extras, unsupported loaded roles,
pending MFA on every administrator operation, malformed MFA flags, malformed
route policies, permission checks before eligibility/submission, and password
ownership. Protected form tests submit genuine rendered CSRF tokens so a
missing token cannot mask a missing permission check.

## HTTP denial and audit behavior

| Condition | Response / effect |
| --- | --- |
| Anonymous protected request | Existing 302 redirect to `/login` |
| Pending MFA | No authenticated principal; protected access redirects to login; pending MFA workflow can still be completed |
| Invalid/expired server session | Session retired/cleared, protected request redirected to login; no view execution |
| Unsupported persisted role | SEC-05 invalidates the session; SEC-04 grants no permissions independently |
| Weak-password restriction | Redirect to `/password` before unrelated protected operations |
| Authenticated but missing permission / unmapped policy | 403 and existing `access.denied` event; no protected business mutation or session extension |
| Audit/storage failure during denial | Generic 503; never fall back to view execution |
| Unknown URL / unsupported HTTP method | Existing 404 / 405 |

Denial audit details retain only the path and legacy expected-role metadata.
They do not copy query strings, form data, headers, session bearer values,
passwords, card codes, TOTP secrets/codes or ballot choices. Existing SEC12
chain protection and SEC14 monitoring are reused. Security audit/alert writes
and invalid-session retirement are intentional effects of denial, distinct
from unchanged election, registry, account and ballot business data.

## Acceptance-criteria traceability

AC1–AC4 are the original Issue #11 criteria; AC5–AC12 are the additional task
criteria. Evidence below names executed automated tests, not inferred template
behavior. The tests perform real HTTP requests and snapshot both database binds.

| Criterion | Implementation / automated evidence |
| --- | --- |
| AC1 — Voter denied admin pages | Central guard; `test_rbac_routes.py::test_admin_operations_deny_direct_requests_before_business_mutation` GET cases |
| AC2 — Direct admin actions denied | Same route matrix POST cases; `test_rbac_security.py::test_client_role_and_permission_claims_cannot_elevate_voter` |
| AC3 — Authorised admin allowed | `test_rbac_routes.py::test_authorised_admin_can_create_and_manage_election_and_candidate`; existing approval/publication workflow tests |
| AC4 — Unknown roles denied | `test_rbac_policy.py::test_unknown_missing_or_malformed_roles_deny`; `test_rbac_security.py::test_unsupported_loaded_role_gets_no_http_privilege` |
| AC5 — Anonymous protected access denied | `test_rbac_routes.py::test_anonymous_protected_voter_and_account_requests_require_login`; anonymous admin matrix |
| AC6 — Permission-specific enforcement | `test_rbac_security.py::test_each_protected_operation_requires_its_specific_grant`; service checks in `test_rbac_integration.py` |
| AC7 — Deny by default | `test_rbac_routes.py::test_new_undecorated_endpoint_denies_by_default`; missing/unknown policy cases; malformed policy cases in `test_rbac_security.py` |
| AC8 — No business mutation on denial | Both-bind snapshots in route, integration and attack matrices; denial never extends session activity |
| AC9 — Existing controls preserved | Full regression suite: eligibility, MFA, passwords, audit, SEC-02 concurrency, SEC-05 lifecycle, SEC08, SEC13 and SEC17; integration tests verify ordering and real CSRF |
| AC10 — Voter ownership | `test_rbac_integration.py::test_voter_card_target_is_authenticated_owner`; `test_rbac_security.py::test_password_update_cannot_target_another_account` |
| AC11 — Pending MFA denied | `test_rbac_security.py::test_pending_mfa_blocks_every_admin_operation`; `test_rbac_integration.py::test_pending_mfa_cannot_execute_admin_mutation` verifies completion restores permitted access |
| AC12 — Public usability | `test_rbac_routes.py::test_public_login_registration_assets_and_routing_defaults_remain_usable`; existing registration and MFA login tests |

## Manual verification

Use fictional demo accounts and the setup instructions in README. Complete the
existing TOTP enrollment/challenge and any required password replacement before
testing an authenticated role. Password replacement requires a fresh login and
MFA. Existing persistent records may differ from freshly seeded examples; do
not reset them for these checks. Use separate browser profiles for each role.

1. **Voter denied admin URL:** log in as a voter, complete MFA/password steps,
   then visit `/admin/`, `/admin/elections/new` and `/admin/voters`. Each returns
   403 while `/voter/` remains available.
2. **Voter denied admin POST:** in that browser's developer console, run:

   ```javascript
   const response = await fetch('/admin/elections/new', {
     method: 'POST',
     headers: {'Content-Type': 'application/x-www-form-urlencoded'},
     body: new URLSearchParams({title: 'SEC04 forbidden creation', role: 'admin'})
   });
   console.log(response.status); // 403
   ```

   Confirm in the admin election list that this title was not created. For the
   complete mutation/CSRF matrix without touching persistent data, run
   `python -m pytest -q tests/test_rbac_routes.py tests/test_rbac_security.py`.
3. **Administrator allowed after MFA:** log in as `demo-admin`, complete the
   existing MFA and password flow, then open `/admin/` and `/admin/elections/new`.
   Normal forms remain usable. `/voter/` returns 403 for this account. Election
   status changes still require a different administrator's SEC13 decision.
4. **Pending MFA denied:** in a fresh browser, submit the administrator password
   and pause at `/mfa` or `/mfa/setup`. Open `/admin/` in another tab: it redirects
   to login. Return to the MFA flow and complete it; permitted admin pages then
   work. Automated POST coverage is
   `python -m pytest -q tests/test_rbac_security.py -k pending_mfa`.
5. **Unknown role denied:** the existing SQLite constraint prevents inserting
   arbitrary roles. Do not disable it. Run
   `python -m pytest -q tests/test_rbac_security.py -k unsupported_loaded_role`.
   This simulates unknown/missing/case-mismatched roles on ORM load/refresh in
   isolated tests. Real request guards reject them, retire the session and leave
   stored business rows unchanged. Pure permission denial is also tested in
   `tests/test_rbac_policy.py`.
6. **Eligible voter still allowed:** use a currently linked, eligible, approved
   adult citizen voter (fresh seeded `demo-voter1` qualifies for election 1).
   Complete login/MFA/password steps and visit `/voter/elections/1`. A voter with
   no accepted ballot sees the ballot; an existing voter sees the recorded-vote
   page. Fresh seeded `demo-voter2` remains denied by SEC-01. RBAC permission
   never substitutes for election-specific registry and application approval.

## Verification commands and development image

```bash
python -m pytest -q
docker compose build web
docker compose run --rm web python -m pytest -q
docker compose ps
```

The development image copies this document because the route-inventory test
compares it with Flask's actual routes. The runtime image gains no test/document
dependency. A build alone does not replace the running server. The test command
overrides startup initialization/seeding and uses temporary databases for both
binds. No reset or migration is needed for SEC-04. Compose retains its existing
`5056:5056` mapping and Flask `--port=5056` command.

GitHub Actions `.github/workflows/tests.yml` automatically discovers these four
`tests/test_rbac_*.py` files with the entire suite on Python 3.14; the job name
remains `Pytest`. Local configuration inspection does not establish a remote CI
run result or repository branch-protection settings.

## Known limitations and security boundaries

- Permissions are static application policy for the two current roles. There
  is no role editor, per-user permission override, external IAM, or wildcard
  superuser. New protected routes need endpoint/method declarations and explicit
  grants; coverage tests detect missing or stale declarations.
- Internal services accept identities chosen by trusted callers. Their stored
  role checks are additional boundaries, not independent password/MFA/session
  authentication. Arbitrary Python/DB access remains outside HTTP RBAC.
- Account/card ownership remains tied to the authenticated principal. Admin
  assistance and eligibility review are separate explicit operations. RBAC does
  not redesign object authorization, CSRF coverage or existing business rules.
- SEC-01 uses fictional data. Identifiable votes retain the voter, first choice
  and full rankings. RBAC does not provide ballot secrecy, prevent a privileged
  database operator from reading ballots, or make this a production voting system.
- Existing MFA, password policy, SEC-01/02/05/08/12/13/14/17 are reused and
  preserved, not new SEC-04 implementations. SEC-06/07 separation/minimisation,
  broader SEC-09 architecture, SEC-10/11 transport/storage, SEC-15/16 dedicated
  tally verification/signing, SEC-18 receipts and SEC-19/20 availability/recovery
  remain outside this change. Existing SEC08 verification does not claim all of
  SEC-15 or SEC-16.
- CSRF remains enforced on the forms where it already exists; SEC-04 does not
  introduce a platform-wide CSRF change. Automatic OPTIONS exposes method
  metadata only and does not execute protected business handlers.

Docker remains a Python 3.14 development image on localhost:5056. Both database
binds stay isolated in tests; persistent local/Docker data is not reset or migrated.
