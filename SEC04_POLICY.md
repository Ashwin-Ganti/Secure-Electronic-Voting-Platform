# SEC-04 policy foundation — Issue #11

Requirement: server-side deny-by-default access so users perform only functions
permitted by their assigned role. Priority High; complexity Medium.

## Implementation scope through checkpoint 3

`evp/security/permissions.py` defines an immutable static role-permission map,
explicit endpoint/method classification and reusable decision helpers. It adds
no database schema, dependency, role or IAM system. Central HTTP enforcement in
`evp/security/enforcement.py` now runs after the factory's authentication,
session and password guards, before blueprint handlers, view decorators and
privileged side effects. Missing policies deny at runtime, including for new
routes with no decorator. The old role decorators retain only SEC-05 metadata;
they no longer implement a second role-based authorisation policy. Additional
security/service integration and attack coverage follow in checkpoints 3/4;
the five-checkpoint SEC-04 task is not complete yet.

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
| `index` | `/` | GET | Public routing entry; existing handler redirects to login/dashboard |
| `static` | `/static/<path:filename>` | GET | Public assets |
| `auth.login` | `/login` | GET, POST | Public authentication flow |
| `auth.register` | `/register` | GET, POST | Public verified synthetic-card registration; existing CSRF and password policy |
| `auth.mfa_verify` | `/mfa` | GET, POST | Public entry to existing server-validated pending-MFA flow |
| `auth.mfa_setup` | `/mfa/setup` | GET, POST | Public entry to existing server-validated pending-MFA enrollment |
| `auth.logout` | `/logout` | POST | Public session termination, including anonymous/pending-MFA browsers |
| `auth.change_password` | `/password` | GET, POST | `account.password.read` / `account.password.update`; voter or admin, own credentials |
| `voter.dashboard` | `/voter/` | GET | `voter.dashboard.read`; voter |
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

Docker remains a Python 3.14 development image on localhost:5056. Both database
binds stay isolated in tests; persistent local/Docker data is not reset or migrated.
