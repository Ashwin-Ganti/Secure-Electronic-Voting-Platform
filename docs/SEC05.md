# SEC-05 — Role-Aware Session Timeout and Re-authentication

The final Group 24 requirement is server-side inactivity expiration based on
account privilege. Administrator sessions expire at **180 seconds (3 minutes)**;
voter sessions expire at **600 seconds (10 minutes)**. Expiration occurs when
elapsed inactivity is greater than or equal to the applicable limit.

The selected solution is a **server-managed role-aware session lifecycle**.
This is a coursework prototype, not a production voting system.

## Configuration and initialization

| Trusted account role | Default inactivity limit | Flask configuration setting |
| --- | --- | --- |
| `admin` | 180 seconds / 3 minutes | `ADMIN_INACTIVITY_TIMEOUT_SECONDS` |
| `voter` | 600 seconds / 10 minutes | `VOTER_INACTIVITY_TIMEOUT_SECONDS` |

Defaults live in `evp/config.py`; they are integer seconds, not environment
variables read from `.env`. Keep these defaults for the agreed requirement.
Tests may pass positive integer overrides to `create_app(test_config)` and
replace `evp.services.sessions.utc_now` with a controlled clock. Invalid limits
cannot disable expiration. Production requests cannot choose their timeout.

Run the existing non-destructive initialization after updating an existing
checkout so the new `authenticated_session` table exists:

```bash
python -m flask --app evp init-db
```

Do not use `--reset` for this update. Normal Docker startup already runs `init-db`
and `seed-demo`; rebuild with `docker compose up --build`. No migrations or new
dependencies/services are introduced. Cookies issued before SEC-05 lack the new
server record and require a fresh login. Existing users and ballots remain.

## Architecture and stored state

```text
ADMIN
Login -> password -> existing MFA -> new authenticated session
      -> protected activity refreshes this session
      -> 180+ seconds idle -> expire before protected view
      -> password -> existing MFA again -> fresh session -> admin dashboard

VOTER
Login -> password -> existing voter MFA -> new authenticated session
      -> protected activity refreshes this session
      -> 600+ seconds idle -> expire before protected view
      -> password -> existing voter MFA again -> fresh session
      -> SEC-01 recheck -> ballot access only if currently eligible
```

The integrated application already requires MFA for both administrators and
voters. SEC-05 preserves that behavior; password-only pending MFA does not create
an authenticated session. It reuses existing SEC-03-related infrastructure and
does not implement a new MFA system.

`AuthenticatedSession` in `evp/models.py` stores a SHA-256 token digest, user ID,
credential digest, creation time, last-activity time and optional revocation time
in the application SQLite database. Times are server UTC; naive SQLite reads are
interpreted as the UTC values originally written. The random bearer token is in
the Flask signed cookie as `auth_session_token`; only its digest is stored in
the session table. Signed cookies are not encrypted. Do not expose their values.

`evp/services/sessions.py` rereads the user and server record, selects the policy
from the current database role, and rejects missing, malformed, foreign, revoked
or old-credential records. Future/backwards timestamps do not extend access.
Reading a record never creates one or refreshes activity.

The factory's `before_request` hook resolves the current account and existing
MFA/credential state, then calls `session_guard.enforce_session` before password
restrictions, route decorators, CSRF handling, eligibility checks and business
mutations. An expired protected GET or POST redirects to `/login` without
executing its view. Verification/storage/policy errors fail closed with HTTP 503.

Expiration retires the server record and clears the Flask session, including
user ID, token, MFA flags/pending state, credential version, form tokens and
SEC08 ballot binding. A flash message states the applicable inactivity limit.
Login, registration and MFA pages remain public authentication entry points.
Static files do not participate in the timeout check or activity refresh.

## Protected routes and qualifying activity

The guard recognizes the existing `role_required` decorator's role marker,
covering all current admin and voter endpoints. Account routes `/`, `/password`
and `/logout` are also recognized. Existing role authorization stays in place.

Admin coverage includes dashboard, elections, candidates, status requests,
results/publication, voter card/eligibility management, approvals and audit.
Voter coverage includes dashboard, card linking, election/ballot access, review
confirmation/acceptance, vote confirmation and protected results.

After an authorized protected request returns HTTP 2xx or 3xx, the factory's
`after_request` hook refreshes only that browser session. This is a response-level
definition: a protected form redisplayed with HTTP 200 also counts. It is not a
claim that every 2xx/3xx response made a business mutation. Successful protected
navigation and authorized POSTs count. Public pages, static assets, failed login,
wrong-role requests, SEC-01 denials, HTTP 4xx/5xx and client-only mouse/keyboard
activity do not refresh. Another browser session cannot extend this session.
There is no background keepalive.

Refresh rechecks expiration/revocation in the conditional database update, so
an expired or revoked record cannot be revived. Logout, a new password-authenticated
login in the same browser, and password replacement retire the old record as
part of their existing transactions. A new login issues a fresh random token;
previous tokens are not reused. Password changes also preserve the existing
credential-version invalidation of other browsers.

## Re-authentication, eligibility and ballots

After expiration, administrators must enter their password and complete the
existing MFA flow again. Voters follow their existing password/MFA login too.
Re-authentication opens the role dashboard; arbitrary `next` destinations are
not restored. Old MFA-completed flags cannot restore access with an expired token.

SEC-01 is evaluated afresh on election/ballot access and inside existing review
and acceptance services. Login never caches a grant. Card ownership, registry
record, citizen profile, citizenship, age 18+, active/enrolled state, per-election
registry eligibility and matching admin approval all remain necessary. A grant
revoked while the voter was away remains denied after login.

An unsubmitted selection posted after expiration creates neither a vote nor a
new ballot review. SEC-05 does not save or restore draft selections. Reopen the
election and choose again after login. An existing SEC08 review cannot be accepted
using the new session because the old session binding was cleared. Existing
review/evidence retention is unchanged; SEC-05 does not delete those records.
Previously committed votes, preferences and integrity evidence remain unchanged.

## Audit integration and failure behavior

SEC-05 reuses existing SEC-12-related audit infrastructure. The first successful
retirement of a genuinely expired record writes `auth.session_expired` with the
account actor, user target and these details:

- `reason`: `inactivity`
- trusted `role` and `timeout_seconds`
- `reauthentication_required`: true
- `mfa_required`: the existing MFA policy for that account

The event outcome is `success` because expiration succeeded; it does not mean
the rejected protected operation succeeded. Revocation and event commit together.
Replaying the retired cookie does not duplicate the expiration event. Password,
MFA and completed-login events continue using existing `auth.password`,
`auth.mfa` (failed-code attempts), `auth.mfa_enrol` and `auth.login` conventions;
SEC-05 adds no separate duplicate successful re-authentication event.

No passwords, OTP secrets/codes, card codes, raw session IDs/tokens or ballot
selections are included. The audit detail filter rejects session token aliases.
Audit failure rolls back both revocation and its event and denies the request
with HTTP 503; the old timestamp still makes the record expired on the next check.

If only the post-response activity write fails, no extension is granted. The
response of a view that may already have committed is retained, and the previous
deadline remains authoritative. SEC-05 does not falsely report a committed vote
as failed or undo it because its later activity refresh failed.

## Acceptance-criteria traceability

| AC | Required behavior | Automated evidence |
| --- | --- | --- |
| AC1 | MFA-authenticated admin active below 180s | `test_role_threshold_is_enforced_before_dashboard` |
| AC2 | Admin expires at/above 180s | Same boundary test; `test_default_role_boundaries_use_server_clock` |
| AC3 | Expired admin protected access denied | `test_all_current_admin_get_features_require_an_active_session` |
| AC4 | Expired admin POST cannot mutate | `test_expired_admin_post_does_not_reach_mutation_or_form_processing` |
| AC5 | Password alone cannot restore admin | `test_expiry_requires_password_then_existing_mfa_before_fresh_session` |
| AC6 | Password + MFA establishes fresh session | Same test, both roles |
| AC7 | Voter active below 600s | `test_role_threshold_is_enforced_before_dashboard` |
| AC8 | Voter expires at/above 600s | Same boundary test; policy boundary test |
| AC9 | Expired voter protected routes require login | `test_voter_protected_get_routes_require_login_after_expiry` |
| AC10 | Expired ballot cannot create vote | `test_expired_ranked_ballot_post_creates_neither_review_nor_vote`; `test_expired_confirmation_does_not_consume_review_or_accept_ballot` |
| AC11 | Submitted vote persists unchanged | `test_committed_ballot_and_integrity_rows_survive_timeout_and_reauthentication` |
| AC12 | Only current authorized session refreshed | `test_successful_protected_request_refreshes_inactivity`; `test_successful_admin_post_refreshes_activity`; browser-isolation tests |
| AC13 | Server role/time override client input | `test_client_role_activity_and_timeout_claims_cannot_extend_admin_session`; policy tests |
| AC14 | SEC-01 checked after re-login | `test_sec01_rechecks_current_authority_after_voter_reauthentication`; ineligible/other-election tests |
| AC15 | Existing workflows preserved | Full suite plus registration, card-link/admin-review, password-policy, MFA and audit-chain regression tests |

## Automated verification

Full local and Docker suites:

```bash
python -m pytest -q
docker compose run --rm web python -m pytest -q
```

Dedicated SEC-05 tests (controlled server time, no real timeout sleeps):

```bash
python -m pytest -q tests/test_session_policy.py tests/test_session_timeouts.py tests/test_session_reauthentication.py tests/test_session_security.py
```

The four files cover policy/storage, central route enforcement, full
re-authentication and SEC-01, and audit/bypass/workflow regression respectively.
Tests isolate both application and citizen-registry databases. Existing GitHub
Actions discovers these files with the rest of `tests/`; no CI changes are needed.

### Checkpoint 5 verification record — 22 October 2026

| Check | Result |
| --- | --- |
| Local full pytest | 805 passed, 1 warning (224.72 seconds) |
| Docker image build | `docker compose build web` succeeded |
| Docker full pytest | 805 passed, 1 warning (272.00 seconds), using the documented Compose test command |
| Dedicated SEC-05 discovery | 127 cases across the four session test files, included in both full runs |
| Startup at port 5056 | HTTP 200 from `/login` using the rebuilt image with disposable instance data |
| Initialization/demo seeding | 4 users, 1 election, 3 candidates; new session table exists |
| Container restart | HTTP 200 after restart; row counts persisted unchanged without duplicate demo data |
| Disposable database audit check | `audit-verify` passed with an initially empty chain; populated chain behavior covered by pytest |
| Cleanup | Disposable container/network/volume removed; original development container restored |

Both pytest runs emitted the existing SQLAlchemy warning that the attribute name
`metadata` should be reserved for the declarative MetaData instance. Local tests
used the complete Python environment at `/private/tmp/evp-ci-validation`, since
the maintainer's `SSSA3` environment lacked `pyotp`; no local environment was
modified. The HTTP startup check used a separate temporary Compose project with
the rebuilt image and a disposable volume, rather than initializing or seeding
the maintainer's existing databases. Login/MFA and timeout flows were exercised
by automated tests; the real-wait browser demonstrations below remain manual.

## Manual demonstrations

Use the existing demo credentials documented in the README and the configured
authenticator. Existing weak demo credentials may require the normal password
update and another login before operational access. Wait on an unchanged page;
refreshing an authorized page restarts inactivity. No automatic browser redirect
is expected until the next server request.

**Admin:** Log in, complete MFA, open an admin page, then wait at least 3 minutes.
Request another protected page or submit an election creation form. Confirm a
login redirect and expiration message, and verify no requested change occurred.
Log in again: password alone must leave MFA pending; completing MFA restores
access. Inspect the audit page for the expiration event, without secret values.

**Voter:** Log in with an eligible voter, complete existing voter MFA, open an
election and select ranks without submitting. Wait at least 10 minutes and then
submit. Confirm login is required and no vote was stored. Log in again, reopen
the election and make a fresh selection. SEC-01 still controls access; if an admin
revokes the approval before re-login, ballot access must be denied. Separately,
submit a valid ballot before waiting and verify its confirmation/data survive
timeout and re-login. Use separate browsers for admin and voter demonstrations.

## Limits and scope

- Expiration is detected on the next non-static authenticated request, not by a
  background job. There is no JavaScript countdown, automatic submission or draft
  restoration.
- This is inactivity expiration, not an absolute lifetime. A qualifying request
  refreshes the deadline. A stolen active bearer cookie is not made harmless by
  this control; signed cookies are not encrypted.
- Authorization checks occur before view execution. A request authorized before
  the deadline is not cancelled mid-transaction if it runs past the deadline.
- Server UTC must be maintained reliably. Future/backwards state denies access;
  there is no distributed clock or availability architecture.
- Expired/revoked session rows are retained; no pruning service or session UI is
  added. SQLite writes on qualifying requests retain prototype scaling limits.
- CLI commands operate outside the HTTP session guard. Existing MFA pending-step
  limits remain separate from the authenticated inactivity policy.
- This change implements SEC-05 only. Existing SEC-01, SEC03, SEC08, SEC12, SEC13
  and SEC17 integrations are preserved, not claimed as newly implemented here.
  No concurrency-safe duplicate voting, RBAC redesign, ballot secrecy, TLS,
  encryption, new cryptography, anomaly monitoring, recovery or production
  deployment architecture is introduced.
