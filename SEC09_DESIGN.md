# SEC-09: Replay-resistant voting authorisation

Priority: **High**. Complexity: **High**.

The platform shall ensure that voting authorisations used for ballot submission
are time-limited and single-use, so that previously accepted or expired
authorisations cannot be replayed. This is a coursework prototype, not a
production voting system or a claim of complete ballot secrecy.

## Selected solution and components

An unpredictable bearer authorisation adds an explicit deadline and consumption
state to the existing SEC-02/SEC08 acceptance transaction. It does not replace
participation uniqueness, authenticated ballot envelopes or eligibility checks.

| Component | Responsibility |
| --- | --- |
| `evp/models.py`: `VotingAuthorisation` | Identity-side permission state in the application database |
| `evp/services/voting_authorisation.py` | Issue, validate, replace, revoke and stage conditional consumption |
| `evp/voter/routes.py` and voter templates | Deliver hidden fields, validate POSTs and display safe expiry/error messages |
| `evp/services/forms.py` | Separate ballot CSRF validation |
| `evp/services/ballot_submission.py` | Existing shared lock, authority checks and single acceptance commit |
| `evp/services/voting.py` | Require authenticated SEC08 envelopes and pass authorisation credentials |
| `evp/services/audit.py` | Sanitised rejection category; refuse authorisation secret detail keys |
| `evp/config.py`, factory and Compose configurations | Validate and pass the positive integer lifetime |

## Schema and token construction

`voting_authorisation` is an application-database table, `WITHOUT ROWID`.

| Fields | Constraints and meaning |
| --- | --- |
| `user_id`, `election_id` | Composite primary key; foreign keys to user/election; one current permission per opportunity |
| `token_digest` | Unique, non-null, exactly 64 lowercase hexadecimal characters |
| `session_digest` | Non-null, exactly 64 lowercase hexadecimal characters; foreign key to authenticated session digest |
| `issued_at`, `expires_at` | Non-null integer UTC epoch seconds; issued non-negative and expiry greater than issue |
| `state` | Non-null `active`, `consumed` or `revoked`; default active |

`secrets.token_hex(32)` requests 32 cryptographically random bytes: 256 bits of
entropy, encoded as 64 lowercase hexadecimal characters. Only
`SHA256(b'evp-sec09:authorisation:v1\0' + raw_token_ascii)` is persisted. Validation
first bounds the token format, then uses `hmac.compare_digest` for token and
session digests. High-entropy random bearers do not require password-style slow
hashing. The session digest uses the existing authenticated-session format.

The raw bearer appears only in the legitimate ballot/review hidden form field
and subsequent POST body. It is untrusted input and is checked server-side.
Application code does not place it in cookies, URLs, receipts, audit events or
error messages. Request-body capture, developer tools and hostile browser code
remain disclosure risks; operators must not log these bodies.

## Issuance and lifecycle

1. Existing login, MFA, current credential/password policy, SEC-04 and SEC-05
   guards run before ballot access. Trusted account/session values come from the
   authenticated server context, never a submitted voter/card ID.
2. An open, supported election with candidates issues a permission on ballot
   **GET**, after current SEC-01 checks and the existing participation checks.
   HEAD does not issue one. Ineligible, expired-session, admin and already-voted
   accounts receive no usable permission.
3. A new row gets server issue time and `expires_at = issued_at + TTL`. The
   default `VOTING_AUTHORISATION_TTL_SECONDS=300` is a Group 24 prototype value.
   Startup rejects non-integer or non-positive configuration.
4. Reopening an active, unexpired permission generates a new bearer/digest and
   session binding while retaining its original issue/expiry window. Older tabs
   become invalid. Refresh, review and re-login cannot slide this active deadline.
5. Expiry is checked against server time: `issued_at <= now < expires_at`.
   Expired rows may still say `active`; expiry is not a background state change.
   An expired or revoked row can receive a new window only after fresh authority
   checks. Participation remains unchanged. Consumed rows never reopen.
6. The internal `revoke_authorisation` service permits the authenticated owner
   with the current session and bearer to retire active state. It can operate
   after eligibility removal or election closure because it grants no permission.
   A stale bearer cannot revoke a replacement. There is no new HTTP revocation UI.
7. Review validates the permission without consuming it. Confirmation requires
   the same current permission, valid SEC08 review and separate CSRF field.
   Both POSTs reject missing, malformed or ambiguous credential fields.

The SEC-09 lifetime is independent of SEC-05 inactivity (admin 180 seconds,
voter 600 seconds) and SEC08's 300-second envelope lifetime. The review displays
the shorter remaining authorisation/envelope lifetime. Raising SEC-09 TTL does
not extend SEC08 validity. Lifecycle services do not refresh session activity;
normal HTTP requests follow the existing SEC-05 activity rules.

## One acceptance transaction

The existing first no-op election UPDATE acquires SQLite's writer lock before
authoritative acceptance reads. Under that lock, acceptance rechecks the trusted
role, session, credential policy, open election, SEC-01 registry/link/profile and
application approval, participation, candidates, authenticated SEC08 envelope and
current review. The service conditionally changes matching, unexpired active
authorisation state to consumed and requires exactly one changed row.

Within the same application transaction it consumes the review, inserts the
unique voter/election participation, anonymous Vote, ordered VotePreference rows,
minimal v3 integrity evidence and independent receipt, then deletes the completed
review. There is one final commit. Authorisation consumption never commits alone.
Any validation, conditional-update, persistence or commit failure rolls everything
back. Success is returned only after commit. Issuance/revocation have their own
standalone transactions using the same write-lock strategy.

Independent-connection tests verify exactly one success for concurrent same-token
requests and successful submissions by different eligible voters. Competing
replacement/revocation and acceptance produce only serialised valid outcomes.
SQLite serialises writers across the database; this is a correctness mechanism
with contention costs, not evidence of high voting capacity. Existing busy waits,
controlled 503 responses and transaction settings are preserved. Registry reads
use the existing separate bind; SEC-09 adds no cross-store write transaction and
does not claim atomicity with independent external registry writers.

## Existing controls and privacy

SEC-01 is re-evaluated at issuance, review and confirmation. SEC-02 participation
uniqueness and acceptance locking remain independent controls. SEC-04 permissions,
SEC-05 server sessions, voter/admin MFA, password policy, SEC13 approvals and
SEC17 verified publication remain in place. Unsigned direct `cast_vote` calls
cannot bypass the authenticated envelope or authorisation requirements.

CSRF and voting permission serve different purposes. Both forms require the
existing session-backed CSRF secret through a dedicated strict ballot validator;
the authorisation token is not accepted as a substitute. Normal Jinja escaping
is preserved. This is supporting protection for the voting flow, not a separate
SEC requirement implementation.

The identity side stores user/election/session scope and consumption state.
There is no ballot ID, candidate, ranking, receipt or review digest on the
authorisation row. Vote/VotePreference and stored integrity evidence contain no
authorisation identifier/digest, voter ID, session digest or participation link.
Ballot IDs and receipts remain independent random values. Completed reviews are
deleted atomically. Tests inspect schema, stored values, cookies, URLs and audit
output, and verify the resulting tally.

Rejections use a generic `voting.authorisation_rejected` event with reason
`invalid_or_expired_authorisation`, election scope and no actor/IP association.
Existing duplicate rejection may take precedence for accepted replays. Audit
detail keys for bearer/digest values are forbidden. Issuance adds no success audit
event. Invalid permission normally returns 400, CSRF 403, duplicate participation
409 and busy/unavailable storage or required audit 503; authentication/eligibility
and existing closed/legacy diagnostics can take precedence.

Operators with live request visibility, traffic timing, browser compromise,
SQLite journal/WAL history, backups and colluding observers may correlate voters
and choices. Logical schema separation and review deletion do not erase these
observations or provide cryptographic unlinkability.

## Acceptance criteria and automated evidence

The following are actual pytest function names. Parametrisation expands them to
164 native SEC-09 cases across model (45), lifecycle (46), integration (25) and
security (48) files. Full-suite results and environment limits are recorded in
[the verification guide](docs/SEC09.md).

| Criterion | Test evidence |
| --- | --- |
| AC1 Fresh permission accepts once | `test_fresh_form_review_confirm_and_replay` |
| AC2 Accepted permission cannot be reused | `test_sequential_replay_and_restored_cookie_count_once`; `test_relogin_does_not_restore_consumed_permission` |
| AC3 Expired permission rejected | `test_server_expiry_boundary`; `test_expired_permission_rejected_even_with_valid_review` |
| AC4 Replay creates no extra ballot | `test_sequential_replay_and_restored_cookie_count_once` |
| AC5 Cryptographically secure randomness | `test_generation_requests_32_secure_random_bytes` |
| AC6 Election scope | `test_wrong_election_token_fails_with_correct_election_review` |
| AC7 Voter scope | `test_other_voter_token_and_client_claims_cannot_override_owner` |
| AC8 Safe expired/revoked replacement | `test_retired_permission_rejected_then_replaced_without_extra_vote` |
| AC9 Concurrent reuse at most once | `test_concurrent_same_permission_counts_exactly_once` (2 and 4 workers) |
| AC10 Persistence rollback | `test_persistence_failure_restores_permission_and_review`; `test_acceptance_commit_failure_restores_all_domains`; `test_acceptance_write_failures_restore_all_domains` |
| AC11 SEC-01 retained | `test_eligibility_revalidated_at_http_confirmation`; `test_current_authority_is_required_for_issuance_and_validation` |
| AC12 SEC-02 retained | `test_consumed_permission_is_independent_of_friendly_duplicate_check`; existing `test_sec02_security.py` in full regression |
| AC13 Identity separation retained | `test_authorisation_has_no_ballot_link_and_ballot_domain_is_unchanged`; `test_rejected_and_accepted_requests_expose_no_authorisation_bridge` |
| AC14 SEC-04/05 retained | `test_trusted_role_change_denies_previous_voter_form`; `test_expired_session_cannot_use_still_valid_permission`; existing RBAC/session regression suites |
| AC15 Correct accepted count/results | `test_distinct_eligible_voters_can_accept_concurrently`; replay/concurrency security tests use verified stored ballots and tally checks |

Additional coverage includes missing/oversized/Unicode/duplicate bearers, wrong
session with otherwise valid review, eligibility/card/profile revocation, service
bypass attempts, CSRF failure, audit unavailability, new-table-only initialization
and the preserved legacy schema guard. Clocks are controlled for expiry tests;
concurrency uses barriers and independent connections rather than arbitrary sleeps.

## Deployment and scope limits

Normal `init-db` adds an empty authorisation table after existing legacy-storage
guards; no historical votes are backfilled or re-signed. Existing unsupported
schemas still require the separately documented offline upgrade. SEC-09 does not
reset data, change journal/isolation mode, add dependencies or alter CI job names.

Consumed rows persist and prevent reissue; row cleanup/retention policy is deferred.
One current bearer means another ballot tab or legitimate concurrent session can
invalidate an unused form. A stolen bearer alone still requires the matching
authenticated session, CSRF and valid review, but same-session compromise remains
out of scope. Clock correctness depends on the server clock. No new rate limit,
end-to-end verifiability scheme, load-capacity claim or production deployment
certification is included. SEC10 TLS and SEC19 proxy boundaries are preserved.
