# SEC-02 design and schema upgrade

SEC-02: the platform shall enforce a maximum of one accepted ballot per voter
per election, including sequential and concurrent submission attempts.
Priority: **HIGH**. Complexity: **HIGH**.

The selected solution combines atomic single-use server-side voting
authorisation with database uniqueness. It builds on the existing SEC08
review/acceptance transaction and adds permanent uniqueness to the Vote table.

The existing SEC08 `BallotReview` has one row per voter/election and an atomic
`consumed=False` to `True` update. Acceptance already commits that update with
`Vote`, preferences and integrity evidence. Reuse this trusted server-side
single-use authorisation rather than adding another token or parallel state.
The accepted `Vote` row permanently records participation in this identifiable
baseline. A unique index, `uq_vote_user_election(user_id, election_id)`, rejects
duplicate accepted rows even without integrity evidence. Both columns are
non-null. The existing integrity-evidence uniqueness remains unchanged.

For SEC-06, move the permanent voter/election uniqueness into a separate
participation table and consume it in the same transaction as anonymous ballot
storage. Do not copy a vote ID, choice, ranking or ballot digest to that table.
This implementation deliberately retains the current identifiable votes and SEC08
evidence; it does not claim ballot anonymity. The review claim and permanent
participation uniqueness are separate from any future SEC-09 mechanisms.

## Architecture and database guarantees

| Representation | Purpose and constraints |
| --- | --- |
| `User`, `Election`, `Candidate` | Existing account, election and election-specific candidate models; no columns changed |
| `BallotReview` | Existing composite primary key `(user_id, election_id)`; unique `nonce_digest`; current review digests, session binding, expiry and `consumed` state |
| `Vote` | Existing non-null voter/election references, first-choice candidate, ID and timestamp; new unique index `uq_vote_user_election(user_id, election_id)` |
| `VotePreference` | Existing full ranking, unique vote/candidate and vote/rank pairs; positive rank |
| `BallotIntegrity` | Existing authenticated storage evidence, primary-key vote reference, unique voter/election pair and unique nonce digest |

No extra participation table, client token, dependency or column is introduced.
The accepted Vote row is the permanent participation record until SEC-06.
Deleting or regenerating review state cannot circumvent Vote uniqueness.
The unique index applies to direct inserts and updates as well as ORM writes;
eligibility and ballot integrity still require the service checks. It does not
turn an unsigned SQL row into a verified ballot. SQLite foreign-key settings
are unchanged; explicit authority checks remain necessary.

## Atomic acceptance and voter workflow

1. The Flask session guard and voter role decorator validate authentication,
   completed MFA and the current credential binding/password-policy state.
2. Ballot review and confirmation routes resolve the voter from `g.user` and
   check SEC-01 for the selected election. Client identity/eligibility fields
   cannot substitute for that authority.
3. `cast_vote` accepts only an SEC08 envelope and delegates to `accept_ballot`.
   `_lock_and_check` obtains SQLite's writer lock with a no-op Election UPDATE
   before authoritative acceptance reads. It refreshes the voter/election and
   rechecks voter role, open status, SEC-01 permission, existing participation,
   candidate metadata and the integrity of already stored election ballots.
4. SEC08 verifies the envelope, session binding, election/voter context and
   complete ranking. The current server-side review must match and be unexpired.
5. A conditional UPDATE claims the review only where `consumed=False` and its
   nonce matches and expiry has not passed. Exactly one row must be updated.
6. The same transaction inserts Vote and all preferences, seals storage
   evidence and inserts BallotIntegrity. The Vote unique index independently
   refuses a second row for the same voter/election.
7. The service commits all rows and consumption together. Only after commit
   succeeds does the route redirect to the existing confirmation page.

Every exception rolls back the acceptance transaction. Insert, evidence,
verification and pre-commit failures leave no new accepted ballot and do not
permanently consume its review. A valid unexpired matching review can be
retried; if expired, obtain a fresh review. A lost HTTP response after an actual
commit does not undo acceptance: retry rejects and the voter can view their
existing confirmation.

| Outcome | HTTP behavior |
| --- | --- |
| First valid confirmation | 302 to the existing confirmation page, then 200 |
| Duplicate review POST or confirmation POST | 409 with "You have already voted in this election." |
| Ordinary post-vote election GET / confirmation GET | Existing verified informational page / confirmation; no new ballot or audit write |
| Temporary SQLite lock exhaustion | 503, "Voting is temporarily busy. Please try again later."; a fresh request may retry |
| Other storage/integrity-constraint failure | Rollback and generic 503, without database diagnostics |
| SEC-01 denial | 403, or 503 for registry unavailability, before acceptance |

The friendly existing-vote read and dashboard status are informational; they
are not the concurrency safeguard. A request losing a race after that read
receives the same duplicate result from the service. Only the specific SQLite
Vote voter/election unique violation is translated to `AlreadyVoted`; unrelated
constraints remain storage failures. Existing SEC08 malformed-envelope and
election-integrity errors retain their established behavior.

Duplicate rejection reuses SEC12 with `voting.duplicate_rejected`, outcome
`denied`, election target and reason `already_voted`. Actor identity, source IP,
session binding, payload, nonce, credentials and choices are omitted. An audit
failure returns a generic 503 and cannot create another ballot. Lock failures
do not attempt another audit write against the busy database.

## SQLite concurrency and integration boundaries

The first no-op UPDATE acquires the database writer lock and holds it until
commit/rollback. Independent connections and Flask processes using the same
SQLite file therefore serialize the acceptance checks, single-use claim and
storage. Waiting uses the connection's SQLite busy timeout. Exhaustion or an
extended busy/locked error rolls back and becomes `BallotBusy`; the service
does not retry a stale transaction internally. There is no in-process voting
lock. The unique Vote index remains the final boundary if another write path
bypasses the friendly lookup.

SEC-01 still requires the persisted verified card mapping, fictional citizen
profile, citizenship, UTC-derived age 18+, active/enrolled elector, per-election
registry eligibility and administrator approval for the current card. Review
and acceptance revalidate that authority. The registry is a separate bind, so
this does not claim an atomic snapshot across both SQLite files or an external
registry. Application approvals and normal application writes are serialized
in the application database; direct registry-file changes are a separate trust
boundary.

SEC-05 role-aware session timeouts are absent from this branch. No timeout
implementation is added or claimed. Existing authentication, voter/admin MFA,
password policy/session credential binding, SEC08 verification, SEC12 audit,
SEC13 two-admin status changes and SEC17 publication/tally gates are preserved.
Reauthentication does not remove permanent participation.

SQLite permits one writer at a time, including for distinct voters/elections.
The tests demonstrate correctness in this local prototype, not throughput,
multi-node scalability, network-filesystem safety or production availability.
A privileged actor who can delete all relevant state or restore an older
database is outside this duplicate-request threat model. SEC-02 adds no backup,
retention, anomaly-detection or disaster-recovery control.

## Existing SQLite databases

Stop application writers and back up **both** SQLite files before upgrading.
Run `python -m flask --app evp init-db` with the usual local configuration.
Do not use `--reset`. `seed-demo` also checks the safeguard before seeding;
Compose already runs `init-db` before `seed-demo` and serves on port 5056.
Rebuild the Docker image after source changes to use the updated commands.

The upgrade acquires `BEGIN IMMEDIATE` on a dedicated application-database
connection, checks historical voter/election pairs, and adds only the unique
index to an existing vote table. It neither recreates that table nor rewrites
votes, preferences, evidence, accounts, approvals or registry data. No backfill
is necessary: existing accepted Vote rows already contain both required IDs.
Fresh databases receive the same index from model metadata. Repeating the
upgrade is safe. `create_all()` alone cannot upgrade an existing vote table.

If duplicates exist, the command fails with the conflicting voter/election IDs
and row counts for maintainer review. It deletes nothing, creates no missing
tables and stops Compose startup. Preserve that CLI diagnostic and request a
decision; do not resolve conflicts by silently deleting votes. An incompatible
index definition also blocks the upgrade. Lock contention or another database
error stops initialization; stop writers and retry. Test upgrades use temporary
databases and do not modify saved local or Docker demonstration records.

SQLite serializes writers within one database file. This is a prototype
constraint strategy, not multi-node deployment or scalability evidence.

## Concurrency test design

`tests/test_sec02_security.py` runs service and HTTP races with two and four
workers against temporary file-based SQLite databases. An SQLAlchemy statement
listener holds each worker at its first acceptance `UPDATE election` until all
workers arrive. The barrier is **before** acquiring SQLite's write lock, so it
does not deadlock waiting for a second writer inside the locked transaction.
The instrumentation verifies that every participant holds a distinct DBAPI
connection. Service workers use separate Flask contexts/scoped sessions. HTTP
workers use separate Flask test clients with copies of one legitimate login
cookie to model tabs and duplicate requests. No acceptance function is mocked.
There are no sleeps; barrier/future timeouts bound a failed test's runtime.

The different-voter HTTP race authenticates each voter, including real MFA, in
a separate test client. When combined with SEC-05, reusing one browser for both
logins would revoke its first server-side session: that request would exit
before acceptance and leave the other request waiting at the barrier. Separate
clients preserve both sessions without bypassing authentication or changing
the barrier timeout.

Each same-voter race must return one success and reject all other submissions.
Post-race checks verify one consumed review, one Vote, complete preferences,
one integrity record, SQLite integrity/foreign-key consistency, a valid audit
chain, and exactly one ballot in both verified tally paths. A separate race
uses four independent connections to attempt direct SQL inserts: the unique
index permits only one row. Those deliberately unsigned rows exercise database
uniqueness only and are not evidence of SEC08-authenticated acceptance.

Additional scenarios cover rapid HTTP retries, concurrent different voters,
one voter in two eligible elections, client field tampering, an ineligible
voter's direct confirmation POST, and upgrade preservation of every row in
both temporary database binds. Checkpoint 2 tests cover rollback/retry after
actual insert failures, commit failures and an independently held SQLite lock;
checkpoint 3 tests cover login, MFA and credential-session invalidation.
SEC-05 role-aware session timeouts are absent from this branch, so no timeout
control is introduced or claimed by these tests.

## Acceptance criteria traceability

The evidence below uses real temporary SQLite files for both binds. Function
names are in the indicated test modules; parametrized functions run multiple
scenarios. `schema` means `tests/test_participation_schema.py`, `acceptance`
means `tests/test_sec02_acceptance.py`, `routes` means
`tests/test_sec02_routes.py`, and `security` means `tests/test_sec02_security.py`.

| Criterion | Evidence |
| --- | --- |
| AC1: first eligible vote accepted | routes: `test_sec02_first_vote_confirms_duplicate_post_rejects` |
| AC2: sequential second vote rejected | acceptance: `test_sec02_service_commits_once_and_rejects_second_acceptance`; routes: reauthentication test |
| AC3: concurrent submissions accept once | security: `test_sec02_independent_service_connections_race_accepts_exactly_once`, `test_sec02_independent_http_requests_race_accepts_exactly_once` (2 and 4 workers each) |
| AC4: consistency after duplicates | security: post-race consumed-review, Vote, preferences, evidence, audit, foreign-key/integrity checks and verified tally assertions |
| AC5: rollback does not consume opportunity | acceptance: `test_sec02_insert_failure_rolls_back_claim_and_allows_retry` (3 tables), `test_sec02_commit_failure_rolls_back_all_flushed_rows_and_allows_retry`, lock-contention/retry tests |
| AC6: same voter, different eligible elections | security: `test_sec02_same_voter_can_vote_once_in_each_eligible_election` |
| AC7: different voters, same election | security: `test_sec02_different_eligible_voters_can_race_in_same_election` |
| AC8: direct POST/client-field bypass rejected | security: `test_sec02_direct_post_fields_cannot_change_participation_owner` (form/query/cookie/payload); schema: database constraint test; security: raw SQL race |
| AC9: SEC-01 still enforced | acceptance: authority-recheck test; routes: revoked-eligibility test; security: `test_sec02_ineligible_voter_cannot_use_another_voters_review`; existing SEC-01 regression suite |
| AC10: ballot counted once | security: `test_sec02_rapid_double_submit_and_retries_do_not_increase_results`, both verified tally paths after service/HTTP races and admin results response |
| AC11: historical data preserved | schema: repeatable historical-vote upgrade and conflict tests; security: `test_sec02_upgrade_preserves_committed_ballots_and_both_stores` snapshots every row in both stores |
| AC12: SEC-06 path retained | Design above: reuse current state without a second ballot identity link; later move permanent pair uniqueness to participation storage in the same acceptance transaction; this is architectural evidence, not implemented anonymity |

## Reproducible verification

Activate the existing local environment, install the pinned development
requirements if needed, then run:

```bash
python -m pytest -q tests/test_participation_schema.py tests/test_sec02_acceptance.py tests/test_sec02_routes.py tests/test_sec02_security.py
python -m pytest -q
docker compose build web
docker compose run --rm --no-deps web python -m pytest -q
```

The Docker test command overrides the startup command and does not run init-db,
seed-demo or reset against saved demonstration files. The tests provide both
temporary database URLs explicitly. `.dockerignore` excludes `.env`, instance
databases and host virtual environments. Compose uses Python 3.14, serves the
application on **localhost:5056**, and mounts `instance/docker` at `/app/instance`.
Local Python retains port 5000 and its separate instance files. Do not use a
data reset as a verification step.

### Recorded checkpoint 5 results

Verification on 22 October 2026:

| Check | Environment | Result |
| --- | --- | --- |
| Full local `python -m pytest -q` | Python 3.13.5, pinned requirements, temporary virtual environment | 727 passed, 1 warning, 0 failures; 178.72 seconds |
| `docker compose build web` | Existing Python 3.14 development target | Passed |
| Docker full `python -m pytest -q` | Rebuilt development image, Python 3.14 | 727 passed, 1 warning, 0 failures; 233.62 seconds |
| Resolved Compose configuration | Existing `web` service | Host/container port 5056; existing `instance/docker` to `/app/instance` mount |
| Saved-data preservation | Fingerprints taken before testing and compared afterward | Both saved instance database files byte-for-byte unchanged; no saved-data upgrade or reset performed |

The dedicated modules account for 49 parametrized cases: schema 8, acceptance
12, routes 15 and security 14. The full suites include these cases plus existing
authentication, eligibility, MFA, password policy, audit, integrity, status and
publication regressions. Each suite reports the same SQLAlchemy warning from
Flask-SQLAlchemy about the reserved attribute name `metadata`; it is not
suppressed or addressed by this SEC-02 change.

AC1–AC11 have passing automated evidence in the traceability table. AC12 is
satisfied as the documented future separation path; these results do not claim
implemented ballot anonymity. Manual steps below are a maintainer checklist,
not a claim that saved demonstration votes were changed during verification.

### Manual verification using fictional demonstration data

1. Back up both stores and perform the non-reset upgrade above. Use a fresh
   open election configured through existing administration/SEC13 workflows;
   an election with legacy unsigned ballots remains blocked by SEC08. Never
   delete historical ballots to make the test pass.
2. Provision two synthetic voters through the existing verified-card and
   administrator-approval workflow for that election. The seeded voter2 is
   intentionally ineligible until explicitly authorised. Complete password
   policy updates and voter MFA when prompted.
3. Log in as the first eligible voter, rank every candidate, review and confirm.
   Expect the existing "Vote recorded" confirmation. Refreshing the election
   or confirmation page does not create another record.
4. Retry the same confirmation POST from the browser's network tools, or submit
   the same reviewed form from two tabs sharing the session. Only one valid
   confirmation can succeed; later duplicate POSTs return 409. A busy database
   may return a safe 503 instead. New reviews supersede older review envelopes,
   so coordinated automated tests supply the exact concurrent race evidence.
5. Log out using the existing POST logout action, log back in and retry.
   Expect rejection for the same election. Then have the second eligible voter
   submit normally; they can each contribute one accepted ballot.
6. Create another open election through the existing status-approval workflow,
   separately provision the first voter's SEC-01 eligibility/approval and vote
   there. The first election's participation does not block that separate pair.
7. In a read-only SQLite viewer, inspect the index and participation counts:

   ```sql
   PRAGMA index_list('vote');
   PRAGMA index_info('uq_vote_user_election');
   SELECT user_id, election_id, COUNT(*) AS accepted
   FROM vote GROUP BY user_id, election_id;
   SELECT user_id, election_id, consumed FROM ballot_review;
   ```

   No pair may have `accepted > 1`. Avoid joining voter identities to ballot
   choices in exported evidence. Read-only inspection must not alter rows.
8. Open administrator results and confirm the total matches the distinct
   accepted voters for that election. Use the existing SEC17 release workflow
   before viewing public results; closure alone does not publish them.

## Deferred scope

SEC-06 anonymity is a future schema/protocol change: current Vote and integrity
evidence still identify voters. Existing SEC08 expiry, authenticated review and
nonce protections remain in place; SEC-02 adds no broader SEC-09 token issuance,
expiry scheme, cryptographic authorisation, revocation or replay protocol.
No additional SEC-03 through SEC-20 controls are implemented here. In
particular this work does not add session timeouts, RBAC redesign, TLS, storage
encryption, audit redesign, result signatures, receipts, availability or backup
architecture. Existing implemented controls remain cumulative.
