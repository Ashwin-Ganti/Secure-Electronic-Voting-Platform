# SEC07 — Ballot Metadata Minimisation: Security Report

Project: Electronic Voting Platform · Assignment 3 · Group 24.
Assessment date: 22 October 2026.
Scope: minimal accepted-ballot storage, participation, SEC08 integration and
transient review/browser-binding cleanup.
Status: minimal new-schema storage and explicit signed-v2 preservation upgrade implemented.

Related implementation: [minimal ballot models](../../evp/models.py) and
[verified acceptance](../../evp/services/ballot_submission.py).
This is a source review and automated regression report for a coursework
prototype, not a production security certification or independent penetration test.

## Requirement and acceptance criteria

Stored ballots shall exclude unnecessary metadata that could be used to
correlate a ballot with an individual voter.

| Criterion | New-schema behavior | Legacy-data qualification |
| --- | --- | --- |
| AC1: No voter identity in ballot | Vote and integrity evidence have no voter ID, user relationship or voter field inside authenticated JSON. Participation has no ballot reference. | Old SQLite tables are not silently rewritten; conversion requires the explicit verified migration command. |
| AC2: No unnecessary IP/session/device identifiers | Accepted rows/evidence exclude IP, device, session binding, review nonce and payload digest. Completed reviews delete atomically. | Old copies and historical consumed reviews remain identifying until explicitly handled. |
| AC3: Only processing fields | Strict schema/payload allowlists retain election, complete ranking, first choice, random ballot identifier and necessary integrity evidence. | Initialization stops on the old schema; Python model changes alone do not remove old columns. |
| AC4: Tallying preserved | The existing verification gate reconstructs minimal semantic data before preferential counts/publication. | Verify migration tally equivalence before adopting existing data; no legacy raw-count fallback. |

These statements apply to new-schema storage. They do not claim anonymity for
legacy databases, backups, logs, a compromised server or live traffic observations.

## Stored-data inventory

| Store | Persisted fields and justification |
| --- | --- |
| Vote | Random 256-bit hexadecimal `id`, election and first choice; optional independent SEC18 `receipt_id` supports the foundation receipt feature without a voter reference. |
| VotePreference | `vote_id`, `candidate_id`, `rank`; composite ballot/rank primary key, unique candidate per ballot and positive rank. No sequential preference ID. |
| BallotIntegrity | `vote_id`, `election_id`, `candidate_set_digest`, `version`, `key_id`, `payload`, `tag`; enough context to authenticate actual stored choices and candidate meaning. |
| VoterParticipation | `user_id`, `election_id`, composite primary key; identity-side duplicate participation state without a ballot key or time. |
| Pending BallotReview | Identity/session/nonce/payload digests and expiry needed for existing SEC08 confirmation; no cleartext ranking. Deleted on successful acceptance. |

The four accepted-data/participation tables use SQLite `WITHOUT ROWID`. This
avoids implicit row IDs that could otherwise expose corresponding insertion
order. It does not hide transaction timing, journal contents or server activity.

The authenticated storage JSON has exactly these keys:

```text
version, key_id, vote_id, election_id, first_choice_id, ranking,
candidate_set_digest
```

Identity, timestamps and review/session fields are rejected as unexpected fields,
not silently discarded. HMAC evidence authenticates data; it does not encrypt it.

## Architecture and transaction boundary

```text
Authenticated voter + current session
  -> existing SEC01 authority and election checks under SQLite write lock
  -> existing v2 submission authentication/current review checks
  -> conditional single-use review claim
  -> one transaction:
       voter/election participation (no ballot reference)
       random-ID ballot and full preferences (no identity)
       minimal v3 integrity evidence (no identity/review key)
       deletion of completed review
  -> commit, or rollback all acceptance changes
  -> remove only browser ballot binding after committed success
  -> generic confirmation through election-wide verification
```

Login/MFA/session timeout, password policy, current eligibility and SEC13 approval
workflows remain in place. The browser supplies an authenticated submission
rather than an unsigned production casting path. Client identity claims never
establish eligibility or participation ownership.

SEC08 submission stays v2 with voter/session/expiry binding. Storage uses v3 and
`evp-sec08:storage:v3` purpose-separated HMAC derivation. Candidate-set hashing
remains v2 and includes candidate IDs, election membership, names, descriptions
and display order. New storage evidence cannot be reused as submission authority.

Verification reconstructs fields from current Vote/Preference rows, compares
candidate context and key/format metadata, and checks the authenticated payload.
All protected/public tallies and SEC17 release retain this gate. Election-level
participation and ballot counts must agree; the verifier never joins individual
voter records to individual ballots. Missing/invalid evidence or a missing pair
blocks results and preserves the existing privacy-safe audit response.

## Findings and STRIDE treatment

| Finding | Treatment / remaining limit |
| --- | --- |
| SEC07-F01: Direct voter identity in ballots/evidence | Removed from new-schema rows, relationships and storage JSON. Supported v2 legacy rows require explicit verified conversion. |
| SEC07-F02: Review nonce/session join | Accepted evidence no longer stores review nonce/digest; completed reviews delete atomically. Historical copies remain outside this new-schema guarantee. |
| SEC07-F03: Timestamp and sequential ordering | No accepted-ballot timestamps or sequential IDs; random IDs and WITHOUT ROWID avoid those persisted joins. Transaction observation remains possible. |
| SEC07-F04: Split acceptance causes duplicates or partial state | Participation uniqueness, writer lock and one acceptance transaction remain; collision and failure tests require rollback/retry. |
| SEC07-F05: Old schema/evidence remains identifying | Initialization rejects legacy schemas before creating/seeding unrelated data. No automatic conversion, deletion or re-signing. The explicit offline upgrade verifies v2 sources before conversion. |
| SEC07-F06: Browser/log disclosure | Review binding removed on success; no-store on voter responses. Application-owned source has no local/session storage, console logging or remember-me flow. Existing audit safeguards remain. |

| STRIDE category | Relevant treatment |
| --- | --- |
| Spoofing | Preserve authenticated identity, MFA/session and current SEC01 authority before acceptance; minimal storage is not a new authorization token. |
| Tampering | Authenticate minimal semantic ballot fields and candidate context; reject additional fields, altered evidence and unsupported storage versions. |
| Repudiation | Generic participation confirmation only; no identity-to-ballot receipt introduced. Rollback preserves consistency. |
| Information disclosure | Remove direct identity, review keys, unnecessary times and insertion-order IDs from accepted storage. Keep identity-side participation separate. |
| Denial of service | Roll back partial writes/deletion/collisions; fail closed on invalid evidence/count mismatch; report legacy incompatibility explicitly. |
| Elevation of privilege | Preserve role, eligibility, password/MFA/session and admin approval boundaries. |

## Attack tree

```text
Correlate voter with accepted ballot (OR)
|-- Read user/voter field in ballot or stored evidence       [removed in new schema]
|-- Join participation to ballot ID                         [no shared identifier]
|-- Join review nonce/session digest to accepted evidence    [removed in new schema]
|-- Match persisted timestamps/sequential IDs/implicit rowid [removed in new schema]
|-- Inspect old schema, backups or transaction journals      [legacy/residual risk]
`-- Observe server request/transaction timing or voter screen [residual risk]
```

Random IDs and table separation do not provide protection against an attacker
who controls the application server. Small elections and distinctive rankings
may reveal information through results. Backups and transaction logs can preserve
old identity associations. Logical deletion does not establish physical erasure.
Participation records are not separately MAC-authenticated; coordinated changes
to identity-side state and ballot storage, and whole-database rollback, are not
prevented by the aggregate count check. No broader SEC02/SEC06/SEC09 control is
claimed beyond the integration necessary for SEC07.

## Browser-state handling

### Foundation integration — 23 October 2026

Reconciled against foundation commit `3a7afdada9d4a0e6cb4218c70eb7e37937a0cb82`.
Foundation password-reset/MFA/session behavior is preserved. Its SEC18 receipt
feature is adapted to avoid reintroducing `Vote.user_id`, ballot timestamps or
a voter-to-receipt lookup. A nullable unique receipt is necessary lookup data;
historical records retain NULL. Ordinary initialization adds this field only
after SEC07 schema checks; identity-bearing source stores still need explicit
verified migration. Migration accepts the known v2 schema with an optional
receipt and preserves receipt/ranking associations without an identity map.

Receipt delivery occurs once in the confirmation redirect fragment. Browser
code validates a 32-character lowercase hexadecimal code, uses `textContent`,
removes the fragment with `history.replaceState` and never writes web storage
or cookies. Generic confirmation GETs cannot recover receipts from identity.
This requires JavaScript. User devices, redirect inspection or saved receipts
remain outside any physical-erasure claim; no browser-wide erasure is promised.

Public verification accepts a receipt by POST, verifies its election's current
stored ballots and rechecks receipt membership under the verification lock.
It renders no identity, preferences or acceptance timestamp. Stored verification
failure blocks the lookup and emits the existing privacy-safe SEC08 event.
Receipt codes are not authenticated by v3's semantic ballot MAC; this lookup
does not independently prove receipt mapping authenticity or tally inclusion.
The receipt field must therefore not be described as a cryptographic vote proof.

Combined foundation integration verification: **1,086 passed, 21 skipped**, one
existing SQLAlchemy warning, in 254.12 seconds. Browser tests passed **11 cases**
across voting and receipt scripts. Focused checks additionally passed 104 cases
and a final 55 receipt/schema/migration cases. The resolved working files preserve
foundation password-reset and SEC18 behavior with the SEC07 privacy boundary.
No live database or Git history was changed during this reconciliation; recording
the Git merge remains subject to the maintainer's AGENTS.md restriction.

A committed vote removes its completed review and transient `ballot_binding`,
while keeping login/MFA active. Failure restores pending state. Other election
tabs that shared that browser binding require a new review. Old signed cookies
cannot be remotely erased; replay after accepted participation remains denied.
Voter responses use `Cache-Control: no-store`; this does not guarantee erasure
from history, screenshots, extensions or browser internals. No browser-wide
storage deletion, console suppression or right-click restriction is added.
Application source review excludes third-party CDN assets and browser software.

## Verification evidence

Earlier checkpoints recorded 73 tests, then 161 affected tests; the review-cleanup
checkpoint's full suite recorded 1,017 passed and 21 skipped. These are historical
results and are not the verification result for the new storage format.

`tests/test_sec07_minimal_storage.py` adds physical schema/key/foreign-key checks,
WITHOUT ROWID checks, a strict payload allowlist, independent v3 HMAC derivation,
rejection of nine identifying/unnecessary fields, independent ballot IDs,
identifier-collision rollback/retry, and partial-tally blocking after deleting a
complete ballot/evidence pair. Existing SEC02 raw-SQL/concurrency tests now
assert participation uniqueness, retaining database enforcement independently of
the friendly duplicate lookup. Former identity-based assertions are updated to
assert the participation boundary and independently verified choices.

Legacy initialization tests require a clear error, unchanged historical rows and
no extra tables when a legacy schema is found. Preferential transfer/tie,
SEC08 tampering, voter flows, current eligibility and SEC17 publication tests
remain required. Test stores isolate both SQLite binds and use fictional data.
Current storage checkpoint: **1,019 passed, 21 skipped, one existing SQLAlchemy
reserved-name warning**, in 234.29 seconds. Command:

```bash
python -m pytest -q
```

The run used `/private/tmp/evp-preferential-venv/bin/python` and disposable test
stores. The 14 new minimal-storage cases are included. The focused privacy,
participation, concurrency, schema and model run also passed 59 cases. Skipped
tests are not passing evidence; opt-in Docker workflows were not enabled.

## Initialization and migration readiness

### Explicit offline conversion

`migrate-sec07` is verification-only by default; `--apply` explicitly enables
conversion. Neither startup nor `init-db` calls it. Both modes take the SQLite
write lock before reading authoritative source rows. Operators must still stop
all application writers, back up both stores and disable SQL statement logging.
The command rejects SQL echo/engine INFO logging before reading sensitive rows.

Supported input is the known identity-bearing SEC08 v2 schema with complete
rankings. Verification independently reconstructs its original canonical payload
and checks the original `evp-sec08:storage:v2` MAC using the configured active or
retired verification key. It also checks source/evidence membership, candidate
meaning, rank completeness, nonces, identity/election pairs, participation
consistency, foreign keys and the audit chain. It does not re-evaluate present
eligibility to invalidate previously accepted ballots. Unsigned/v1/malformed
sources, unknown keys and unsupported custom schema dependencies are rejected.

All source ballots must verify before tables are rebuilt. Apply constructs
minimal tables and random independent IDs, reconstructs participation only from
verified source pairs, clears all review rows, and signs v3 evidence with the
active key. It flushes the generic migration audit event, independently verifies
new rows, compares complete per-election ranking multisets and checks foreign
keys before commit. Audit event details contain only format versions and CLI
source, with no actor, IP, ballot IDs or payload. No reverse ID mapping is stored.

V3 evidence attests to the verified conversion, not a new voter confirmation.
Original identity-bearing v2 payloads/tags are removed from active ballot storage;
old backups may retain them and can still reveal correlations. The migration does
not establish physical erasure or independent historical provenance after loss
of the original keys/copies. Existing status/release decisions, saved draws,
historical audit entries and registry data are preserved.

Verification-only checks roll back without changing source or review state.
Any conversion/signing/verification/audit/commit failure rolls back original
schema and rows together. Repeated apply on a current schema is a no-op, not a
claim that current data were verified; use `verify-ballots` for that check.

Thirty-two tests in `test_sec07_migration.py` cover read-only preview, apply,
idempotence, corrupt/unsigned sources, missing/retired keys, duplicate JSON keys,
missing historical participation, empty stores, dependency rejection, actual
saved-draw tie resolution, post-upgrade voter confirmation/duplicate denial and
rollback after signing, post-verification, audit and commit errors. Test fixtures
enable SQLite foreign keys and assert that both source schema and rows survive
failed conversion; successful conversion preserves registry bytes and prior
audit entries. These fixtures are independently signed with test-only v2 keys.

The final focused run passed **75 tests** (32 migration cases plus storage,
schema, acceptance and review regressions), with the existing SQLAlchemy warning.
The full-suite run passed **1,050 tests, with 21 skipped and one existing warning**,
in 243.48 seconds. Its collection preceded the last custom-trigger test; the
subsequent 75-case focused run includes that test and the final audit-flush ordering.
Opt-in Docker workflows were not enabled; skipped cases are not passing evidence.

Fresh isolated databases can be initialized and seeded normally. Repeated normal
initialization must preserve new-schema data and evidence. On existing legacy
schemas, `init-db` and `seed-demo` stop with a specific upgrade message; they do
not silently drop the old index or voter fields, backfill identity from anonymous
ballots or authenticate old ballots with the current key.

The `migrate-sec07` command provides the deliberate upgrade for signed SEC08 v2
stores. Do not restart the application on an old store until conversion and
post-upgrade validation have completed. A full reset is
an alternative only for explicitly disposable demo data and deletes both managed
stores. No reset, migration or live-data inspection was performed for this work.
