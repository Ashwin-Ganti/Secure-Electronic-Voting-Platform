# SEC07 — Ballot Metadata Minimisation: Security Report

Project: Electronic Voting Platform, Assignment 3, Group 24.
Assessment date: 22 October 2026.
Scope: participation storage/lookups and transient review/browser-binding cleanup.
Status: **partial implementation; SEC07 is not satisfied yet**.

Related design: [SEC07 implementation plan](../SEC07-implementation-plan.md).
This is a source review and automated regression report for the coursework
prototype, not a penetration test or production security certification.

## Requirement and assessment

Stored ballots shall exclude unnecessary metadata that could be used to
correlate a ballot with an individual voter.

| Acceptance criterion | Current assessment | Evidence or remaining gap |
| --- | --- | --- |
| AC1: Ballot record contains no voter identity | Not met | `Vote.user_id` and `BallotIntegrity.user_id` still identify the voter. The authenticated storage payload also includes `voter_id`. |
| AC2: No unnecessary source IP/session/device identifiers | Partially addressed; not established across storage | The new participation table has none. Newly completed reviews and browser ballot bindings are removed, but historical review/evidence joins remain and evidence still stores a nonce digest. |
| AC3: Only election-processing fields remain | Not met | Ballot creation time, evidence acceptance time and identifying review/evidence links remain. The new participation table contains only the required voter/election pair. |
| AC4: Removing metadata does not break tallying | Pending final implementation | Existing verification and acceptance regressions pass with the new participation write. Metadata has not yet been removed, so this does not establish AC4 for the final design. |

## Changes implemented

`VoterParticipation` in `evp/models.py` stores only `user_id` and `election_id`.
Together these fields form its composite primary key. Its foreign keys reference
the user and election tables; there is no ballot reference, timestamp, nonce,
session binding, device identifier, IP address or payload digest.

`accept_ballot` in `evp/services/ballot_submission.py` now writes participation
within the existing acceptance transaction. Review consumption, participation,
ballot, preferences and integrity evidence either commit together or roll back.
The duplicate check recognizes both the new participation record and historical
Vote records. Constraint-error translation recognizes only the known duplicate
participation constraints; unrelated integrity failures remain errors.

The old Vote unique index remains active. Dashboard, confirmation and acceptance
now use `evp/services/participation.py`. Current participation checks return a
boolean without reading Vote. Historical compatibility checks project only
existence or election IDs, never a Vote object or ranking. Dashboard election IDs
combine both stores so mixed old/new history remains visible without backfilling.
The former `existing_vote` object lookup has been removed. Election-wide stored
verification still runs before post-voting confirmation/candidate information.
These changes are a foundation for separation, not evidence of anonymous ballots.

## Data flow and trust boundaries

```text
Authenticated voter + current server session
    -> SEC01 eligibility and election checks under acceptance lock
    -> SEC08 submission envelope and current review verification
    -> conditional single-use review claim
    -> one database transaction:
         participation (voter ID, election ID; no ballot reference)
         existing identifiable Vote and full preferences
         existing identifiable SEC08 evidence
    -> delete the completed review within that same transaction
    -> commit, or rollback all acceptance changes
    -> clear transient browser ballot binding after committed success
    -> existing generic confirmation
```

The browser's rankings and envelope remain untrusted inputs. Server-issued
authentication does not replace current eligibility checks. The application
server observes identity and choices during submission. The database still
contains persistent identity-to-choice links in this checkpoint.

## Findings and treatment

| ID | Finding | Impact | State / required treatment |
| --- | --- | --- | --- |
| SEC07-F01 | Ballot and integrity evidence contain voter identity, including inside authenticated JSON. | Database readers can associate an individual with preferences. | Open. Remove identity from both physical records and storage payloads in a coordinated SEC08 format upgrade. |
| SEC07-F02 | Accepted evidence and historical consumed reviews share `nonce_digest`; review includes voter identity and session binding. | A hashed nonce remains a join key; hashing does not remove the relationship. | Partially treated. New completed reviews are deleted atomically; legacy reviews and stored evidence identifiers still require the explicit storage upgrade. |
| SEC07-F03 | `Vote.created_at`, evidence `accepted_at` and sequential identifiers expose timing/order information. | Other records or observations may help correlate voter activity and ballots. | Open. Remove unnecessary ballot timestamps and use an independent opaque ballot identifier in the target format. |
| SEC07-F04 | Participation must survive identity removal without partial acceptance or duplicate voting. | A non-atomic split could block a voter without recording a ballot, or permit repeat voting. | Foundation implemented. Minimal participation is atomic with current acceptance; retain concurrency/rollback tests through the final transition. |
| SEC07-F05 | Existing schemas, evidence and backups retain legacy identifying data. | New model definitions alone do not anonymize existing SQLite tables or copies. | Open. Provide explicit verified migration or a documented manual disposable-data reset; never silently re-sign or delete ballots. |
| SEC07-F06 | Identity can leak through logs, errors, receipts or post-voting lookup paths. | Storage minimisation could be defeated by another persistent join. | Review remains required during final implementation. No new identifying acceptance event or ballot receipt was added here. |

## STRIDE review

| Category | Relevant threat | Current control and remaining work |
| --- | --- | --- |
| Spoofing | A client impersonates another voter or reuses a foreign review. | Existing authenticated identity, session-bound SEC08 review and SEC01 checks remain; preserve them when storage is separated. |
| Tampering | Rankings or evidence are modified. | Existing SEC08 verification remains. Future minimal storage must authenticate independently reconstructed semantic ballot fields. |
| Repudiation | Participation and ballot acceptance disagree after an error. | One acceptance transaction includes both stores; rollback is tested. Confirmation must stay generic after identity removal. |
| Information disclosure | A database reader links identity to a ranking. | Main risk remains open through F01–F03 and F05–F06. Minimal participation alone does not close it. |
| Denial of service | A failed acceptance consumes participation without a ballot. | Storage failure rollback is tested; final migration and new format need additional failure-path tests. |
| Elevation of privilege | Valid integrity evidence bypasses eligibility or election authorization. | Existing authority checks remain in `_lock_and_check`; preserve MFA, session restrictions and admin approval workflows. |

## Attack tree

```text
Goal: correlate an individual with an accepted ballot (OR)
|-- Read Vote.user_id or evidence voter_id directly             [OPEN]
|-- Join consumed review to evidence using nonce_digest         [OPEN]
|-- Correlate acceptance times or sequential insertion order    [OPEN]
|-- Read identity/choices from an auxiliary log or response     [REVIEW]
|-- Recover identifying legacy data from old copies or journals [OPEN]
`-- Join the new participation table directly by ballot ID      [NO SUCH FIELD]
```

Absence of a ballot ID in participation prevents that direct schema join only.
It does not prevent correlation through the legacy records or database activity.

## Automated evidence

The first-checkpoint verification run completed with **73 passed, one warning**:

```bash
python -m pytest -q tests/test_sec07_participation.py tests/test_ballot_submission.py tests/test_sec02_security.py tests/test_participation_schema.py tests/test_models.py
```

The run used the existing Python environment at
`/private/tmp/evp-preferential-venv/bin/python`. Tests isolate application and
registry databases. The warning is the existing SQLAlchemy reserved-name warning.
The full suite was not run for this checkpoint; this report does not claim it was.

| New test in `tests/test_sec07_participation.py` | Verified behavior |
| --- | --- |
| `test_physical_participation_schema_has_no_ballot_link_or_metadata` | Actual SQLite columns, composite primary key and foreign-key targets match the minimal boundary. |
| `test_acceptance_persists_minimal_participation_with_verified_ballot` | Participation persists after acceptance and existing stored-ballot verification returns the submitted ranking. |
| `test_evidence_failure_rolls_back_participation_and_ballot` | Evidence-generation failure leaves no participation, ballot, preferences or evidence and does not consume the review. |
| `test_participation_alone_blocks_another_review` | Participation prevents a new review without needing an identifiable ballot lookup to succeed. |
| `test_database_rejects_duplicate_participation` | The database rejects a duplicate voter/election pair. |
| `test_normal_initialization_preserves_existing_ballots_and_participation` | Non-destructive initialization preserves participation and the existing evidence payload. |

Existing SEC02 tests additionally exercise current concurrent acceptance behavior.
This is regression evidence for the transitional transaction, not validation of
the future anonymous schema, full migration or all final acceptance criteria.

### Second-checkpoint verification

The participation-driven lookup checkpoint completed with **161 passed, one
existing warning**, using the same Python environment:

```bash
python -m pytest -q tests/test_sec07_participation_views.py tests/test_sec07_participation.py tests/test_sec02_acceptance.py tests/test_sec02_security.py tests/test_ballot_submission.py tests/test_voter.py tests/test_voter_submitted_view.py tests/test_confirmation_conflicts.py tests/test_sec01_foundation_integration.py tests/test_preferential.py tests/test_tiebreak.py tests/test_results_release.py
```

Nine new cases in `test_sec07_participation_views.py` verify that current
participation checks do not read ballots, legacy fallback retrieves only
existence, voter/election boundaries remain enforced, mixed history is deduplicated,
old/new confirmations and duplicate rejection work, participation alone drives
the UI, another voter cannot access confirmation, and participation does not
bypass current eligibility. The existing SEC02 constraint test now bypasses the
new boolean duplicate helper, preserving the database-enforcement assertion.
SEC08 failures still suppress unverified confirmation and candidate information.
Preferential counting, tie breaks and SEC17 release regressions passed. This was
an affected-feature run, not the full suite or a live-data migration.

## Transient review and browser-state cleanup

Newly completed `BallotReview` rows are now deleted in the same transaction as
acceptance. The conditional consumed claim still runs first, preserving the
single-use boundary under the SQLite lock. A failed deletion or commit restores
the pending review and rolls back participation, ballot and evidence. Replay
protection remains in participation and database uniqueness rather than relying
on retention of the consumed review. Existing consumed rows are not retroactively
purged by normal initialization or by viewing an already submitted ballot.

Only after successful service commit, the route removes `ballot_binding` from
the Flask session. Login identity, MFA, credential binding and authenticated
session token remain. Because the binding was shared across elections, an already
open review in another election tab must be prepared again. The server rejects
its stale confirmation and accepts a fresh, eligible review normally.

Every voter blueprint response now sends `Cache-Control: no-store`, including
validation redisplays, redirects and errors. This does not remotely erase old
signed cookies, undo screenshots or guarantee browser-history/cache erasure.
Normal authentication continues to issue session cookies without a persistent
remember-me option; it is not necessary to delete the login cookie after voting.

Source inspection of application-owned code found no `localStorage` or
`sessionStorage` usage, browser console logging, or remember-me flow. No storage
clearing script, console suppression or right-click restriction was added.
Third-party browser software, extensions and CDN assets are outside that review.

Nine tests in `test_sec07_review_cleanup.py` passed. They cover successful
server/browser cleanup with retained login, old-cookie/envelope replay denial,
database deletion failure with rollback/retry, failed verification with retained
review, stale review in another election, and no-store directives for voter
GETs, validation redisplays and review responses. Another 103 tests passed across
submission, SEC02 acceptance/routes/concurrency and session reauthentication.
Existing consumed-review assertions were updated to require removal after
successful acceptance, while failure assertions still require retryable state.

The persistent ballot/evidence identity, acceptance timestamps and legacy
correlation risks remain open. This cleanup does not establish AC1–AC4 or
complete the minimal ballot storage-format upgrade.

Full regression run after cleanup: **1,017 passed, 21 skipped, one existing
SQLAlchemy warning**, in 234.88 seconds, using
`/private/tmp/evp-preferential-venv/bin/python -m pytest -q`. Skipped tests are
not counted as passing evidence; opt-in Docker workflows were not enabled for
this run. No live voter data or database reset was used.

## Deployment and upgrade implications

Run the existing non-destructive initialization before using the updated model
against an existing database:

```bash
python -m flask --app evp init-db
```

It adds the participation table. It does not anonymize historical ballots,
backfill participation, remove old columns or re-sign integrity evidence. The
legacy duplicate lookup remains necessary until the explicit upgrade is ready.
No live database reset or migration was performed for this checkpoint.

## Remaining work and residual risks

Complete the coordinated model, storage authentication, lookup and migration
changes in the implementation plan. Test rejected and concurrent submissions,
legacy upgrade success/failure, physical schemas and payload allowlists,
preferential rounds/ties and SEC17 verified publication after metadata removal.
Review audit/error outputs and retained review/session state for indirect joins.

Even the target design does not protect against a compromised application server,
transaction-level observation, traffic timing, identifying backups or inference
from small elections and distinctive preference patterns. Logical deletion does
not guarantee physical erasure from SQLite journals, WAL files or old copies.
Encryption at rest, receipts and broader recovery/monitoring requirements remain
separate issues. This checkpoint must not be described as complete ballot secrecy.
