# SEC-06 identity-separated ballot storage — Issue #13

Priority High; complexity High. Requirement: participation/eligibility information
must be separated from stored choices so a stored ballot does not directly
identify its voter. Selected Part Two solution: separate identity/participation
from ballot content using a single-use voting authorization.

## Scope through checkpoint 4 and deployment state

Checkpoint 1 added target models and a read-only migration preflight. Checkpoint
2 added authenticated identity-separated persistence and stored verification.
Checkpoint 3 makes this the production HTTP preparation/acceptance path, integrates
participation-based dashboard/confirmation, and connects verified results and
publication to the separated ballot domain. No persistent migration is executed;
existing identifiable ballots have not become private.

`prepare_identity_separated_ballot` and `accept_identity_separated_ballot` in
`services/ballot_submission.py` reuse the existing SEC08 envelope/review checks,
SEC-01 eligibility and SEC-02 transaction lock. They are not client-selectable
storage flags. Existing role, MFA, password and session checks remain intact.
Successful acceptance deletes review metadata atomically with the participation,
ballot, preferences and integrity proof writes. No ballot ID enters the response
or the participation record.

Dashboard and confirmation ownership use `VoterParticipation`. Before migration,
legacy participation is projected using only user/election IDs; no choice or
ballot ID is retrieved for that purpose. Confirmation verifies election content
and shows participation status and candidate information without finding a
personal ballot. Candidate creation remains frozen after either format records
accepted content.

The shared tally gate verifies one storage domain per election. It supports
historical SEC08 verification pending migration, verifies separated content with
identity-free proofs, and rejects mixed domains, corrupt metadata or missing
proofs. Admin results, SEC17 publication/public results and the verification CLI
all use this gate; counting has no voter/participation join or raw-count fallback.

New HTTP writes require the complete target schema and an election without
identity-linked history. Such historical elections retain their existing status,
confirmation and verified results, while new ballots are blocked with a temporary
unavailability message pending reviewed migration. Neither the UI nor a request
parameter can select the legacy writer. The internal legacy APIs remain solely
for historical fixture/compatibility coverage and reject separated state.
An unchanged store without target tables remains readable by the legacy verifier;
new HTTP submission fails closed. A partial target schema also fails closed.

Normal `create_all()` can add empty target tables; it does not transform old
records. There is no automatic SEC-06 migration at startup, seeding or init-db.
Checkpoint 4 adds the explicit offline migration service and tests it only on
isolated fixtures/copies. Final operational instructions and verification remain
in checkpoint 5. No approval has been requested for a real persistent cutover.

## Inspected baseline

Branch: `13-sec06-separation-of-voter-identity-and-ballot-content`, starting at
`08b4960`. The clean starting checkout includes SEC-01, SEC-02, SEC-05, voter and
administrator MFA, password policy/reset, SEC08, SEC10 transport, SEC12 incident
audit/SEC14 monitoring, SEC13 approval and SEC17 publishing.

SEC-04's central permission policy is absent from this checkout. Existing
`role_required` checks remain; this task does not implement or merge SEC-04.
SEC-07 metadata minimisation and SEC-18 receipts are not present here.

SEC-02 has no separate permanent participation table. `Vote` combines permanent
participation with choices and has unique `(user_id, election_id)`. `BallotReview`
is the expiring, session-bound single-use review claim; it cannot replace the
permanent participation ledger because review supersession/expiry must not
restore a consumed opportunity. The target participation table replaces Vote's
participation role at cutover; there will be one authoritative ledger, not two
competing acceptance paths.

## Current identity links and affected paths

| Location | Current coupling | Planned change in subsequent checkpoints |
| --- | --- | --- |
| `models.User.votes`, `Vote.user` | Account directly resolves choices | Remove legacy relationship at approved cutover |
| `Vote` | Voter, election, first choice, integer ID and precise timestamp | Participation keys in identity domain; content under independent random ballot ID |
| `VotePreference` | Rankings link to an identified Vote | Rankings refer only to new Ballot |
| `BallotIntegrity` | User, vote ID, nonce digest, acceptance time and signed JSON containing voter ID/ranking | New structured evidence without identity, authorization IDs or legacy JSON |
| `BallotReview` | User/election, session binding, nonce/payload digests, expiry and consumed flag | Reuse authoritative single-use check; remove consumed review metadata at acceptance/cutover, with no ballot reference |
| `services/ballot_submission.py` | Locks election, checks eligibility/duplicates, consumes review and inserts identified Vote/evidence atomically | Adapt that one transaction to participation plus independent ballot/evidence |
| `services/participation_schema.py` | Installs legacy Vote participation uniqueness | Retain legacy upgrade compatibility until explicitly reviewed cutover |
| `services/voting.py::existing_vote` | Looks up a person's Vote | Participation lookup with no returned ballot |
| `services/voting.py` result/release helpers | Count verified identified Vote preferences | Count verified identity-free ballot preferences; preserve SEC17 verification gate |
| `services/ballot_verification.py` | Reconstructs legacy identity-bearing storage MAC | Reconstruct identity-free fields from target rows; never verify payload against itself |
| `services/ballot_integrity.py` | Submission and storage MACs both carry voter context | Keep authenticated transient submission; purpose-separated stored evidence without voter/session/nonce fields |
| `voter/routes.py` dashboard/election/confirmation | Queries Vote by current user to determine participation | Use ledger; confirmation needs no personal ballot lookup |
| `admin/routes.py` and voter results | Rely on shared stored verification and tally helpers | Preserve existing handlers and failure/audit behavior through updated verification helpers |
| `cli.py` init/seed/verify-ballots | Additive schema/index upgrade; verify legacy stored evidence | Explicit reviewed migration and compatible verification; no anonymisation on startup |
| `services/audit.py`, security events and templates | Choices excluded from audit; precise event/session times still exist | Preserve append-only history and suppress new voter-to-ballot identifiers; disclose correlation risk |
| `tests/ballot_helpers.py`, vote/integrity/concurrency/UI tests | Fixtures create/read legacy Vote and voter-bearing evidence | Adapt by layer as services/routes change; retain attack and failure tests |

Read-only persistent inspection at checkpoint 1 found one application database:
`instance/docker/evp.sqlite`, containing **1 Vote, 3 VotePreference rows,
1 BallotIntegrity row and 1 BallotReview row**. There were no duplicate
voter/election groups or missing voter/election/candidate references. This was
a structural/count inspection, not a claim that its MAC was verified. The
registry database has no ballot tables; no local `instance/evp.sqlite` was found.
No persistent database was modified or reset.

## Target schema

All target tables use the existing application SQLite database. The registry
bind remains separate. One database permits one atomic SQLite acceptance
transaction; two independent database commits would not provide that guarantee.

| Table | Fields | Domain / constraints |
| --- | --- | --- |
| `voter_participation` | `user_id`, `election_id` | Identity domain. Composite primary key; row presence means participation consumed. No choice, ballot ID, digest, serial ID or timestamp. |
| `ballot` | Random 256-bit hex `id`, `election_id`, first-choice `candidate_id` | Content domain. Independent primary key; no voter/account/card/session/participation/authorization ID or timestamp. |
| `ballot_preference` | `ballot_id`, `rank`, `candidate_id` | Content domain. Composite primary key `(ballot_id, rank)`, unique `(ballot_id, candidate_id)`, positive rank. |
| `ballot_evidence` | `ballot_id`, `election_id`, `candidate_set_digest`, `version`, `key_id`, `tag` | Content domain. Evidence reconstructed from actual target rows; no opaque legacy payload, nonce digest or acceptance time. |

Ballot-domain foreign keys refer only to ballot, election and candidate tables.
There is no user-to-ballot relationship, participation FK or token bridge. The
common election/candidate metadata is intentionally shared. A singleton election
can still permit inference; separation is not a promise of anonymity sets.

```text
User -- SEC-01 eligibility / existing auth, role and session checks
  |
  +-- existing reviewed authorization (single-use, authenticated in memory)
         |
         +-- ONE SQLite acceptance transaction
                +-- VoterParticipation(user, election)
                +-- Ballot(random independent ID, election, choices)
                      +-- BallotPreference
                      +-- BallotEvidence

No persistent identifier connects the participation row to a specific ballot.
Results read only the ballot domain after mandatory stored-integrity verification.
```

Schema constraints alone cannot enforce the entire cross-domain atomic
invariant without linking the domains. The shared SEC-02 locking/transaction
service now enforces review consumption, participation insertion, independent
content/evidence storage and review cleanup in one commit/rollback boundary.
Duplicate ledger keys remain a database-level final guard; only that specific
SQLite uniqueness/primary-key violation is translated to duplicate participation.
Candidate membership/full ranking checks remain in the authoritative service.
SQLite still serializes writers; lock exhaustion must fail safely and permit
an appropriate fresh retry. No multi-database atomicity is assumed.

## Checkpoint 2 atomic acceptance and stored authentication

1. Obtain the existing SQLite election write lock before authoritative reads.
2. Refresh the stored user/election, require voter role and an open election,
   recheck all SEC-01 conditions, reject prior participation in either store,
   enforce the transition guard and verify existing stored ballots.
3. Authenticate the SEC08 envelope against the user, election, candidate digest,
   session binding, nonce, expiry and current unconsumed review. Validate the
   complete candidate ranking. No client-provided identity/eligibility claim
   substitutes for these checks.
4. Atomically claim the existing review with its conditional consumed update.
5. Insert the unique `VoterParticipation(user_id, election_id)` row. The content
   writer receives only election, ranking and candidate digest, never a voter,
   session or authorization identifier. Allocate a new independent random ID,
   then insert ballot, preferences and evidence in this same transaction.
6. Delete the consumed `BallotReview` row, including nonce/payload digests and
   session binding, in the same transaction. The submitted envelope is not
   persisted in the ballot store. No token-to-ballot translation is retained.
7. Commit once and return `AcceptedParticipation(election_id)`, with no ballot
   ID, choices, session identifier or per-ballot timestamp. Every error rolls
   back participation, all content/evidence and the review claim/cleanup.

SQLite still has one writer. Tests coordinate real concurrent connections;
there is no in-process voting mutex or independent identity/ballot commit.
If a transaction fails before commit, the same still-valid review can be retried.
Once committed, its permanent participation key prevents another acceptance.

Stored evidence reuses the existing explicit SEC08 key configuration, rotation
and HMAC-SHA256 implementation, with purpose `identity-separated-storage`.
It authenticates exactly ballot ID, election, first choice, full ranking,
candidate-set digest, format version and key ID. The existing format version
is retained with a distinct purpose label; legacy storage tags cannot be reused.
The target evidence stores metadata/tag only, without a redundant JSON payload.

`load_verified_identity_separated_ballots` reconstructs authenticated content
from the actual ballot/preferences and current candidate metadata in one locked
snapshot. Missing, moved, orphaned or modified content/evidence blocks output.
It never queries account/session/participation records. It works without the
identity ledger table, independently of the acceptance layer's schema checks.
No raw-count fallback is added. The shared result/release gate now dispatches
to this verifier for separated elections and rejects mixed-format content.

## Read-only migration preflight

`services/identity_separation.py::inspect_legacy_separation` is a Python service
for trusted maintenance/test callers, not an HTTP route or executing migration.
It opens an explicit SQLite read transaction for a coherent snapshot, performs
only reads, and returns aggregate summaries rather than voter-to-choice maps.
Original SEC08 verification keys must be available in the application context.

Checks include:

- Empty target tables, complete supported legacy schema and no orphan rows.
- Unique historical voter/election pairs and valid voter/candidate/election references.
- Complete consistent preference rankings, including first-choice agreement.
- Existing signed ranking verification against actual rows and candidate metadata.
- Per-election ballot, participation and first-choice totals for later comparison.
- Separate counts for verified rankings, unsigned rankings and legacy single-choice records.

Duplicates, bad references, malformed rankings, tampered evidence/metadata and
partially populated targets stop planning. No automatic deduplication, repair,
resigning or deletion occurs. Missing/wrong verification keys cannot certify
old history. A clean preflight is not authorization to migrate project data.

Unsigned or first-choice-only history is reported with `verified_source=False`.
Its contents remain untouched and visible in aggregate counts. Never invent
missing preferences or turn an unauthenticated historical record into trusted
SEC08 evidence by blindly resigning it. A reviewed legacy compatibility policy
is still required before cutover of such databases; existing foundation failures
for unsigned/incomplete preferential history must not become a raw-count fallback.

## Explicit migration service and reviewed procedure

`migrate_verified_legacy_ballots(engine)` now implements the cutover. The engine
argument is mandatory; the service is never called by startup, seeding, routes
or normal init-db. Only disposable test stores/copies have been migrated. There
is no CLI migration command at checkpoint 4.

The service acquires `BEGIN IMMEDIATE` before preflight, verifies signed source
rankings under the original SEC08 keys and rejects unsigned/incomplete history.
It creates missing target tables transactionally, validates existing target
columns, PKs, FKs, uniqueness and check constraints, and requires empty targets.
Identity pairs are written independently; content stripped of source/voter IDs
is shuffled before independent random ballot allocation. No translation table,
old ID, nonce, timestamp or identity-bearing payload is copied into ballots.

Before retirement, it verifies each new proof against actual rows and compares
exact participation pairs, ballot counts and full ranking multisets. It compares
preferential counts using existing saved tie draws without generating new draws.
Old Vote/Preference/Integrity rows and all outstanding reviews are deleted inside
the same transaction. Empty legacy schema shells remain for framework/schema
compatibility, with insert/update rejection triggers. A singleton
`BallotStorageVersion(id=1, version=1)` records global cutover without identity,
ballot or time references. The service also blocks legacy callers in empty/new
elections after cutover. Results reject unsupported versions or reintroduced
legacy content. SQLite FK/integrity checks precede the single commit.

Any pre-commit failure rolls back live records, created tables, triggers and the
marker. Repeat migrations are rejected. Rollback of a write transaction does
not promise identical free pages; preflight alone has byte-preservation tests.
There is no automatic repair or downgrade. The reviewed operational steps are:

1. Rehearse the migration on generated historical fixtures and temporary SQLite
   copies. Cover empty installations, verified historical rankings, duplicate or
   inconsistent history, unsupported legacy formats, tampering and rollback.
2. Stop writers and take a consistent SQLite snapshot using the backup API or
   an equivalent WAL-aware procedure. Copying only a live main file is unsafe.
   Retain required integrity verification keys separately from the database.
3. Run preflight on the isolated copy. Verify every authenticatable historical
   ballot before transforming it. Block inconsistent history for review.
4. In one database transaction, create participation state for every accepted
   voter/election pair, allocate fresh independent ballot IDs without preserving
   legacy IDs, copy choices/ranks and create identity-free storage evidence.
   Do not retain an old/new ID translation table, identifiable token-to-ballot
   bridge or cross-domain timestamps. Use independent ordering for bulk domain
   writes; insertion order alone does not provide strong unlinkability.
5. Compare old/new participation counts, ballot counts, per-candidate first
   choices and complete ranking multisets. Verify new stored evidence and
   preferential-count outputs before committing. Any mismatch rolls back.
6. As part of the approved cutover, retire old Vote/Preference/Integrity storage
   and invalidate outstanding reviews without retaining identity-to-choice
   mappings in active tables/views/logs. Do not leave a legacy compatibility
   writer enabled alongside the new participation ledger. Enforce an explicit
   schema/version readiness gate; the implemented marker and rejection triggers
   enforce this for the supported schema.
7. Exercise dashboard, duplicate rejection, confirmation, result verification
   and restart behavior against the migrated copy. Rehearse failure recovery.
8. Present the tested migration and consequences for explicit maintainer approval
   before any irreversible anonymisation of actual local/Docker data. Approval
   has **not** been requested or granted: no execution against a real persistent
   store is being proposed at this checkpoint.

Backups, WAL/journals, free pages and previously copied databases can retain old
identity-linked records. A normal logical transformation does not prove secure
physical erasure. Backup retention, access and any offline cleanup require a
reviewed operational decision; do not claim historical unlinkability while an
unrestricted identifiable backup remains. Restoring a pre-migration snapshot
also restores identity links and can lose later ballots; rollback needs writers
stopped and a version-compatible deployment, never an automatic downgrade.

## Checkpoint evidence and privacy limits

`tests/test_sec06_schema.py` checks exact target column allowlists/FKs, absence
of identity relationships, random ID format, real uniqueness/rank constraints,
per-election participation and unchanged legacy acceptance at this checkpoint.
`tests/test_sec06_migration_preflight.py` uses generated votes and a SQLite backup
into a temporary file; it checks aggregate counts, byte-identical snapshots,
read-only statements, signed history verification, unsigned/legacy classification
and rejection of corrupted/partially migrated history without repair.

`tests/test_sec06_acceptance.py` now verifies real service acceptance, sequential
and concurrent duplicate rejection, two eligible voters, per-election voting,
eligibility revocation, admin/ineligible denial, stale/forged authorization,
transition guards and rollback/retry after insert, claim, cleanup, signing and
commit failures. It checks the response exposes no ballot ID and the review
metadata is removed only on success. Verification is exercised without access
to identity records. `tests/test_sec06_integrity.py` checks the storage field
allowlist, MAC purpose binding, key rotation and tamper/orphan detection.

`tests/test_sec06_integration.py` exercises the actual HTTP review/confirmation
path, participation ownership, duplicate denial, admin/voter boundaries,
two-voter tallying and controlled publication, candidate freezing, and tampered
or mixed-format rejection. SQL observation verifies that the dashboard does not
read separated ballots and counting does not read account/participation data.
Existing HTTP regressions assert the new storage and attack its proof/ranking
rows; historical-format fixtures are explicit and keep testing the old verifier.

`tests/test_sec06_migration.py` covers copied verified history, exact domain and
ranking preservation, multi-election counts, saved draws/publication, restart,
normal initialization, fresh acceptance and concurrency after cutover, pending
review invalidation, key rotation and rejection of unsafe source/target state.
Failure injection covers each write/retirement/marker stage, DDL, signing and
commit, with rollback and successful retry. The source copy remains unchanged.
`tests/test_sec06_privacy.py` checks persisted domains, responses and logs for
receipt/authorization bridges and rejects inconsistent cutover state.

These results are not proof of executed migration or final AC1–AC12 completion.
Final traceability, operational documentation and local/Docker verification
remain in checkpoint 5. The new MAC
preserves the existing stored-integrity boundary; it adds no blind credentials,
voter receipts or broader SEC-09 protocol.

This is logical separation in one database, not cryptographic anonymity or
isolation from a database/server administrator. In-flight authenticated envelopes
still contain voter context and choices to enforce existing SEC08 controls;
they must never be persisted with target ballot IDs. A server operator can
observe incoming requests. Existing session/audit/request times, small elections,
backups and database internals may permit indirect correlation. Removing precise
target timestamps reduces an avoidable linkage; it does not implement all of
SEC-07 or promise traffic-analysis resistance. Broader SEC-09 credentials,
SEC-18 receipts, mixnets and end-to-end verifiability remain outside SEC-06.
