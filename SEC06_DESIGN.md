# SEC-06 identity-separated ballot storage — Issue #13

Priority High; complexity High. Requirement: participation/eligibility information
must be separated from stored choices so a stored ballot does not directly
identify its voter. Selected Part Two solution: separate identity/participation
from ballot content using a single-use voting authorization.

## Checkpoint 1 scope and deployment state

This checkpoint adds target models and a read-only migration preflight. It does
not switch production acceptance, tallying or UI to the new tables, execute a
migration, or claim existing identifiable ballots have become private. Existing
`Vote`, preferences, evidence, reviews and user relationships remain unchanged.
No new unsigned ballot submission path exists. The target tables stay empty
under the current voting service.

Normal `create_all()` can add the new empty tables; it does not transform old
records. There is no automatic SEC-06 migration at startup, seeding or init-db.
Do not deploy the later cutover code until its reviewed migration is ready.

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
         +-- ONE SQLite acceptance transaction [checkpoint 2]
                +-- VoterParticipation(user, election)
                +-- Ballot(random independent ID, election, choices)
                      +-- BallotPreference
                      +-- BallotEvidence

No persistent identifier connects the participation row to a specific ballot.
Results read only the ballot domain after mandatory stored-integrity verification.
```

Schema constraints alone cannot enforce the entire cross-domain atomic
invariant without linking the domains. The existing SEC-02 locking/transaction
service must enforce it at checkpoint 2: review consumption, participation
insertion, independent content/evidence storage and review cleanup commit or
roll back together. Duplicate ledger keys remain a database-level final guard.
Candidate membership/full ranking checks remain in the authoritative service.
SQLite still serializes writers; lock exhaustion must fail safely and permit
an appropriate fresh retry. No multi-database atomicity is assumed.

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

## Reviewed migration procedure to implement and test later

There is deliberately no executable migration command in checkpoint 1.

1. Develop the migration on generated historical fixtures and temporary SQLite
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
   schema/version readiness gate in the later cutover implementation.
7. Exercise dashboard, duplicate rejection, confirmation, result verification
   and restart behavior against the migrated copy. Rehearse failure recovery.
8. Present the tested migration and consequences for explicit maintainer approval
   before any irreversible anonymisation of actual local/Docker data. Approval
   has **not** been requested or granted at checkpoint 1 because no executing
   persistent migration is being proposed yet.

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

These are schema and preflight tests, not proof of executed migration or final
AC1–AC12 completion. Atomic target acceptance, UI/tally integration, actual
migration implementation, comprehensive concurrency/privacy regressions and
final verification remain in checkpoints 2–5.

This is logical separation in one database, not cryptographic anonymity or
isolation from a database/server administrator. In-flight authenticated envelopes
still contain voter context and choices to enforce existing SEC08 controls;
they must never be persisted with target ballot IDs. A server operator can
observe incoming requests. Existing session/audit/request times, small elections,
backups and database internals may permit indirect correlation. Removing precise
target timestamps reduces an avoidable linkage; it does not implement all of
SEC-07 or promise traffic-analysis resistance. Broader SEC-09 credentials,
SEC-18 receipts, mixnets and end-to-end verifiability remain outside SEC-06.
