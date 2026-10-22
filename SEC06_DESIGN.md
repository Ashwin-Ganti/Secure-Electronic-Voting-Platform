# SEC-06 identity separation — foundations integration

Requirement: SEC-06, issue #13, High priority and High complexity. Voter
participation must be separate from stored choices, without a persistent
voter-to-ballot reference. This remains a demonstration prototype.

## Integration decision

SEC06 was originally developed from `08b4960` with separate `Ballot` tables.
Foundations `07f3119` subsequently merged SEC07's identity-separated `Vote`
schema, SEC04 permissions, SEC18 receipts, SEC15 validation and SEC19 availability.
The maintainer approved using the shared foundations architecture when resolving
these conflicts. There is now one ballot store and one participation ledger.
The old SEC06 parallel models, writer and cutover-marker protocol are retired
from active code; their earlier checkpoint evidence is historical Git history,
not a description of the integrated implementation.

## Current architecture

```text
Voter account -> MFA/password/session/SEC04 permission checks
             -> current SEC01 eligibility and election checks
             -> SEC08 authenticated single-use review
             -> one SQLite acceptance transaction:
                  VoterParticipation(user_id, election_id)
                  Vote(random independent id, election, first choice, receipt)
                    -> VotePreference(full ranking)
                    -> BallotIntegrity(identity-free v3 payload/MAC)
                  delete completed review
             -> commit, retire browser ballot binding
             -> generic confirmation + transient SEC18 receipt handoff

Verified rankings -> preferential counting -> SEC15 validation -> SEC17 release
```

| Table | Fields / separation |
| --- | --- |
| `voter_participation` | Composite `user_id`, `election_id` key; no ballot, receipt, choice or timestamp |
| `vote` | Independent random 64-hex `id`, `election_id`, first-choice `candidate_id`, optional independent SEC18 `receipt_id`; no voter/session/time |
| `vote_preference` | `vote_id`, `candidate_id`, `rank`; composite primary key, candidate uniqueness and positive rank |
| `ballot_integrity` | `vote_id`, election, candidate digest, version, key ID, payload, tag; v3 payload has no identity or review metadata |
| `ballot_review` | Current identity/session/nonce/payload digests and expiry; deleted atomically after acceptance |

The four accepted-data/participation tables use `WITHOUT ROWID`. Ballot foreign
keys reference only election/candidate/ballot data. No account relationship,
participation key or receipt mapping identifies a particular stored ballot's
voter. Receipt codes are delivered once in a URL fragment, not persisted in the
voter's cookie, participation or audit record. The public verifier reveals only
recording status/election membership, not identity or ranking.

## Atomicity and counting

The existing SQLite write lock precedes authority/eligibility, participation and
integrity checks. A conditional review claim, unique participation insert,
ballot/preferences/evidence and review deletion commit together. Failures roll
back both domains and the review claim; concurrent duplicates accept once.
Unsigned casting is still rejected. SEC19 bounds SQLite waits without replacing
these controls or changing journal/isolation mode.

Counting consumes verified identity-free rankings without voter/account joins.
The shared verifier additionally checks aggregate participation cardinality per
election, selecting no voter IDs. Missing participation/ballots cannot silently
yield a partial result. SEC15 validation and SEC17 publication remain intact.

## Migration and compatibility

The canonical maintenance service is `services/ballot_migration.py`; it verifies
signed identity-bearing SEC08 v2 history, creates the shared minimal v3 schema,
compares rankings/participation, preserves supported receipts and saved counting
state, and includes an anonymous migration audit event in its transaction.
`migrate-sec07` checks by default; `--apply` is an explicit offline operation.
Startup/schema initialization refuses incompatible historical layouts.

`services/identity_separation.py` retains SEC06 maintenance entry points as
adapters to that same service. An explicit engine must be the configured
application engine, so copies must have their own application context and both
isolated binds. Reports are `MigrationResult(ballots, elections, state)`; an
`already-current` report is a schema-state result, not a tally certification.
Checking takes an offline lock and rolls back; it is not a write-free SQL trace.

The adapters reject earlier SEC06 `ballot*`/cutover-marker layouts, including
empty shells, rather than silently ignoring or re-signing another format. A
separate reviewed conversion would be required for such snapshots. Do not
bypass that guard or remove rows to make a check pass. No real project data was
migrated, reset or reseeded as part of conflict resolution.

See [SEC06 operations](docs/SEC06-operations.md),
[SEC07 storage](docs/security/SEC07-security-report.md) and
[SEC19 integration](docs/sec19/INTEGRATION.md).

## Acceptance traceability

PASS claims apply to the shared new schema and supported, verified fixture
migrations. They do not claim that real historical data has been transformed.

| AC | Implementation/evidence |
| --- | --- |
| AC1: no voter fields in ballots | Exact physical schema, FK and payload allowlists: `test_sec06_schema.py`, `test_sec06_integrity.py` |
| AC2: participation remains available | One participation ledger; acceptance, dashboard and copied-migration tests |
| AC3: ballot-only query has no identity mapping | No account/participation relationships or cross-domain ID; schema and privacy tests |
| AC4: counts work | Verified ranking counts, no identity joins; aggregate-cardinality, release and foundations SEC15 tests |
| AC5: no persistent token/participation bridge | Review cleanup, payload allowlist and cookie/audit privacy assertions, including SEC18 handoff |
| AC6: duplicate submissions reject | Real concurrent service/HTTP requests and participation uniqueness |
| AC7: failures preserve atomicity | Trigger/signing/commit failures on acceptance; DDL/write/audit/commit rollback and retry during migration |
| AC8: current eligibility remains enforced | SEC01 denial/revocation tests and SEC06 acceptance coverage |
| AC9: status/confirmation use participation | Dashboard SQL, confirmation ownership, duplicate and copied-store HTTP tests |
| AC10: supported history preserved | Read-only-copy rehearsal, exact pairs/rankings/unrelated-state comparisons; foundations SEC07 saved-draw and migration coverage |
| AC11: no new identity-to-choice logs | Persisted identity/audit/cookie data excludes ballot IDs, receipts, payloads, tags and review secrets |
| AC12: controls preserved | Full combined suites include SEC04, SEC05, MFA/password/CSRF, SEC07/08/10/12/13/15/17/18/19 regressions |

## Privacy boundaries

This is logical separation, not cryptographic anonymity. The server sees an
authenticated submission and its ranking in flight. Timing, database journals,
small elections, backups, exports and privileged operator access can correlate
activity. MACs authenticate content; they do not encrypt it or prove voter intent
or election completeness. SEC18 receipts can be voluntarily disclosed by their
holder; no anonymity/anti-coercion claim is made. Restoring old snapshots restores
identity links. No physical-erasure or backup-retention action was performed.

## Conflict-resolution verification

The comparison target is the locally available foundations commit `07f3119`;
no pull, fetch, checkout, Git history merge, commit or push was performed.
Working files include foundations changes because the new shared schema depends
on its integrated controllers, migrations, permissions, receipt and tally code.
Both CI jobs retain their names and the maintainer's 25-minute job timeout.

- Foundations regressions before adding SEC06 cases: **1,522 passed, 22 skipped**.
- Adapted SEC06 cases: **112 passed**.
- Combined local suite: **1,634 passed, 22 skipped, 1 existing warning** in
  350.80 seconds, using the existing temporary Python environment and OpenSSL.
- Combined Docker suite: **1,632 passed, 24 skipped, 1 existing warning** in
  466.39 seconds, on the rebuilt Python 3.14 development image.
- Three-way file comparison: no predicted textual conflicts with cached foundations.
- Original-project backup: the canonical converter preserved **1 verified ballot
  and 1 participation pair** on disposable read-only backups of both stores;
  post-conversion CLI verification passed. Temporary copies were removed.
- Real databases: SHA-256 checksums of both persistent SQLite files were identical
  before and after verification. No real-data migration/reset was performed.

Opt-in live gateway/proxy/load suites remain optional. Full test runs do not
claim a live deployment or load result. The existing SQLAlchemy reserved
`metadata` warning is unchanged. Whitespace-only lines copied verbatim from
foundations are retained to avoid reintroducing overlapping text changes.
