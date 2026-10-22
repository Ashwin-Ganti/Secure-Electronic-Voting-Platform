# SEC06 operations after foundations integration

Use the shared SEC07 `Vote` store and `VoterParticipation` ledger described in
[the current SEC06 design](../SEC06_DESIGN.md). Do not create a second Ballot
store, restore voter fields to Vote, or persist receipt-to-account mappings.

## Configuration and startup

Keep independent session/audit/ballot keys and retain old verification keys.
The registry remains a separate bind. Normal `init-db` checks schema compatibility
before creating/seeding tables; it refuses identity-bearing historical layouts
rather than automatically converting them. New submissions use v2 reviews and
identity-free v3 storage evidence. Receipts are independent of voter identity.

Preserve the foundations SEC19 topology: localhost **5056** is published by the
HTTP development proxy; Gunicorn web workers remain internal. Local Python uses
Flask's default **5000** with direct proxy-header trust disabled. Secured SEC10
Compose/TLS is a separate topology. See [SEC19 operations](../docker/nginx/README.md).
Do not start the updated application against an old database before planning its
supported offline migration. Starting containers is not required to test code.

## Historical migration

Original identity-bearing SEC08 v2 data requires verified offline conversion.
Stop writers and back up both application and registry stores using SQLite's
backup API or another WAL-aware procedure. Never copy only a live main file.
Configure a separate application context for the two private rehearsal copies,
using original keys, then check through the SEC06 adapter:

```python
# Inside the application context configured for the isolated copies.
from evp.extensions import db
from evp.services.identity_separation import (
    inspect_legacy_separation, migrate_verified_legacy_ballots,
)
check = inspect_legacy_separation(db.engine)
# On a disposable copy only, after reviewing the supported source format:
result = migrate_verified_legacy_ballots(db.engine)
```

The engine must match the current application context. The check takes an offline
SQLite lock and rolls back without changing live records. Reports contain only
ballot/election totals and `checked`, `applied` or `already-current` state. Current
schema is not a claim that all stored ballots have verified: run `verify-ballots`
as well. The underlying foundations `migrate-sec07` command checks by default;
its `--apply` flag is an explicit maintenance operation, never normal startup.

The converter authenticates old MACs/candidate meaning, complete rankings,
participation and audit state. Rebuilt storage uses independent IDs and minimal
v3 evidence. Output verification compares full ranking multisets and participation
and preserves supported receipt/counting state. Failures roll back schema, rows
and migration audit changes. Retry only after resolving the failure and inspecting
commit state; a lost acknowledgement does not establish that no commit occurred.

Earlier SEC06 snapshots containing `ballot`, `ballot_preference`, `ballot_evidence`
or `ballot_storage_version` require **a separately reviewed conversion**. The
SEC06 adapters deliberately reject those layouts, even empty shells. Do not
bypass that rejection, discard their records, reinterpret their MAC purpose or
claim that a v2-to-v3 conversion covers them. Inconsistent, unsigned or unsupported
history must also remain unchanged for review.

No real-data migration/reset is authorized by conflict resolution. Obtain separate
explicit approval before transforming actual local/Docker data. Prepare a tested
copy, tally/participation comparisons, compatible code, keys, downtime and restricted
backup-retention plan first. Once approved, operate offline and verify CLI checks,
dashboard, confirmation, duplicate denial, eligibility, receipts, independent tally
validation and controlled publication before reopening.

## Recovery and privacy

A successful conversion does not retain an old/new ID or voter-to-ballot map.
Restoring a pre-conversion snapshot restores identified ballots and can discard
later activity. Stop writers and reconcile application/registry snapshots before
any version-compatible restoration. Never automatically downgrade schema.

WAL/journals, free pages, exports and backups can retain earlier identities and
choices. Logical retirement/rollback does not prove physical erasure. Timing,
small elections, request observation and full server/database access remain
correlation risks. SEC06/07 separation, SEC08 integrity and SEC18 receipt lookup
do not provide cryptographic anonymity, mixnets or end-to-end verifiability.

## Testing and manual checks

```bash
python -m pytest -q
docker compose build web
docker compose run --rm --no-deps web python -m pytest -q
```

These tests isolate both binds. The container test command overrides app startup;
it does not migrate/reset the host database or start the proxy. Live SEC10/SEC19
proxy/load tests require their own opt-in disposable deployments.

On disposable data, complete normal MFA/password requirements, authorize only the
selected voter/election, review and confirm a full ranking. Inspect `vote` and its
preferences/evidence: no voter, review, session or timestamp fields. Inspect the
separate participation key; confirm dashboard/ownership and duplicate 409 behavior.
A receipt is handed off once through a URL fragment, not an account cookie or
audit mapping. An ineligible voter must still be denied. Verify admin results,
SEC13 two-admin status changes and SEC15/SEC17 validation/publication.

Read [the verification record](../SEC06_DESIGN.md#conflict-resolution-verification)
for actual test results. No real project database was used as an acceptance or
migration fixture during this integration.
