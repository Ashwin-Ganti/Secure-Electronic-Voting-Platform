# SEC-20 recovery — checkpoints 1–3

These checkpoints provide paired recovery-set creation, verification, automatic
scheduling, retention and verified restoration to a new directory. Recovery drills
and final validation are subsequent checkpoints; SEC-20 is not yet complete.

With the existing local environment activated and `.env` prepared:

```bash
python -m flask --app evp backup create
python -m flask --app evp backup list
python -m flask --app evp backup verify <recovery-id>
```

`create` prints the recovery ID. `list` prints JSON with verified/invalid status;
verification errors exit nonzero. These operator commands expose no HTTP route.
Both source stores must already exist and contain the application's tables;
backup commands never initialize, seed, reset or migrate them.

Default storage is the project-root `backups/`, outside Flask's live `instance/`:

```text
backups/
  backup-<UTC timestamp including microseconds>-<random UUID>/
    evp.sqlite
    citizen_registry.sqlite
    manifest.json
```

Override `BACKUP_DIRECTORY` through the environment. Relative paths resolve
against the project root. Keep it separate from live data; an instance-directory
backup root is rejected. Custom local paths should be outside the repository or
covered by local ignore rules; do not commit recovery data.

The version-1 manifest records the UTC creation time, recovery ID, completion
status, application label and each fixed filename, byte count, SHA-256, SQLite
integrity status, schema fingerprint and SQLite user-version number. It contains
no row dumps, credentials, encryption/signing keys or host database paths.

SQLite's online backup API snapshots committed state, including WAL commits.
Both snapshots must pass full SQLite integrity checks, foreign-key checks and
required-table checks before a hidden staging directory is renamed into a
completed recovery set. Failures remove staging and do not publish a partial pair.
A bounded operation deadline prevents indefinite backup retries under contention
(`BACKUP_TIMEOUT_SECONDS`, default 30 seconds in Flask configuration).

Each snapshot is independently consistent. Sequential snapshots are **not** one
atomic transaction across both databases. Quiescing writers gives the strongest
paired application-level recovery point. SHA-256 detects changes relative to a
trusted manifest; an attacker who can replace both files and manifest can rewrite
the checksums. Recovery sets are not signed by this checkpoint.

Backups contain sensitive account, MFA, registry, audit and ballot state. New
recovery directories/files use restrictive POSIX permissions (700/600); filesystem
ACLs and host access still matter. Existing directory permissions are unchanged.
No backup encryption or new key-management scheme is introduced. Keep existing
audit and ballot verification keys separately available and unchanged for later
recovery verification; no secret keys are included in the manifest. Backup and
recovery-artifact directories are Git-ignored and excluded from Docker builds.

Existing audit records are included in the application snapshot. Manual CLI
operations now reuse the existing SEC12 audit service for backup-created,
verification-failed and restore-initiated/completed/failed events. See the audit
limitations below. Existing application behavior and session limits are unchanged.

Targeted tests use temporary databases and temporary backup directories:

```bash
python -m pytest -q tests/test_recovery_backups.py
python -m pytest -q tests/test_recovery_scheduler.py tests/test_recovery_compose.py
python -m pytest -q tests/test_recovery_restore.py
```

## Automatic backups and retention

Normal `docker compose up --build` now starts one `backup` service after `web`
becomes healthy. It builds the existing runtime image target and runs:

```bash
python -m flask --app evp backup watch
```

It creates the first backup immediately, then repeats at start-to-start intervals
without overlapping cycles or replaying missed intervals. Scheduling is separate
from Gunicorn, so changing the web worker count does not multiply backup jobs.
An OS file lock prevents a second scheduler using the same backup directory;
the OS releases ownership when the worker exits or crashes. The persistent
`.worker.lock` file itself is not a stale lock and should not be deleted.

| Setting | Default | Purpose |
| --- | --- | --- |
| `BACKUP_INTERVAL_SECONDS` | `300` | Target interval between backup starts |
| `BACKUP_RETENTION_COUNT` | `10` | Number of newest verified sets retained |
| `BACKUP_DIRECTORY` | `backups` locally; `/app/backups` in Compose | Recovery storage |

Set interval/retention overrides in your existing local `.env`; examples are in
`.env.example`. Recreate the service with `docker compose up -d --build` after
changes. Invalid interval/retention values make the worker process exit with an
operator error rather than changing the HTTP application or silently disabling
backups. Docker's restart policy may keep restarting that process until the
configuration is corrected; inspect the worker logs when backups are absent.

Only a successful new backup triggers retention. The newest configured count and
the current cycle's recovery set are preserved. If the protected current set is
older than that group, it is retained in addition. Manual `backup create` does
not prune immediately; the next successful automatic cycle applies retention.
Invalid sets, hidden staging, lock files, symlinks and unrelated artifacts are
never automatically deleted; an operator must inspect/remove them. The count is
therefore a limit on eligible verified sets, not a total disk-space guarantee.

Backup failures are reported as `backup_failed` and retried at the next interval;
they do not prune existing sets. Retention failures are separately reported as
`retention_failed`; a newly created recovery set remains usable. `--once` runs one
cycle and exits nonzero on either failure, useful for a manual check:

```bash
docker compose logs --tail=50 --timestamps backup
docker compose exec web python -m flask --app evp backup list
docker compose exec web python -m flask --app evp backup verify <recovery-id>
docker compose exec web python -m flask --app evp backup create
```

For an explicit one-cycle worker check, stop the scheduler first to avoid its
exclusive lock, then restart it afterwards:

```bash
docker compose stop backup
docker compose run --rm --no-deps backup python -m flask --app evp backup watch --once
docker compose up -d backup
```

Native Python development remains opt-in: run `backup watch` in another terminal
after initializing/seeding both stores. Ctrl+C/SIGTERM stops interval waiting;
an active bounded backup can finish first. No jobs start during Flask app
construction, tests, requests, or native Flask startup.

The prototype RPO is approximately five minutes at the default interval **while
backups succeed**, plus snapshot execution/scheduling delay. Failed backups or a
stopped worker increase the recovery gap. This is not a zero-data-loss guarantee.
Use logs and `backup list` to check that a recent verified point actually exists;
process uptime or application readiness alone does not prove backup freshness.

## Separate Docker persistence

- Live stores remain at `./instance/docker`, mounted as `/app/instance` in `web`.
- The backup worker mounts that same live directory read-only; it does not seed,
  initialize, migrate or write audit events into live databases.
- A separate project-scoped named volume, `backup_data`, is mounted at
  `/app/backups` in both `web` (manual commands) and `backup` (automation).
- `docker compose down` preserves both the host live data and backup volume.
- **`docker compose down -v` deletes the named backup volume/recovery sets.** It
  still preserves the host live databases. Export recovery sets outside that
  volume before deliberately removing it if they must be retained.
- The SEC-19 disposable test/load overrides redirect backup reads to their own
  isolated live-data volumes. Cleanup with `down -v` removes those test backups.
- `compose.secure.yaml` remains a separate SEC10 configuration; this checkpoint
  adds automation to default development Compose only.

The source directory's read-only mount is compatible with the current default
SQLite rollback journal. A future switch to WAL must ensure SQLite's WAL/SHM
files remain readable/available to read-only snapshot connections; SEC-20 does
not change journal mode. This local volume is independent of live-file loss but
shares the Docker host's failure domain: it is not an offsite/host-loss backup.

## Verified restore to a new directory

Restore never overwrites an existing directory or individual database, and it
does not change running application configuration. There is no in-place/hot
replacement mode. Choose a fresh directory for each attempt:

```bash
# Native Python: stop any backup watch process first.
python -m flask --app evp backup restore <recovery-id> --target-dir recovery-artifacts/restored-demo
```

For Docker, use the existing persistent host mount for a NEW subdirectory:

```bash
docker compose build web backup
docker compose stop backup
docker compose run --rm --no-deps web python -m flask --app evp backup restore <recovery-id> --target-dir /app/instance/recovered-demo
```

This writes both databases and a `recovery.json` receipt under
`instance/docker/recovered-demo/` on the host. The original two database files
remain unchanged apart from best-effort CLI audit events. `--no-deps` avoids
starting or seeding the broken application as a prerequisite to recovery. Keep
the existing local `.env` and original audit/ballot verification keys available;
restore does not initialize missing live stores or regenerate their keys.

The backup worker must be stopped: restore holds its OS lock through source
verification, staging and publication, so retention cannot prune its source.
If you only wanted an alternate test copy, restart scheduling afterwards:

```bash
docker compose up -d backup
```

The restore sequence is:

1. Verify the selected manifest, both SHA-256 digests and SQLite integrity.
2. Reject existing destinations, backup-storage paths and destinations that
   would contain configured live files. A new subdirectory inside the current
   instance mount is allowed; it does not replace the active parent files.
3. Copy only the verified, closed recovery files into a hidden staging directory
   under the destination's parent. Both databases always come from the same ID.
4. Recheck staged hashes, schema, SQLite integrity and foreign keys. Reuse SEC12
   audit-chain verification against staged application data and the current key.
5. Add a metadata-only receipt and rename the whole directory into place once.

An invalid source, incorrect audit signing key, copy failure, staging mismatch or
failed publication exits nonzero without publishing a completed target. Cleanup
removes staging on handled failures. A process killed during staging can leave a
hidden `.sec20-restore-*` folder for operator review; it is not a published restore.
No pair of individual database replacements can leave a half-restored target.
Operators must reserve the target for this command and avoid concurrent filesystem
changes there. The directory rename is process-failure protection, not a promise
of durability against host power loss or storage failure.

The receipt records source ID, UTC restore time, original database fingerprints,
audit verification and approximate staging/verification duration. That duration
is not the complete service-recovery RTO; the recovery drill will include readiness.

### Activate the restored pair only while offline

Keep the original databases for rollback. Stop all application processes and
SQLite viewers before changing live database paths/mounts. Never copy two restored
files over active SQLite databases. No automatic service cutover is performed.

For native Python, stop Flask first, then set BOTH `DATABASE_URL` and
`CITIZEN_REGISTRY_DATABASE_URL` to the absolute restored SQLite files in your
local configuration and restart. Use the same secrets/verification keys. Verify
readiness, database integrity, audit integrity and ballots before use; log in
again rather than relying on prior browser-session continuity.

For Docker, after the restore succeeds, run `docker compose down` (without `-v`).
Create an ignored `recovery-artifacts/compose.recovered.yaml` with this override,
using the exact restored folder from your command:

```yaml
services:
  web:
    volumes: !override
      - ./instance/docker/recovered-demo:/app/instance
      - backup_data:/app/backups
  backup:
    volumes: !override
      - ./instance/docker/recovered-demo:/app/instance:ro
      - backup_data:/app/backups
```

Start the explicitly selected pair and check it (all commands from project root):

```bash
docker compose -f compose.yaml -f recovery-artifacts/compose.recovered.yaml up -d
docker compose -f compose.yaml -f recovery-artifacts/compose.recovered.yaml exec web python -m flask --app evp check-db-integrity
docker compose -f compose.yaml -f recovery-artifacts/compose.recovered.yaml exec web python -m flask --app evp audit-verify
docker compose -f compose.yaml -f recovery-artifacts/compose.recovered.yaml exec web python -m flask --app evp verify-ballots
```

Then open `/health/live`, `/health/ready` and the application at
`http://localhost:5056`. Keep using the override for later Compose commands;
omitting it selects the original live folder again. Both web and backup mounts
must select the restored folder together. Existing normal startup's init/seed
behavior remains unchanged; restoration itself does not seed or migrate data.

### Audit history and recovery events

The restored application database retains its historical chain exactly as it was
in the snapshot. Restore verifies that chain before publication; it refuses a
key mismatch or invalid chain. It does not manufacture missing history or append
new operation events to immutable backups/staged historical data.

Manual CLI lifecycle events are best-effort writes into the CURRENT application
database. Backup-created is appended after snapshot creation and therefore is not
part of its own backup. Restore-initiated/completed/failed events stay in the old
store if you later activate the restored folder. They are not guaranteed to
survive a recovery to an older point. If the current store is missing, corrupt,
read-only, busy or has an invalid chain, the CLI warns on stderr and continues
the recovery operation without pretending an event was saved. Warnings do not
invalidate a successful, verified alternate restore. Automatic worker activity
remains in worker logs because it mounts live data read-only. This reuses SEC12;
it is not an independent external/durable recovery-audit architecture.
