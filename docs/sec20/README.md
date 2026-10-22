# SEC-20 recovery — checkpoints 1–2

These checkpoints provide paired recovery-set creation, verification, automatic
scheduling and retention. Restoration and recovery drills are subsequent
checkpoints; SEC-20 is not yet complete.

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

No new recovery-operation audit events are added at these foundation checkpoints;
existing audit records are included in the application snapshot. Integration of
operator recovery events and their pre/post-restore limitations follows with the
restore workflow. Existing application behavior and session limits are unchanged.

Targeted tests use temporary databases and temporary backup directories:

```bash
python -m pytest -q tests/test_recovery_backups.py
python -m pytest -q tests/test_recovery_scheduler.py tests/test_recovery_compose.py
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
