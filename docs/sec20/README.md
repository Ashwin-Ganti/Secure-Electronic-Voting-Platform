# SEC-20 recovery — checkpoint 1

This checkpoint provides manual paired recovery-set creation and verification.
Automatic scheduling, retention and restoration are subsequent checkpoints;
SEC-20 is not yet complete.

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
backup root is rejected. Docker persistence is not configured in this checkpoint,
so do not rely on container-local backups surviving container removal yet.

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

No new recovery-operation audit events are added at this foundation checkpoint;
existing audit records are included in the application snapshot. Integration of
operator recovery events and their pre/post-restore limitations follows with the
restore workflow. Existing application behavior and session limits are unchanged.

Targeted tests use temporary databases and temporary backup directories:

```bash
python -m pytest -q tests/test_recovery_backups.py
```
