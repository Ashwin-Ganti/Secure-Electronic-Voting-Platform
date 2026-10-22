# SEC11 offline conversion and manual cutover

This guide covers plaintext-to-SQLCipher copies of the current managed schema.
It does not implement unattended cutover, key rotation or disaster recovery.
No existing local databases were converted while implementing/testing this work.

## Preconditions

1. Stop all writers: web workers, background tasks, other CLI processes and
   database viewers that can write. Keep them stopped through final validation
   and cutover. The CLI flag is operator confirmation, not a distributed lock.
2. Back up both stores consistently with a SQLite-aware procedure that includes
   committed WAL content. Copying only the main file while WAL content remains
   may lose committed data. Protect existing plaintext backups separately; the
   conversion does not encrypt or physically erase those copies.
3. Use the existing source Flask, SEC08 and SEC12 key configuration. Prepare
   independent application/registry storage keys as documented in README. Keep
   key files outside repository/database directories and separate from backups.
4. Use the current application/registry schemas, including SEC07 minimal ballots
   and the SEC18 receipt column (historical NULL values remain NULL). Run the
   existing explicit schema upgrade/check procedures first if required. Encryption
   never repairs/re-signs legacy or invalid evidence.
5. Install the pinned SQLCipher dependency. Set `STORAGE_ENCRYPTION_MODE=plaintext`
   and the source URLs. Disable SQL echo and SQLAlchemy statement/debug logging;
   custom connection overrides and unsupported source schemas are refused.
6. Choose a new destination directory whose parent already exists on a filesystem
   supporting hard links and directory fsync. Both output files are published
   together under that directory; no existing destination is overwritten.

## Check and create copies

Replace the destination placeholder. The first command validates both sources
and key/driver configuration without creating destination/staging files:

```bash
python -m flask --app evp encrypt-storage --destination /absolute/new/encrypted-pair
```

The check acquires source writer-reservation locks. It may fail on lock contention;
investigate other processes instead of bypassing validation.

To apply after stopping writers and backing up:

```bash
python -m flask --app evp encrypt-storage --destination /absolute/new/encrypted-pair --apply --writers-stopped
```

The command reserves both source stores with `BEGIN IMMEDIATE`, enables
query-only source reads and in-memory temporary storage, and checks SQLite
integrity, foreign keys, current columns/primary/foreign keys, known inspection
view and SEC12 append-only triggers. Unknown tables/views/triggers are unsupported.
Both registry and application references must be consistent.

Existing SEC08 verification authenticates actual ballot rows and candidate
snapshots. Existing SEC12 verification checks the audit chain/head using the same
implementation as application verification. No tally writes, new tie draws,
metadata removal, evidence re-signing or audit events are added to the source.

SQLCipher exports from a read-only plaintext attachment into separate private
encrypted files. A SQLite authorizer restricts schema execution during export:
no extra attachments, export-time PRAGMAs, writes to source/temp databases or
unapproved SQL functions. Verification scans encrypted page HMACs, reopens both files
through the actual application factory, compares schema and all table rows,
checks user_version/application_id/auto_vacuum and re-verifies evidence/tallies.
IDs, receipt codes, reviews, sessions, eligibility decisions and release state
are preserved. New copies initially use the destination's default DELETE journal
mode; source WAL/SHM files are not copied as destination artifacts.

Source records and schema are not rewritten. Ordinary SQLite journal maintenance,
including WAL checkpoint/SHM activity, can change physical file layout without
changing committed records; a byte-identical source layout is not promised for
WAL databases. No automatic checkpoint, reset or cutover command is issued.

## Completion and failure

Success publishes a newly reserved owner-only directory containing:

```text
encrypted-pair/
  application.sqlite
  registry.sqlite
  VERIFIED.json
```

The two data files are owner-only. The marker contains only the format identifier,
completion state and filenames; no keys, source paths, voters, ballot IDs or
rankings. It is a CLI completion indicator, not a cryptographic receipt or proof
that files have never changed since conversion. It is linked into place last,
after writing/fsyncing both encrypted files and the complete marker content.

Caught failures remove owned staging/published artifacts where possible. Sudden
termination or I/O failures may leave partial encrypted files or staging folders.
An absent marker, non-zero exit or incomplete pair means **do not cut over**.
Retain original backups and investigate. Never delete original stores to make
conversion succeed, re-sign suspect ballots or enable creation to fill gaps.

## Manual cutover

Keep writers stopped after success. Source locks end when the command exits; they
do not prevent later writers changing the original pair.

1. Review the successful command result, completed pair and marker.
2. Set `DATABASE_URL` to the new application file and
   `CITIZEN_REGISTRY_DATABASE_URL` to the new registry file. Change both together.
3. Set `STORAGE_ENCRYPTION_MODE=sqlcipher` and `STORAGE_ALLOW_CREATE=false`.
   Keep the original Flask/SEC08/SEC12 keys and the correct separate storage keys.
4. With the new configuration, run:

   ```bash
   python -m flask --app evp verify-ballots
   python -m flask --app evp audit-verify
   ```

5. Confirm both actual engine paths and authorised workflows before reopening
   voting. Do not print keys or sensitive records to obtain evidence.

The command does not alter `.env`, Compose, files mounted into an existing
container or running processes. Docker paths refer to container-visible paths;
both encrypted files must be on the intended persistent data mount and key files
mounted separately. Do not leave the only copy inside an ephemeral container.
Full secure-Compose/key-mount integration is a subsequent increment.

## Rollback boundary

Before any writes to the new pair, stop processes and restore both source URLs
and plaintext mode together to return to the retained source pair. Verify before
reopening. Changing only one store creates an inconsistent deployment.

After new accepted votes/registry changes have been written, switching back would
lose those changes. Stop writers and investigate; do not blindly roll back,
merge SQLite files or overwrite one copy. This increment supplies neither an
online reconciliation tool nor automatic recovery. Key loss cannot be repaired
from ciphertext; retain separately protected key recovery material and backups.
