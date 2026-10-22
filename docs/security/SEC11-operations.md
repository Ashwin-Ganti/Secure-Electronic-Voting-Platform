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
Use the encrypted overlay below to mount the pair and separate keys explicitly.

## Rollback boundary

Before any writes to the new pair, stop processes and restore both source URLs
and plaintext mode together to return to the retained source pair. Verify before
reopening. Changing only one store creates an inconsistent deployment.

After new accepted votes/registry changes have been written, switching back would
lose those changes. Stop writers and investigate; do not blindly roll back,
merge SQLite files or overwrite one copy. This increment supplies neither an
online reconciliation tool nor automatic recovery. Key loss cannot be repaired
from ciphertext; retain separately protected key recovery material and backups.

## TLS Compose with encrypted storage

This overlay extends the existing secured deployment, including gateway and
upstream certificate verification. Set these host-path variables in your local
configuration, using your actual independently provisioned key files:

```text
SEC11_INSTANCE_DIR=/absolute/path/to/initialised-encrypted-pair
SEC11_APPLICATION_KEY_FILE=/absolute/path/outside-data/application.key
SEC11_REGISTRY_KEY_FILE=/absolute/path/outside-data/registry.key
```

The data directory must already exist and contain `application.sqlite` and
`registry.sqlite`. For converted data, confirm successful conversion and its
completion marker first. Existing SEC10 certificate settings, `SECRET_KEY`,
ballot-integrity and audit configuration remain required and unchanged.

```bash
docker compose -f compose.secure.yaml -f compose.encrypted.yaml up --build -d
```

The effective app configuration always uses SQLCipher and disables new-store
creation. Its data mount is writable for SQLite transactions; each storage key
is a separate read-only file mount with `create_host_path: false`. Neither the
key directory nor database directory is mounted into the gateway, which receives
no storage-key settings.
The app has no published ports; the inherited gateway/upstream TLS policy stays
in place. Never put key files inside the data directory or bake them into images.

For integrity verification through the keyed application engine:

```bash
docker compose -f compose.secure.yaml -f compose.encrypted.yaml run --rm --no-deps app python -m flask --app evp verify-ballots
docker compose -f compose.secure.yaml -f compose.encrypted.yaml run --rm --no-deps app python -m flask --app evp audit-verify
```

Startup has no init/seed/reset chain. For a deliberate **new disposable pair**,
prepare a new empty data directory and independent keys, then allow creation for
only the initial CLI invocation:

```bash
docker compose -f compose.secure.yaml -f compose.encrypted.yaml run --rm --no-deps -e STORAGE_ALLOW_CREATE=true app python -m flask --app evp init-db
```

Subsequent commands and normal startup retain disabled creation. Use `seed-demo`
only when public demonstration accounts are intended. Do not use this procedure
to bypass a failed conversion, missing existing file or wrong-key error.

The encrypted and TLS-only variants use the same default gateway ports. Choose
one for those ports. Test deployments allocate ephemeral loopback ports and use
unique project names instead of changing an existing user's deployment.

## Encrypted backup and restore

This is an offline operator procedure, not automated SEC20 disaster recovery.
Back up/restore both stores as a coherent pair, retaining the exact compatible
runtime and key configuration needed to verify/decrypt that snapshot.

1. Stop **all** writers and close all database connections cleanly. A quiescent
   main-file copy is suitable only after committed WAL content is checkpointed.
   If non-empty WAL files remain, use SQLCipher-aware backup/checkpoint tooling
   with the correct keys before copying. Do not copy just the main files and
   discard outstanding WAL data, or use ordinary `sqlite3` to decrypt/export them.
2. Copy both encrypted main files to a separate protected backup directory while
   writers remain stopped, preserving restrictive permissions. Do not include
   storage keys or plaintext SQL exports in that directory. Keep the original
   Flask/SEC08/SEC12 key configuration and separately protected storage-key recovery
   material. Encryption keys are not embedded in the backup or recoverable from it.
3. Test restoration into a **new** directory with the pair's original filenames.
   Point both URLs/data mounts at that restored pair, select SQLCipher, disable
   new-store creation and supply the correct independent keys. Never overwrite
   the only backup during testing.
4. Run ballot and audit verification, then confirm expected records, eligibility,
   authentication and tally/receipt behaviour before reopening service. Wrong
   keys must fail without modifying/recreating either restored database. A
   historical snapshot does not establish freshness or reconcile later votes,
   sessions or authority decisions.

The automated restore test closes every test pool before copying, confirms no
outstanding WAL, copies only the encrypted pair, checks wrong-key rejection without
file changes and verifies original evidence, tally and receipt with the correct
keys. This exercises quiescent same-key restore only. Online backup, key rotation,
cross-version restoration and reconciliation of writes after a backup are not
implemented or claimed by this increment.

## Repeatable checks

Local application/Compose checks (Docker Compose CLI needed for config checks):

```bash
python -m pytest -q tests/test_storage_workflows.py tests/test_transport_workflows.py tests/test_storage_compose.py
```

Real encrypted-storage deployment over both TLS hops:

```bash
SEC11_DOCKER_TESTS=1 python -m pytest -q tests/test_storage_live_workflows.py
```

These fixtures create temporary synthetic stores, certificates and keys outside
the repository, use `--env-file /dev/null`, unique Compose projects and ephemeral
ports, and clean up only their own deployments. They never read `.env` or mount
existing instance data. Do not reuse synthetic test key material for real stores.

## Runtime storage failures

If an encrypted store disappears after startup, new connections refuse to create
an empty replacement. Requests that encounter the connection failure return a
generic HTTP 503 with `Cache-Control: no-store`. A sanitized
`integrity.verification_unavailable` event is emitted independently of the database;
no failed-store ORM navigation is rendered. Audit persistence failure emits its
own sanitized event. SEC10 still rejects plaintext writes before database access.

Stop writers and investigate both stores, their key mounts and the external event
stream. Preserve damaged files for investigation. Restore only a verified,
consistent pair using the offline procedure above. Do not enable creation, reset,
re-sign evidence or remove failing ballots to make an existing election open.
Startup key/schema validation is not a full scan of every data page. Damaged pages
can fail when read; the application does not automatically repair them. Even
valid encrypted files still require SEC08 ballot and SEC12 audit verification.
