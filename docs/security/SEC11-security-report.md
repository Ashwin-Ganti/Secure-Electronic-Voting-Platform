# SEC11 — Sensitive Data Protection at Rest: Security Report

## Status

Configuration, key validation and real SQLCipher connections are implemented for
both application and registry stores. Explicit plaintext development remains
available. Encrypted mode validates both stores at startup and refuses wrong keys,
plaintext files, unavailable encryption or missing stores without explicit
creation permission. Only isolated synthetic test stores were encrypted; existing
local databases were not migrated, reset or re-signed.

See the [implementation plan](../SEC11-implementation-plan.md) for the five manual
commits, proposed SQLCipher architecture, attack tree and STRIDE assessment.

## Protected data and boundary

Both application and synthetic-registry stores are in scope: voter identifiers,
profiles, MFA material, registry links and eligibility, ballot rankings/evidence,
election approvals and audit records. Existing password hashing, metadata
minimisation, role/eligibility checks and ballot/audit verification remain required.

The intended protection is against disclosure from stolen storage without its
key. It does not protect against a compromised authorised process, stolen keys,
plaintext exports, old plaintext copies or an attacker reading process memory.
Database encryption does not itself provide ballot secrecy or rollback detection.

## Acceptance criteria

| AC | Status | Required evidence |
| --- | --- | --- |
| AC1 | Component evidence passed | Both test databases reject ordinary SQLite; raw sensitive markers are absent from database, WAL and rollback-journal page content. Deployment/export/backup coverage remains pending. |
| AC2 | Component evidence passed | Both binds retrieve original Unicode/NULL/large values after restart; login GET works. Full authorised workflows remain pending. |
| AC3 | Component evidence passed | Wrong/swapped keys, missing driver, non-cipher driver and corrupted headers fail; existing files remain unchanged. Configuration tests cover missing/malformed keys. |
| AC4 | Partial | ORM persistence, rollback, foreign keys and restart tests pass. Offline conversion and ballot/tally/audit equivalence still require evidence. |

## Implementation and verification record

| Increment | Status |
| --- | --- |
| Configuration and key handling | Implemented; selected tests pass |
| Driver/platform compatibility | macOS ARM64 and Linux ARM64 Docker exercised; Linux x86_64 wheel availability verified only |
| Encrypted connections for both binds | Implemented; real encrypted-file tests pass |
| Verified offline conversion | Pending |
| Application, Docker/CI and operational integration | Pending |
| Full regression/manual acceptance evidence | Pending |

Initial configuration increment validation on Python 3.14.7:

```bash
python -m pytest -q tests/test_storage_configuration.py tests/test_models.py tests/test_transport.py
```

Result: **120 passed**, no skips/failures. This historical result covers the first
increment, not complete encryption acceptance.

The new configuration tests cover both key files, malformed/non-ASCII/oversized
input, invalid/unreadable paths, duplicate keys, reuse of configured active secrets,
unknown modes, safe exception messages and rejection before engine setup with and
without TESTING.

### Encrypted connection increment

Runtime: `sqlcipher3==0.6.4`, SQLCipher **4.19.0 community**, SQLite **3.53.4**.
The driver is pinned and binary-only in requirements. Both connections use the
SQLAlchemy SQLite dialect with the SQLCipher DBAPI module and a `do_connect` hook
that keys the raw connection before dialect initialisation and ORM queries.
Key-setting SQL is never sent through SQLAlchemy statement logging.

Startup requires separate file-backed SQLite URLs without URI query options,
credentials or custom connection overrides. Both binds must use the same secured
policy. Eager schema reads validate the key and encryption status; this is not a
claim that every page has been scanned or that SEC08 verification can be skipped.
Existing stores are probed before creating any missing companion store.

Each connection enables foreign keys and in-memory temporary storage. New-store
creation requires `STORAGE_ALLOW_CREATE=true`; files are created exclusively with
owner-only permissions and an encrypted header. The initial connection consumes
creation permission for that engine; later reconnections open existing files
only. Existing empty files are rejected. If first-launch I/O fails, partial new
stores may remain; initial creation of two files is not an atomic transaction.

Selected regression command:

```bash
python -m pytest -q tests/test_storage_configuration.py tests/test_storage_encryption.py tests/test_models.py tests/test_transport.py
```

Result before adding two journal-specific cases: **160 passed**. The final
`tests/test_storage_encryption.py` run, including rollback-journal tests, passed
**35 tests**. The existing SQLAlchemy reserved-`metadata` warning remains.
Full regression run (`python -m pytest -q tests/`): **1,498 passed, 21 skipped**,
no failures/errors, with the same existing warning. It ran with localhost socket
permission so the real TLS listener tests could execute. The two journal-specific
cases were added after full-suite collection and passed in the separate 35-test
encrypted-storage run above. Opt-in Docker gateway/workflow tests were not enabled.

New tests cover both stores, plaintext-file rejection without conversion, wrong
and swapped keys, restart, two pooled connections, schema-read validation,
foreign-key enforcement, transactions, WAL and rollback journals, long Unicode
and NULL data, corrupted headers, empty existing files, SQL echo/connection
overrides, missing driver and a driver that silently ignores encryption PRAGMAs.

Compatibility checks completed:

- Local macOS ARM64, Python **3.14.7**: native encrypted-storage tests passed.
- `docker build --target runtime -t sec11-storage-check .`: succeeded with the
  updated requirements and no source builds or host key/data mounts.
- Disposable Linux ARM64 container, Python **3.14.9**: both encrypted ORM stores
  persisted records across app restart and rejected ordinary SQLite reads.
- Linux x86_64 Python 3.14 wheel downloaded successfully; execution on x86_64 CI
  is not implied by this download. No Windows compatibility claim is made.

Docker checks used temporary synthetic keys and databases inside an ephemeral
container. No existing service, volume or host database was changed. Secure
Compose key mounts, complete encrypted workflows, offline conversion and backup
restore/rotation remain subsequent increments.

### Implemented key handling

- `STORAGE_ENCRYPTION_MODE` accepts exactly `plaintext` or `sqlcipher`.
- Key-file settings require absolute paths; reads are limited to 66 bytes and
  accept exactly 64 lowercase hex characters with at most one trailing newline.
- Application and registry keys must differ. Reject reuse of configured Flask,
  audit or active ballot-integrity keys, including binary/hex equivalents.
  Independence from retired or externally managed keys is an operator responsibility.
- Key-container representations omit secret fields. Operator-facing exceptions
  omit paths and file contents. These controls do not conceal debugger locals or
  guarantee erasure from process memory; debug mode must not be exposed.
- File access restrictions, secure location, key generation and separately
  protected recovery copies are operator responsibilities in this increment;
  they are documented rather than enforced by the key loader.

Subsequent evidence must record actual runtime/driver versions and results.
Never commit keys, database files or sensitive test data as evidence.

## Required security checks

- Keys are independently generated, outside source/data directories and protected
  separately from backups; no reuse of Flask, ballot or audit keys.
- Every connection to both secured binds uses the encrypted driver before schema
  access; missing support cannot open ordinary SQLite as a fallback.
- Errors, SQL tracing, diagnostics and audit events reveal no keys or ballot data.
- Conversion checks sources before cutover, preserves originals and handles
  partial failure across two stores without a misleading success report.
- File corruption, transaction rollback, large/Unicode/NULL values and restarted
  processes are tested without altering existing local databases.
- Restore and key-loss limitations are documented; rotation/recovery are not
  claimed until exercised. Plaintext backups and obsolete copies remain risks.

## Release decision

SEC11 is not ready to be marked complete. New isolated stores are verified as
encrypted on the platforms recorded above. Complete offline-conversion,
authorised-workflow and recovery evidence before claiming full AC1–AC4 coverage.
