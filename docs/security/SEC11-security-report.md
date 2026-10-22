# SEC11 — Sensitive Data Protection at Rest: Security Report

## Status

Initial configuration and key-validation implementation completed on the current
branch; encryption has not been implemented or verified. Startup validates mode
before database initialisation. Explicit plaintext development remains available;
selecting SQLCipher refuses startup, even with valid keys, until real encrypted
engine integration is available. No database migration, reset or encryption ran.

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
| AC1 | Pending | Both databases and relevant journal/WAL content are encrypted; ordinary SQLite cannot read them. |
| AC2 | Pending | Authorised flows and restarts retrieve exact original values with correct keys. |
| AC3 | Pending | Wrong/missing/swapped keys cannot recover protected data or trigger plaintext fallback. |
| AC4 | Pending | Conversion preserves schema/data/relationships, ballot integrity, audit chain and tally results. |

## Implementation and verification record

| Increment | Status |
| --- | --- |
| Configuration and key handling | Implemented; selected tests pass |
| Driver/platform compatibility | Pending; neither Python SQLCipher driver installed in test environment |
| Encrypted connections for both binds | Pending |
| Verified offline conversion | Pending |
| Application, Docker/CI and operational integration | Pending |
| Full regression/manual acceptance evidence | Pending |

Validation on Python 3.14.7:

```bash
python -m pytest -q tests/test_storage_configuration.py tests/test_models.py tests/test_transport.py
```

Result: **120 passed**, no skips/failures; the existing SQLAlchemy reserved
`metadata` warning remains. The whole suite and live Docker integration were not
run for this increment. Tests use temporary synthetic key files and isolated
databases. This is configuration/regression evidence, not AC1–AC4 completion.

The new configuration tests cover both key files, malformed/non-ASCII/oversized
input, invalid/unreadable paths, duplicate keys, reuse of configured active secrets,
unknown modes, safe exception messages and rejection before engine setup with and
without TESTING. Neither `sqlcipher3` nor `pysqlcipher3` is installed in this test
environment; native-driver compatibility is not yet demonstrated.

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

SEC11 is not ready to be marked complete. Complete AC1–AC4 evidence and resolve
driver/platform compatibility before describing a configuration as encrypted.
