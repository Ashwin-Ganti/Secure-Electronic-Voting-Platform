# SEC11 — Sensitive Data Protection at Rest: Security Report

## Status

Configuration, key validation and real SQLCipher connections are implemented for
both application and registry stores. Explicit plaintext development remains
available. Encrypted mode validates both stores at startup and refuses wrong keys,
plaintext files, unavailable encryption or missing stores without explicit
creation permission. The explicit `encrypt-storage` command now verifies current
plaintext sources and optionally creates a separate encrypted pair. Only isolated
synthetic test stores were converted; existing local databases were not migrated,
reset or re-signed.

See the [operations guide](SEC11-operations.md) for verified conversion, deployment,
backup and recovery procedures. The implementation and verification evidence below
describe the encrypted-storage boundary and its limitations.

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
| AC1 | Secured configuration evidence passed | Encrypted test stores reject ordinary SQLite, including after real TLS workflows. The encrypted overlay separates data/key mounts and keys stay off the gateway. Old plaintext copies still require operator handling. |
| AC2 | Workflow evidence passed | Registration, MFA, eligibility approval, reviewed voting, receipts, publication and restart run on encrypted stores. Correct-key quiescent restore retrieves original evidence and tally. |
| AC3 | Component evidence passed | Wrong/swapped keys, missing driver, non-cipher driver and corrupted headers fail; existing files remain unchanged. Configuration tests cover missing/malformed keys. |
| AC4 | Conversion/workflow evidence passed | Conversion preserves rows/schema/evidence/tallies. Protected workflows, restart and quiescent same-key backup/restore pass. Online backup, rotation and broad recovery remain outside demonstrated coverage. |

## Implementation and verification record

| Increment | Status |
| --- | --- |
| Configuration and key handling | Implemented; selected tests pass |
| Driver/platform compatibility | macOS ARM64 and Linux ARM64 Docker exercised; Linux x86_64 wheel availability verified only |
| Encrypted connections for both binds | Implemented; real encrypted-file tests pass |
| Verified offline conversion | Implemented; local and Linux conversion tests pass |
| Application, Docker/CI and operational integration | Encrypted overlay and CI job implemented; protected workflows and quiescent restore exercised locally |
| Full regression/manual acceptance evidence | Recorded below for the SEC11 review; foundation integration requires a fresh regression run |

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
Compose key mounts, complete encrypted workflows and backup restore were
subsequent increments at that stage; they are covered below. Rotation remains
unimplemented.

### Verified offline conversion increment

`encrypt-storage --destination NEW_DIRECTORY` defaults to checks only. Apply
additionally requires `--apply --writers-stopped`. It runs from plaintext mode
with the original Flask/SEC08/SEC12 key configuration and independent storage keys.
The command does not change configuration, replace source files or start services.

Both source stores are writer-reserved before cross-store verification. Source
connections use query-only mode and memory temporary storage, restored when
released. They never execute source data/DDL updates. An explicit read-only ORM
Session uses the existing SEC12 chain verifier and SEC08 stored-ballot verifier;
there is no alternate signing/repair path. Registry references and participation
must agree, and pure tally calculations use existing saved tie priorities.

SQLCipher exports committed plaintext data from read-only attachments into private
encrypted staging files. Before publication, encrypted page HMACs, current schema,
all rows, database metadata, foreign keys, evidence and tallies are verified.
Verification reopens the copies through the actual secured application factory.
Supported sources are the current UTF-8 managed schema, known registry view and
SEC12 append-only triggers; unrelated objects and legacy schemas are refused.

Publication reserves a new directory exclusively and links in owner-only encrypted
files. A fully written/fsynced `VERIFIED.json` is linked last. It contains only a
format/state and filenames, without keys or ballot/identity metadata. This marker
indicates completed initial publication; it is not an independent tamper proof.
Caught failures clean owned artifacts; abrupt termination can leave incomplete
encrypted artifacts that must not be used for cutover.

No original records or schema are rewritten. SQLite can still maintain WAL/SHM
or checkpoint data when connections close, so physical byte identity is not
promised for WAL databases. Source backups remain plaintext until separately
protected. Cutover is manual and requires both URLs, encrypted mode and disabled
new-store creation. Source locks end with the command; operators must keep writers
stopped through cutover. Rollback to originals is safe only before new writes.
See the [operations guide](SEC11-operations.md).

Selected local command, Python 3.14.7:

```bash
python -m pytest -q tests/test_storage_migration.py tests/test_audit_chain.py tests/test_audit_events.py tests/test_audit_page.py tests/test_storage_configuration.py tests/test_storage_encryption.py tests/test_sec07_migration.py
```

Final selected run: **179 passed**, with the existing SQLAlchemy warning. Full
regression before the final export-authorizer/directory-fsync hardening:
**1,520 passed, 21 skipped**, no failures/errors. The final selected run includes
the hardened export implementation and **21 conversion tests**, including a
modified schema attempting an additional plaintext file attachment. A SQLite
authorizer forbids extra attachments, export-time PRAGMAs, source/temp data writes
and unapproved functions while executing stored schema SQL. Publication fsyncs
the output directory and its parent after linking the completion marker.

The final **21 conversion tests passed** inside the refreshed disposable Linux
ARM64 Python 3.14.9 development image. Docker used no host key/database mounts
and made no changes to existing services.

Tests cover default no-copy checks, exact data/signature/tally preservation,
ordinary-SQLite rejection of copies, source/header preservation for rollback-mode
fixtures, writer locks on both stores, denied source writes, memory temporary
storage, committed WAL data, metadata, tampering (ballot/candidate/audit), missing
evidence, orphan rows, unsupported schemas, duplicate stores, malformed key errors,
export failure, corrupted copies, partial publication and failed completion-marker
creation. Original SEC08 signatures are never recomputed during conversion.

### Application, Compose and CI integration increment

`compose.encrypted.yaml` overlays `compose.secure.yaml`, with a distinct default
project name. It fixes SQLCipher mode, disables creation, requires an existing
dedicated data directory and mounts two separate key files read-only with missing
host-path creation disabled. The gateway gets neither keys nor database mounts.
The inherited TLS listeners, hostname verification, internal network and port
policy remain unchanged. Startup has no init/seed/reset/conversion chain.

The existing secured WSGI workflow suite now runs for plaintext and SQLCipher
storage. Additional encrypted workflows exercise real self-registration, CSRF,
MFA, server-authoritative eligibility and minimal-ballot acceptance. Synthetic test
keys are separate from data directories and not inherited from developer `.env`.

Local workflow/configuration command:

```bash
python -m pytest -q tests/test_storage_workflows.py tests/test_transport_workflows.py tests/test_storage_compose.py
```

Result: **25 passed**, with the existing SQLAlchemy warning. The restore scenario
closes all pools and confirms no outstanding WAL before copying both encrypted
files. It rejects an incorrect recovery key without file changes, then retrieves
the original signed evidence, audit chain, tally and public receipt using correct
keys. It demonstrates quiescent same-key restoration, not online backup or
key-rotation support.

Real Docker commands:

```bash
SEC11_DOCKER_TESTS=1 python -m pytest -q tests/test_storage_live_workflows.py
SEC10_DOCKER_TESTS=1 python -m pytest -q tests/test_gateway_tls.py tests/test_transport_live_workflows.py
```

Results: **3 SEC11 tests passed** and **21 existing SEC10 tests passed**. The
encrypted deployment runs password/MFA/eligibility gates, tampered/replayed review
rejection, voting, receipt verification, two-admin closure, publication and verified
result views over real gateway/upstream TLS. Restart preserves sessions, votes and
receipt lookup. Controlled SQL tampering through the keyed engine still blocks
results/release. Wrong mounted keys fail startup without changing the pair;
missing key mounts fail without creating host files. Tests also check raw stores
reject ordinary SQLite and logs omit payloads, tags, passwords and key contents.

The added `SEC11 encrypted storage integration` GitHub Actions job provisions
temporary synthetic fixtures and runs the live SEC11 file. Existing `Pytest`
and `SEC10 TLS integration` job names remain stable. The workflow was implemented
locally; no GitHub settings were changed and no remote CI execution is claimed.
Full local regression: **1,537 passed, 24 skipped**, no failures/errors, with the
existing SQLAlchemy reserved-`metadata` warning. The 24 opt-in Docker cases skipped
in that general run passed in the separate 21-case SEC10 and 3-case SEC11 runs.
The final SEC11 run also asserts that a missing mount fails specifically with the
daemon's missing-source error and does not create a file or directory.

See the [operations guide](SEC11-operations.md) for explicit Compose launch,
new-pair initialisation, offline backup/restore and rollback boundaries.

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

The five implementation increments are complete for the explicit secured
configuration and tested platforms/procedures, supported by the final evidence
below. Deployment and any live offline conversion remain operator actions.
Ordinary plaintext development, old plaintext backups and decrypted exports remain
outside that configuration. Online backup, rotation and broad recovery automation
are not implemented or claimed.

## Final cross-requirement review

The review covered SEC07 minimal ballots/participation separation, SEC08 reviewed
acceptance and verified tally gates, SEC10 transport admission, and SEC11 native
encrypted connections. It found and corrected two integration defects:

- SQLCipher exceptions do not inherit from standard `sqlite3` exceptions and the
  installed driver reports base constraint code 19. Voting now classifies errors
  against the configured engine's DBAPI. Duplicate classification still requires
  the exact participation columns; unrelated constraint/operational failures are
  not relabelled. Real writer locks, retry, duplicate constraints and insert
  rollback are exercised under both drivers using the existing SEC02 scenarios.
- A runtime encrypted connection failure now produces a generic, non-cacheable
  503 and sanitized independent event. Audit failure handling also recognises
  unavailable encrypted storage, preventing a second failure while reporting the
  first. The test removes only its temporary store, verifies no recreation or
  path disclosure, and confirms SEC10 rejects plaintext writes during the outage.

Additional native tests cover truncated/corrupted active data pages in each bind,
hard-linked store aliases, and committed WAL recovery following abrupt process
exit. WAL marker checks accompany actual correct-key recovery and integrity
checks; marker absence alone is not treated as cryptographic proof. No automatic
repair, transaction retry or removal of integrity gates was introduced.

A scan of 176 tracked files for private-key headers, AWS access-key IDs, GitHub
tokens and credential-bearing URLs found one deliberately synthetic rejected URL
in `tests/test_transport.py`. No tracked `.env`, key, PEM or SQLite/database files
were found. Existing public demo credentials and synthetic test keys remain
explicitly non-production fixtures. `*.key` is now ignored. This targeted scan is
not proof that all possible secret formats are absent; it did not read private
`.env`, key files or live databases. No real secret requiring removal was found.

The review preserves full stored-ballot verification before acceptance and tallying.
Its cost grows with election size; no verification cache or skipped gate was added
to improve speed at the expense of tamper detection. These functional regression
checks do not establish production capacity or complete SEC19 load resilience.

### Final verification commands and platform evidence

Native environment: Python 3.14.7, macOS ARM64, `sqlcipher3==0.6.4`,
SQLCipher `4.19.0 community`. The disposable Linux ARM64 development image also
executed the new boundary/integration tests with the real encrypted driver.

```bash
python -m pytest -q tests/
docker run --rm sec11-final-check python -m pytest -q tests/test_storage_encryption.py tests/test_storage_security_integration.py
SEC10_DOCKER_TESTS=1 SEC11_DOCKER_TESTS=1 python -m pytest -q tests/test_gateway_tls.py tests/test_transport_live_workflows.py tests/test_storage_live_workflows.py
```

The Linux boundary/integration selection passed **56 tests**. The opt-in live
Docker selection passed **24 tests**. These use temporary synthetic stores/keys;
existing local `.env`, private keys and databases were unchanged. The existing
SQLAlchemy reserved-`metadata` warning remains; these checks did not introduce a
schema rename for that unrelated warning. Remote GitHub Actions execution and
Linux x86_64 runtime execution were not performed in this review.

The complete local regression run passed **1,558 tests**, with **24 opt-in
Docker tests skipped**, in 328.12 seconds. All 24 skipped cases passed in the
separate live Docker run above. No failures or errors remained. `git diff --check`
also passed. Changes are left uncommitted for maintainer review.

## Foundation integration review — 23 October 2026

The maintainer's in-progress foundation merge had conflicts in `.env.example`,
`.github/workflows/tests.yml`, `evp/__init__.py`, `evp/cli.py` and
`evp/services/ballot_submission.py`. File contents now preserve SEC11 settings and
its CI job, SEC19 settings/health/connection policy, both maintenance commands,
and shared voting error handling. No Git history or index operations were used;
marking the files resolved and completing the merge remain manual maintainer steps.

Confirmed integration fixes:

- SEC19 readiness and structural checks now open SQLCipher stores through native
  keyed `mode=ro` connections using validated startup material. They cannot create
  missing stores or write even if SQL `query_only` is disabled. Both binds are
  covered. Missing/corrupt stores produce redacted unavailable results.
- Shared BUSY/LOCKED classification recognises the actual encrypted DBAPI without
  relying on diagnostic text. SEC19 timeout listeners are installed before SEC11
  eager probes, so initial pooled and replacement connections obey the configured
  timeout. SEC02 transaction/uniqueness and rollback behavior is preserved.
- Malformed result-certificate payload/signature types, non-ASCII/BLOB signatures
  and invalid UTF-8 fail normal verification rather than raising a type/encoding
  error. This is an error-handling correction, not a redesign of SEC16 certificate
  policy, public verification or key rotation.
- Four documentation links targeting ignored local plans now point to tracked
  reports, operations or implementation sources. All 56 checked tracked local
  Markdown targets/anchors resolve. All 30 Jinja templates parse, with literal
  endpoint/static references resolving. External websites were not crawled.

Focused native evidence: 79 database resilience/availability/migration tests and
25 certificate tests passed. Five Compose configurations render with synthetic
settings. All 11 frontend Node tests passed. Real deployment evidence: all 24
SEC10/SEC11 Docker tests passed; the additional SEC19 real-proxy ballot rejection
test passed with both structural database checks reporting `ok`. Its unique
project used only a disposable named volume, no published ports or host database
mount, and its own containers/network/volume were removed after testing.

These checks preserve SEC07 anonymous ballots/participation separation and SEC08
signed review/acceptance and verified tallying. No live database conversion,
reset, key change or `.env` update was performed. Existing SEC16 compatibility
behavior for absent certificates and semantic comparison of certificates with
current tallies remains a separate requirement decision; this integration review
does not claim an independent SEC16 security audit.

Final foundation regression: **1,816 passed, 25 skipped**, with no failures or
errors, in 373.77 seconds. All 25 opt-in skipped cases passed separately above
(24 SEC10/SEC11 deployment cases plus one SEC19 proxy case). The refreshed Linux
ARM64 image passed **95 tests** covering native encryption, acceptance, resilience
and certificate failures. The existing SQLAlchemy reserved-`metadata` warning
remains. `git diff --check` and the tracked-source conflict-marker scan passed.
The five index conflicts still require manual staging; no merge commit was made.
