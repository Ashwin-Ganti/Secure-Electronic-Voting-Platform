# SSS-A3-G24-EVP

SEC06 now uses foundations' shared identity-separated `Vote` schema and single
participation ledger, preserving SEC04/07/08/15/18/19 integration. See
[SEC06 design and conflict-resolution evidence](SEC06_DESIGN.md) and
[offline migration/recovery guidance](docs/SEC06-operations.md).

Secure software systems_Secure Electronic Voting Platform - Assignment 3 Group 24

**Electronic Voting Platform — Assignment 3 — Group 24**

A small local Flask application providing the common functional foundation for
future security work. Voters can participate in open elections; administrators
can create elections, add options, change status, and view full preferential voting results.

## BASELINE STATUS

SEC11 supports SQLCipher encryption for both SQLite stores when
`STORAGE_ENCRYPTION_MODE=sqlcipher`. The default `plaintext` mode retains existing
development behaviour and does not satisfy encrypted-storage requirements.
Encrypted mode has no plaintext fallback; wrong keys, unavailable encryption or
ordinary SQLite files reject startup. Existing plaintext databases need explicit
offline conversion using the `encrypt-storage` command described below.
`STORAGE_APPLICATION_KEY_FILE` and `STORAGE_REGISTRY_KEY_FILE` specify absolute
paths to separate operator-managed files. Each contains an independently generated
32-byte key encoded as 64 lowercase hex characters, optionally one newline.
Keep files outside source/data directories, restrict them to the application
operator, and store recovery keys separately from database backups. Never reuse
Flask, audit or ballot-integrity keys. Existing databases are unchanged; no
conversion runs automatically. See the
[SEC11 security report](docs/security/SEC11-security-report.md) for scope and pending checks.

### SEC11 encrypted connections: new isolated stores only

Install the updated requirements (`sqlcipher3==0.6.4`; a compatible binary wheel
is required). Set the two key-file paths and point `DATABASE_URL` and
`CITIZEN_REGISTRY_DATABASE_URL` at **new, separate files** in an existing dedicated
directory. Keep key files outside that directory and out of the repository.
For deliberate initial creation, use `STORAGE_ALLOW_CREATE=true` with
`STORAGE_ENCRYPTION_MODE=sqlcipher`, then run the existing `init-db` and, if wanted,
`seed-demo` commands. Set `STORAGE_ALLOW_CREATE=false` after initialisation.
No new encryption keys have been generated for your existing local data.

By default, missing stores are rejected. The creation flag never overwrites or
converts existing files; empty existing files are also rejected. Each engine can
create a missing file only on its initial startup connection. A later missing
file fails rather than being silently recreated. If an initial creation fails,
inspect any partial new stores before retrying; two separate files are not an
atomic creation unit.

Every new connection applies its bind-specific key, verifies SQLCipher 4 and
encryption status, reads the schema to validate the key, enables foreign keys and
uses in-memory temporary tables. Protected WAL/rollback-journal page content is
encrypted; filesystem metadata remains visible. SQL echo and custom connection
overrides are rejected in encrypted mode. Keep SQL tracing/debuggers disabled
when handling sensitive data. Storage keys are absent from connection URLs.

Ordinary SQLite viewers cannot read these encrypted files. Do not enable
encrypted mode against existing plaintext stores or reset them to bypass an
error. Full encrypted workflow/recovery integration remains a later step.
Normal HTTP/TLS launch configuration is independent of storage mode.

### SEC11 offline conversion of existing plaintext stores

Stop all writers and make consistent, protected backups of **both** stores first.
Keep the existing Flask, ballot-integrity and audit keys unchanged, and configure
the two independent storage key files. Run from the plaintext source configuration;
SQL echo/statement logging must be disabled. The current schema, valid ballot/audit
evidence and consistent registry references are required. Legacy SEC07 schemas
must undergo their own explicit verified upgrade first.

Check without creating copies; the destination must be a new directory beneath
an existing parent (replace this example path):

```bash
python -m flask --app evp encrypt-storage --destination /absolute/path/to/new-encrypted-pair
```

After a successful check, with backups made and writers still stopped:

```bash
python -m flask --app evp encrypt-storage --destination /absolute/path/to/new-encrypted-pair --apply --writers-stopped
```

The command holds writer-reservation locks on both sources, prohibits source
data writes, exports into private encrypted staging files and verifies schema,
rows, relationships, SEC08 signatures, SEC12 chain and tallies. It never re-signs
ballots, invents receipts or updates original records. Source WAL content is read
as committed SQLite data; normal SQLite WAL/SHM maintenance may still occur.

A successful output directory contains `application.sqlite`, `registry.sqlite`
and a final `VERIFIED.json` completion marker. Existing destinations are refused.
The command does not update `.env`, switch either database or start services.
Only a successful command **and** the completed pair/marker permit manual cutover.
An interrupted command may leave partial encrypted artifacts without a marker;
do not use them or enable new-store creation to fill a missing companion file.

Keep writers stopped. Set **both** database URLs to the verified pair, select
`STORAGE_ENCRYPTION_MODE=sqlcipher` and `STORAGE_ALLOW_CREATE=false`, and keep
storage keys separate. Run `verify-ballots` and `audit-verify` against that
configuration before restarting services. Retain protected source backups.
See the [SEC11 conversion/cutover guide](docs/security/SEC11-operations.md) for
verification, rollback boundaries and Docker path considerations.

### SEC11 encrypted storage with the TLS deployment

Use the existing TLS setup with the additional encrypted-storage overlay:

```bash
docker compose -f compose.secure.yaml -f compose.encrypted.yaml up --build -d
```

Set `SEC11_INSTANCE_DIR` to the dedicated initialised encrypted pair directory,
and `SEC11_APPLICATION_KEY_FILE` / `SEC11_REGISTRY_KEY_FILE` to separate host key
files outside it. Existing SEC10 certificate and application-secret settings are
still required. The overlay fixes encrypted mode, disables automatic creation and
mounts only the two key files read-only into the app. The gateway receives no
storage keys or database mount. Missing mount sources are not created.

Startup never converts, seeds or resets data. Prepare the pair through the offline
conversion procedure or deliberate new-store initialisation first. Ordinary
`compose.yaml` development and `compose.secure.yaml` alone retain their existing
behaviour; using the encrypted overlay is explicit. The two TLS deployment
variants use the same default host ports, so select one for those ports.

The `SEC11 encrypted storage integration` CI job creates temporary synthetic keys,
databases and certificates, then exercises real TLS, authentication, voting,
publication and restart on the encrypted pair. In-process secured workflow tests
also run with both plaintext and SQLCipher storage. No repository secrets are
needed by these acceptance fixtures. See the operations guide for offline
encrypted backup/restore instructions and the remaining recovery limitations.

This repository currently contains the initial functional prototype of the
Electronic Voting Platform. It is intentionally not the final secure
implementation. Security requirements will be selected, prioritised, implemented
and tested separately through future SEC-XX GitHub issues and feature branches.

This branch combines SEC-01 election-specific eligibility controls with the
foundations implementations of preferential voting, SEC03 MFA for voters and
admins, SEC12 audit logging, SEC13 dual authorisation and SEC17 result publishing. The registry
is synthetic, and this prototype must not be described as a production voting
system or a real electoral-roll integration.

SEC-05 adds server-managed inactivity timeouts: **3 minutes for administrators**
and **10 minutes for voters**, followed by full re-authentication through the
existing login/MFA flow. See [SEC-05 implementation and verification](docs/SEC05.md)
for policy, architecture, acceptance-criteria evidence and demonstration steps.

SEC-04 adds central permission-based, deny-by-default access control. Every
route and HTTP method has an explicit public or permission policy; unknown
roles, missing permissions and new unclassified endpoints receive no protected
access. See [SEC-04 policy and verification](SEC04_POLICY.md) for the complete
role/route matrices, AC1–AC12 evidence and manual checks. Existing MFA, password
restrictions, eligibility and session controls remain separate requirements.

SEC07 now stores accepted ballots without voter IDs, acceptance timestamps,
review nonces or session/device/IP metadata. Ballot IDs are independent random
256-bit values. VoterParticipation stores only the voter/election pair; it has no
ballot reference. SEC08 submission envelopes remain voter/session-bound in
transit, while storage uses a separate minimal v3 authenticated format.

**Existing databases require an explicit SEC07 storage upgrade.** Normal
`init-db` and `seed-demo` stop on legacy ballot schemas without modifying or
re-signing votes. The explicit `migrate-sec07` command now checks and converts
signed SEC08 v2 ballots; see the offline procedure below. A reset is appropriate
only for explicitly disposable demo data and deletes both managed stores. No
reset or migration has been performed on your existing data.

Successful acceptance deletes its completed review atomically and clears only
the browser ballot binding, preserving login/MFA. Voter responses use
`Cache-Control: no-store`. Other election tabs need a fresh review after a vote.
Failures restore pending state. Application code does not store ballots in
local/session storage or log them to the browser console; there is no remember-me
flow. These controls do not erase old cookies, backups, history or transaction
observations. This is metadata minimisation, not complete ballot secrecy.
See the [SEC07 plan](docs/SEC07-implementation-plan.md) and
[security report](docs/security/SEC07-security-report.md).

## SEC07 offline ballot storage upgrade

The command supports the known SEC08 v2 schema with complete signed preferential
ballots. It rejects unsigned/single-choice records, v1 evidence, changed candidate
metadata, missing/invalid tags, unknown keys, inconsistent participation and
unsupported custom ballot dependencies. It never invents rankings or certifies
unverified legacy data. New/current schemas are a no-op, not an implicit data check.

1. Stop all application processes and other writers. Back up **both** managed
   SQLite stores consistently. Keep existing SEC08 verification keys and audit
   key configuration available; do not print or commit them. Disable SQL echo
   and SQL statement logging. The command holds an application DB write lock,
   but operators must keep the application offline through verification/restart.
2. Check compatibility and verify source evidence without changing rows:

   ```bash
   python -m flask --app evp migrate-sec07
   ```

3. Explicitly apply the upgrade after a successful check:

   ```bash
   python -m flask --app evp migrate-sec07 --apply
   ```

4. Validate the new store before restarting the application:

   ```bash
   python -m flask --app evp init-db
   python -m flask --app evp verify-ballots
   python -m flask --app evp audit-verify
   ```

Apply re-verifies every source ballot under the lock, reconstructs participation
only from verified voter/election pairs, rebuilds four minimal WITHOUT ROWID
tables, generates independent ballot IDs and signs v3 evidence with the active
key. Retired verification keys may validate the old evidence. The command verifies
the new stored rows and compares complete per-election ranking multisets before
committing. Preferences, election release/status, saved tie draws, existing audit
entries and registry data are preserved. A generic migration audit event is
committed atomically, without identity, ballot IDs, payloads or an ID mapping.

All pending and historical consumed review rows are cleared on successful apply;
unsubmitted voters must prepare a fresh review. Already accepted participation
still blocks repeat voting. Verification-only checks retain review state. Any
verification, write, audit or commit failure rolls back schema and data together.
Running apply again on a current schema makes no changes; use `verify-ballots`
to check current data. A failed migration must be investigated rather than
bypassed or repaired by re-signing unverified data.

For the development Docker service, rebuild the image while the app is stopped
and run the check using `docker compose run --rm web python -m flask --app evp
migrate-sec07`; add `--apply` only when ready. Run the validation subcommands in
the same container configuration before normal startup. No migration runs
automatically in Docker or ordinary initialization.

Backups, old copies, transaction journals and distinctive rankings can retain
identity correlations. Logical conversion is not physical erasure or complete
ballot secrecy. No existing database has been migrated or reset by the agent;
the maintainer chooses when to run the offline command.

## Technology stack

Python, Flask, Flask-SQLAlchemy / SQLAlchemy, SQLite, Jinja templates, Bootstrap
via CDN, and pytest. There is no Node.js build step or separate API service.
Passwords use Werkzeug's password hashing helpers; application secrets come from
local environment configuration. Forms use ordinary Flask request handling.

SEC-04 final verification passed all **1,190 tests** locally with Python 3.13.5
and all **1,190 tests** in Docker with Python 3.14.8. Neither run had failures or
skips; both retained the existing SQLAlchemy reserved-`metadata` warning. Use
Python 3.11 or newer; other versions were not part of this SEC-04 verification.
Runtime dependencies are pinned in
`requirements.txt`; `requirements-dev.txt` includes those dependencies and pytest.
Bootstrap 5.3.3 CSS is loaded from jsDelivr, so styling requires internet access.
No Bootstrap JavaScript is needed.

## Directory structure

```text
.
├── AGENTS.md                  # Instructions for future Codex work
├── README.md
├── .gitignore
├── .env.example               # Configuration example; no secret included
├── Dockerfile                 # Python runtime and development test target
├── compose.yaml               # One web service + host-visible SQLite data
├── .dockerignore
├── requirements.txt
├── requirements-dev.txt
├── evp/
│   ├── __init__.py            # Flask create_app factory
│   ├── config.py
│   ├── extensions.py          # Shared SQLAlchemy instance
│   ├── security/              # SEC-04 permission policy and central request guard
│   ├── models.py              # Application, MFA, audit and SEC-01 registry models
│   ├── cli.py                 # init-db, seed-demo and audit-verify
│   ├── auth/                 # Voter registration, login, logout, basic role navigation
│   ├── admin/                # Election management and results
│   ├── voter/                # Dashboard, selection, confirmation
│   ├── services/voting.py     # Verified submission entry point and preferential tally
│   ├── services/ballot_integrity.py # SEC08 MACs and authenticated metadata
│   ├── services/ballot_submission.py # SEC08 review/acceptance with SEC-01 checks
│   ├── services/ballot_verification.py # SEC08 stored-ballot verification
│   ├── services/eligibility.py # SEC-01 server-side eligibility decisions
│   ├── services/registry.py   # SEC-01 verified card links and admin approvals
│   ├── services/forms.py      # CSRF tokens for the new SEC-01 forms
│   ├── services/passwords.py  # Password policy and credential assessments
│   ├── services/sessions.py   # SEC-05 authoritative role-aware session records
│   ├── services/session_guard.py # SEC-05 request enforcement and activity refresh
│   ├── data/                  # Licensed offline common-password list
│   ├── services/audit.py      # SEC12 tamper-evident audit log
│   ├── services/mfa.py        # SEC03 authenticator codes for voters and admins
│   ├── services/approvals.py  # SEC13 dual authorisation for status changes
│   ├── services/monitoring.py # SEC14 monitoring rules and security alerts
│   ├── services/password_reset.py # FEA-005 forgot password with authenticator code
│   ├── templates/            # Base, errors, auth/, admin/, voter/
│   └── static/css/style.css
├── docs/SEC05.md              # Session policy, traceability and verification
├── SEC04_POLICY.md            # RBAC policy, route inventory and verification
├── tests/                    # Isolated SQLite functional tests
└── instance/                 # Generated local SQLite data; Git-ignored
```

Choose **OPTION A — Docker** or **OPTION B — local Python environment**.
You do not need both.

## Quick Start with Docker

**OPTION A.** Prerequisites: Git and Docker Desktop, which includes Docker
Compose. Start Docker Desktop before running commands. On Windows, use Linux
containers. **Python does not need to be installed on your computer.**

1. Clone the group repository and change into `SSS-A3-G24-EVP`. For the SEC-01
   demo, use a checkout containing these SEC-01 commits; an older baseline-only
   checkout does not include the eligibility controls described below.
2. Create `.env` from `.env.example` **only if `.env` does not already exist**:

   macOS/Linux:

   ```bash
   test -f .env || cp .env.example .env
   ```

   Windows PowerShell:

   ```powershell
   if (!(Test-Path .env)) { Copy-Item .env.example .env }
   ```

   Windows Command Prompt:

   ```bat
   if not exist .env copy .env.example .env
   ```

3. For a new `.env`, generate a local secret using Docker (works in all three
   shells), then paste the printed value after `SECRET_KEY=` in `.env` using
   your editor. Keep an existing configured secret unchanged.

   ```bash
   docker run --rm python:3.14-slim python -c "import secrets; print(secrets.token_hex(32))"
   ```

4. SEC08 also requires a separate `BALLOT_INTEGRITY_KEY` in your local `.env`.
   If it is absent, generate a **different** value using the Docker command above
   and put it after `BALLOT_INTEGRITY_KEY=`. Keep an existing working ballot key;
   changing it without retaining verification keys breaks old ballot verification.
   See **SEC08 → Setup and existing data** for rotation details.

5. Start the application:

   ```bash
   docker compose up --build
   ```

6. Open <http://localhost:5056> after both Compose services are running.

The first startup creates the SQLite tables and seeds the existing demo data.
Use these **DEMO-ONLY** accounts:

| Role | Username | Password |
| --- | --- | --- |
| Administrator | `demo-admin` | `DEMO-ONLY-admin` |
| Voter | `demo-voter1` | `DEMO-ONLY-voter1` |
| Voter | `demo-voter2` | `DEMO-ONLY-voter2` |
| Voter | `demo-voter3` | `DEMO-ONLY-voter3` |

These public starter passwords require replacement after authentication. Voters
and admins complete MFA first. Choose your own compliant password, then log in again;
future logins use that new password. See **Password policy and required updates**.

The example election has Alex Example, Blair Example, and Casey Example.
For this election, `demo-voter1` is eligible, `demo-voter2` is ineligible, and
`demo-voter3` has no registry mapping. See the SEC-01 demo below.

### How the Docker option works

Two services run locally: Nginx publishes port 5056 and forwards requests to
internal Gunicorn workers in `web`. The application uses `python:3.14-slim`,
matching the tested Python minor version. Runtime dependencies come from
`requirements.txt`; the development target also installs test dependencies and
OpenSSL for the existing TLS tests. The separate SEC10 secured target remains
available through `compose.secure.yaml`.

Startup runs the existing `init-db` and `seed-demo` commands, followed by two
Gunicorn workers bound internally to `0.0.0.0:5056`, with debug mode off. Repeated startup preserves existing
demo records and votes. Compose reads `SECRET_KEY` from the local `.env` (or shell
environment); the file itself is not copied into the image. A blank or missing
secret produces a clear Compose configuration error.

Compose sets `DATABASE_URL=sqlite:///evp.sqlite` to keep SQLite at
`/app/instance/evp.sqlite`, using Flask's existing path behavior. The host folder
`./instance/docker` is bind-mounted at `/app/instance`, so the same database is
visible in VS Code at **`instance/docker/evp.sqlite`**. Docker creates the host
folder on first startup if it does not exist. The folder remains Git-ignored and
excluded from image builds.

SEC-01 also creates `/app/instance/citizen_registry.sqlite` in the same mount,
visible in VS Code as `instance/docker/citizen_registry.sqlite`. No additional
Docker service or package is needed. Both files survive normal container restarts.

Local Python uses `instance/evp.sqlite` and `instance/citizen_registry.sqlite`;
Docker uses the corresponding files under `instance/docker/`. Docker and local
Python data are independent.

### View the Docker database in VS Code

1. Run `docker compose up --build` and open <http://localhost:5056>.
2. In VS Code Explorer, open `instance/docker/evp.sqlite` with your SQLite viewer.
3. Select the `user` table to see registered voters. Elections, candidates and
   ballots are stored in the `election`, `candidate`, `vote`, and
   `vote_preference` tables.
4. Refresh/reopen the viewer after registration or another form submission;
   viewers may cache results instead of automatically updating.

The correct filename is `evp.sqlite`. The older `instance/evp.sqlite` is the
local Python database and will not show Docker registrations. The app and viewer
now access the same host file; no manual database export is required.

Existing installations previously used the named volume `evp_instance_data`.
Switching mounts does not automatically copy that volume's data. Back up and
copy the old database into `instance/docker/evp.sqlite` before switching if you
need to retain it. The current maintainer's Docker data was migrated when this
configuration was introduced; the original volume was retained as a fallback.

Source code is copied during build, with **no source bind mounts**. Changes made
in VS Code require `docker compose up --build` (stop the foreground server first,
or run the command from another terminal). Dependency changes use the same
command. This avoids Windows/macOS path and virtual-environment differences.
The build context excludes `.env`, host environments, local databases, caches,
and editor files. Docker uses port 5056 to avoid the macOS AirPlay Receiver
conflict on port 5000. Port 5056 must be free. Local Python retains Flask's
default port 5000; no operating-system setting changes are needed for Docker.

### Stop the application

From another terminal in the repository directory (or after Ctrl+C):

```bash
docker compose down
```

Containers are removed; both host SQLite files under `instance/docker/` are preserved.

### Start again

```bash
docker compose up
```

Existing elections, statuses, candidates, and votes remain available.

### Rebuild after dependency changes

Use this after application source changes too:

```bash
docker compose up --build
```

### Reset Docker database/demo data

The database now lives in a host bind mount. **`docker compose down -v` no
longer clears it.** To intentionally reset Docker application data (including
accounts, elections, votes, MFA and audit data) AND the synthetic registry,
stop the app and use the existing CLI reset command:

```bash
docker compose down
docker compose run --rm web python -m flask --app evp init-db --reset
docker compose up --build
```

Confirm the deletion prompt only when you want to delete the Docker data. Startup
then seeds fresh demo records. This does not reset `instance/evp.sqlite` or `.env`.

### Run tests using Docker

After building the image, run from another terminal or with the server stopped:

```bash
docker compose run --rm web python -m pytest -q
```

This overrides the normal startup command, so it does not run initialization or
seeding against the persistent database. The existing tests use isolated temporary
SQLite databases. No host port is published for this one-off test container.

## Local Python Setup

**OPTION B.** Python must be installed locally. Run all commands from the
repository root. If `SSSA3` already exists, activate it and skip creation. Do not
modify an existing environment unnecessarily or add virtual environments to Git.

macOS/Linux:

```bash
python3 -m venv SSSA3
source SSSA3/bin/activate
```

Windows PowerShell:

```powershell
python -m venv SSSA3
.\SSSA3\Scripts\Activate.ps1
```

Windows Command Prompt:

```bat
python -m venv SSSA3
SSSA3\Scripts\activate.bat
```

If PowerShell blocks activation under your local execution policy, use Command
Prompt activation or call `SSSA3\Scripts\python.exe` directly for the commands
below. No system-wide policy change is required.

With the environment active, all platforms use:

```bash
python -m pip install -r requirements-dev.txt
```

Create `.env` using the platform-specific copy command in the Docker section.
For a newly created `.env` only, generate and write its secret with local Python:

```bash
python -c "import secrets; from dotenv import set_key; set_key('.env', 'SECRET_KEY', secrets.token_hex(32))"
```

Skip secret generation if an existing `.env` already has `SECRET_KEY` configured.
`.env` is ignored by Git. The Flask CLI automatically loads it through
python-dotenv. You can alternatively set `SECRET_KEY` in your shell environment.
The app reports a setup error if it has no secret. Direct Python calls to
`create_app()` must supply environment configuration or a configuration mapping.

For reviewed voting, also set a separate `BALLOT_INTEGRITY_KEY` in `.env`.
Generate it with `python -c "import secrets; print(secrets.token_hex(32))"` and
paste the output after `BALLOT_INTEGRITY_KEY=`. Keep an existing working key and
never reuse `SECRET_KEY`; see the SEC08 setup section for key rotation.

The default database is `instance/evp.sqlite`. Optional `DATABASE_URL` overrides
the SQLAlchemy database URI for local Python. Relative SQLite paths are relative
to Flask's instance directory. No database server is required.

Initialize and seed:

```bash
python -m flask --app evp init-db
python -m flask --app evp seed-demo
```

`init-db` creates missing tables and preserves existing data. For an intentional
local reset, use the following command and answer its deletion prompt:

```bash
python -m flask --app evp init-db --reset
python -m flask --app evp seed-demo
```

Resetting deletes all managed application records (including accounts, elections,
candidates, votes, MFA and audit data) and all managed synthetic registry tables.
Both stores are reset together so stale registry election IDs are not reused.
`create_all()` does not migrate an existing schema. Future model changes will
need a deliberate migration approach or a reset of disposable demo data.
SEC07 replaces the historical SEC02 Vote index with a composite participation
primary key. Initialization now checks schema compatibility before creating or
seeding tables. Legacy identity-bearing ballot schemas stop initialization for
an explicit upgrade; they are never silently anonymized or re-signed. The
explicit offline migration supports signed SEC08 v2 records. Keep both stores backed up and stop writers
before any future upgrade. Historical SEC02 guidance is in
[SEC-02 design](SEC02_DESIGN.md); SEC07's current schema boundary supersedes its
Vote-index upgrade instructions.

## DEMO-ONLY credentials

**These are public, fake development credentials for local demonstration only.**
Never use them for real accounts or a deployed application.

| Role | Username | Password |
| --- | --- | --- |
| Administrator | `demo-admin` | `DEMO-ONLY-admin` |
| Voter | `demo-voter1` | `DEMO-ONLY-voter1` |
| Voter | `demo-voter2` | `DEMO-ONLY-voter2` |
| Voter | `demo-voter3` | `DEMO-ONLY-voter3` |

`seed-demo` creates an open election called **Demo: Student Representative**, with
three fictional candidates: Alex Example, Blair Example, and Casey Example.
It initially has zero votes.

Repeating the seed command preserves existing demo accounts, election status,
candidates, votes, registry decisions, and existing account mappings. Missing
demo records and mappings are recreated; this is demonstration setup, not a
production enrolment/revocation process. It does not reset passwords or restore
edited demo records.
It identifies the demo election by its title and creator; use a database reset
if you need a pristine demo. Demo passwords are stored as hashes, not plaintext.
Public password strings in the seeding code are intentionally demo-only.

Since SEC03, every demo account needs an authenticator app. The first login of
each account shows a QR code to scan; see the SEC03 section below.

## Password policy and required updates

This implements password-policy controls aligned with current
[NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) and
[OWASP authentication guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html).
It does not claim full NIST authentication-system compliance.

- Use **15–128 characters** for both voters and admins. Spaces, Unicode and
  passphrases are allowed. New hashes use NFC-normalized Unicode; the length
  check counts normalized Unicode code points. Passwords are never trimmed or
  silently truncated. Paste and password managers work normally.
- No mandatory uppercase/digit/symbol combinations or routine password expiry.
- Reject common passwords using a bundled, offline list of 19,640 entries, plus
  expected account/service-name candidates and the public `DEMO-ONLY-` pattern.
  The list is redistributed from Django 5.2.7 with its BSD license and provenance
  in `evp/data/README.md`. Django is not added as a dependency. This finite list
  is not a comprehensive or continuously updated breach database.
- Registration enforces the policy on the server before creating an account or
  card link. Existing salted hashes are not decrypted or scanned for strength:
  only a correctly entered password can be assessed at login.
- Voters and admins complete MFA before reaching either their dashboard or the
  required update form. A weak authenticated password permits only **Update
  password** (`/password`), logout and static assets. Direct dashboard, card,
  admin and ballot GET/POST requests cannot bypass the update requirement.
- The update form requires the current password, a compliant different new
  password, confirmation and a browser-session CSRF token. Successful updates
  record `auth.password_change` using the existing audit service, without any
  password or hash in the audit entry. Storage continues using Werkzeug's
  salted scrypt hash. No password is sent to an external checking service.
- After updating, log in again and complete MFA. Sessions issued for
  the previous stored password hash are rejected on their next request. Sessions
  created before this feature also require one fresh login for assessment.
- Compliant users can voluntarily select **Update password** from navigation.
  Forgotten passwords can be reset with an authenticator code (FEA-005, see
  below). There is no password-history database in this scope.

`PasswordPolicyAssessment` is a new application-database table with the user ID,
policy version, compliance decision and a digest identifying the assessed stored
hash. The digest is not a hash of the plaintext password and is not used to
authenticate passwords. A matching assessment is required for operational access.
Existing `User` columns and all voter/card/election decisions are preserved.

For an existing installation, run `init-db` before serving the new code, then
`seed-demo` if demo data is needed. Normal Compose startup does this automatically:

```bash
python -m flask --app evp init-db
python -m flask --app evp seed-demo
```

No database reset is needed. The seed command preserves changed passwords and
does not remove MFA credentials. The documented starter passwords work only
until you replace them; public demo passwords are deliberately noncompliant.

Manual check: log in with an unchanged seeded voter credential, observe the
required update, try a short/common replacement, then choose your own compliant
passphrase. Log in with the new password and confirm normal eligibility checks
still apply. Repeat with an admin and confirm MFA precedes the update. Tests in
`tests/test_password_policy.py` cover these flows, Unicode handling, direct-request
attempts, CSRF, rollback, secret-free auditing and previous-session rejection.
Other regression tests use compliant TEST-ONLY passwords in isolated databases;
the policy tests explicitly exercise legacy weak and public demo credentials.

## Run the application

For local Python, with `SSSA3` active:

```bash
python -m flask --app evp run --debug
```

Open <http://127.0.0.1:5000>. Debug mode and Flask's development server are for
local demonstration only.

## Voter workflow

Account → Password and MFA → Password update if required → Dashboard → Server eligibility check → Ballot or denial

Self-registration verifies a synthetic card and creates its account link.
It does not prove real identity or grant election eligibility.

New registrations must use the **full name on the linked citizen record as the
username**. The server verifies the card/code, then compares the persisted
username with `SyntheticCitizenProfile.full_name`. Name matching normalizes
Unicode NFC, capitalization and whitespace; accents, punctuation and word order
still matter. A mismatch rolls back the new account, policy assessment and link.
Extra form fields cannot disable this check or substitute another citizen name.

For example, `DEMO-ELECTOR-010` requires a username matching **Chloe Anderson**;
`testag` with that card is rejected. The chosen username is stored with its
original case and internal spacing (outer whitespace is trimmed), so use that
same username when logging in. Login matching itself is unchanged.

This correction applies to **new registration**. Existing/demo usernames, card
links, approvals and votes are not renamed, deleted or retrospectively rejected.
Existing account card-link assistance retains its previous workflow. Username
uniqueness still applies; supporting different citizens with the same full name
would require a future login-identifier design. Name matching is a synthetic
registry consistency check, not real-world identity proofing.

1. Register using an unclaimed synthetic card reference and its verification code,
   then log in, or use a seeded demo account. New accounts always receive the
   voter role and require administrator approval for each election.
   Existing unlinked voters can use **My voter card and eligibility** to link
   their own card and view eligibility messages.
2. View the voter dashboard listing currently open elections. Listing an election
   does not imply permission to access its ballot.
3. Select an election. The server resolves the stored account mapping and checks
   the separate synthetic registry for that specific election.
4. If eligible, read candidate details, rank every candidate from 1 to N exactly
   once, and select **Review ballot**. Check the displayed ranking, then select
   **Confirm vote**. Review alone does not record a vote. Eligibility is checked
   during review and rechecked at confirmation before saving.
5. If ineligible, unmapped, inactive or unenrolled, receive a 403 denial page
   without candidate details or ballot controls. A registry read failure returns
   503 and grants no access.
6. After an authorised vote, receive confirmation and return to the dashboard.

The dashboard marks elections already voted in. SEC08 acceptance uses a server-side
current review, atomic nonce consumption and a unique voter/election participation
primary key. SQLite write transactions serialize acceptance and admin writes; a
failed transaction cannot leave an accepted ballot or consumed review behind.

## Administrator workflow

1. Log in as `demo-admin`.
2. View all elections from the admin dashboard.
3. Create an election, initially in draft status.
4. Add candidates/options and descriptions.
5. Request a status change to open when it has at least one candidate, then
   approve it as a second administrator (SEC13, see below).
6. Log out, demonstrate voting as a voter, then log back in as the admin.
7. View first-choice totals, instant-runoff rounds, eliminations, winner or unresolved tie, and status.
8. Request closure and have another admin approve it. Closing removes the
   election from the open listing; select **Publish Results** on the results page
   to make its first-choice totals visible to authenticated voters (SEC17).
9. Use **Manage voters** to select a voter, verify an unlinked card if needed,
   then **Approve** or **Revoke** eligibility for a selected election. Existing
   admin MFA is required. Approval cannot override an inactive/unenrolled record.

The baseline allows all changes between draft, open, and closed, including
reopening. Candidate additions are allowed in any status until the first ballot is recorded; afterwards the candidate set is fixed. Status changes do not
clear existing votes. There are no scheduled opening times, candidate editing or
deleting, election deletion, or general account editing/deletion screens.

## Models and ordinary business rules

| Model | Fields / relationships |
| --- | --- |
| User | ID, unique username, password hash, voter/admin role, creation time; created elections |
| Election | ID, title, description, draft/open/closed status, creator, creation time; candidates and votes |
| Candidate | ID, election, name, description, display order; recorded votes |
| Vote | Random ballot ID, election, first-choice candidate, optional opaque SEC18 receipt; ordered preferences; no voter identity or timestamp |
| VotePreference | Ballot, candidate, rank; primary key is ballot/rank; unique candidate per ballot |
| BallotReview | SEC08: one current review per voter/election; nonce and payload digests, binding, expiry, consumption |
| BallotIntegrity | SEC08/SEC07: ballot ID, election, candidate digest, minimal v3 payload/tag and key/version |
| VoterParticipation | Voter/election composite primary key; no ballot reference or timestamp |
| AuditLog | SEC12: sequence, time, actor, action, outcome, target, details, source IP, previous hash, entry hash |
| AuditChainHead | SEC12: single row with the latest sequence, latest hash and its MAC |
| MfaCredential | SEC03: user, authenticator secret, confirmed flag, last used time step |
| VoterRegistryLink | SEC-01 application table: user ID (primary/foreign key), unique synthetic elector reference |
| SyntheticElector | SEC-01 registry database: fake reference, active flag, enrolled flag |
| SyntheticCitizenProfile | SEC-01 registry database: elector reference, fictional full name, date of birth and citizenship; age derived from DOB |
| ElectionEligibility | SEC-01 registry database: elector reference, application election ID, eligibility flag, reason; unique elector/election pair |
| ElectorVerificationCredential | SEC-01 registry database: elector reference and salted verification-code hash |
| VoterElectionApproval | SEC-01 application database: voter/election key, current card reference, approved flag, reviewing admin and review time |
| PasswordPolicyAssessment | Application database: user key, assessed credential digest, policy version and compliance flag |
| AuthenticatedSession | SEC-05 application database: token digest, user, credential digest, creation/activity/revocation timestamps |
| ApprovalRequest | SEC13: election, from/to status, state, requested by/at, decided by/at |
| SecurityAlert | SEC14: time, rule, severity, message, username or IP, acknowledged by/at |
| ElectionTieDraw | Saved elimination priority for unresolved closed-election ties |

Only authenticated voters with a current authoritative eligibility grant and
administrator approval for their linked card and selected election can
access an election's ballot. Each submitted ballot ranks every candidate once.
Existing checks still require an open election and a candidate belonging to it.
New elections do not automatically grant eligibility to all accounts; the
synthetic authority must explicitly record grants. Results aggregate stored
votes and include zero-vote candidates. Admin results remain available in every
status.

Eligible, approved voters can participate in open elections accepting full preferential ballots.
Every candidate must be ranked exactly once from 1 to N. The voting service checks
complete candidate coverage and that the election is open. Instant-runoff counting
transfers ballots from the lowest candidate until someone receives more than half
the votes. If candidates tie for lowest, compare their original rank-2 totals
across all ballots and eliminate the candidate with the fewest second preferences.
If still tied, closed elections use a saved random elimination priority among the
remaining tied candidates. Open/draft results remain unresolved when a draw is
needed. Each round explains its tiebreak; refreshing results reuses the saved draw.
This is the project's chosen second-preference tiebreak, not a claim to implement
a jurisdiction's statutory counting rules.

After updating, run `python -m flask --app evp init-db` before restarting local
Python to create `election_tie_draw`. Docker creates it during initialization after
rebuilding. Existing votes are preserved; no reset is needed for this update.
Results include zero counts and each round. Admin results remain available in every
status, with results labelled provisional until closed.

See [the full preferential SDLC record](docs/full-preferential-sdlc.md) for
requirements, design, tests, rollout and maintenance. For an existing local database,
stop application writers and back up both stores. SEC07 initialization rejects
legacy ballot schemas until the explicit verified upgrade is applied. Existing
single-choice rankings cannot be inferred. A new schema can be initialized in a
fresh isolated database; only disposable demo stores should be reset.

Vote records no longer directly link voters to selections. Participation is kept
separately and enforces uniqueness through its voter/election composite primary
key. SEC08 minimal v3 storage evidence authenticates the independently random
ballot ID, election, first choice, complete ranking and candidate-set digest.
Submission envelopes still bind voter/session authority before acceptance; raw
unsigned service calls remain rejected. Existing databases are not silently
converted or re-signed.

## SEC-02 duplicate-vote prevention

Atomic single-use server-side review consumption and a participation primary key
allow at most one accepted ballot per voter/election, including concurrent
requests. Acceptance commits participation, Vote, full preferences and integrity
evidence and removes the completed review in the same transaction; failure rolls them back together. A duplicate POST
returns 409 with "You have already voted in this election." Temporary SQLite
lock contention returns 503 and can be retried. Ordinary post-vote GET pages
and the existing confirmation remain available through SEC08 verification.

SEC-01 eligibility, voter/admin MFA, password-policy session checks, SEC08,
SEC12, SEC13, SEC17, SEC04 permissions and SEC05 session timeouts remain in place.
SEC07 removes ballot identity metadata without claiming complete ballot secrecy
or a broader SEC09 token architecture. SQLite remains a local prototype
with one writer at a time.

See [SEC-02 design, AC1–AC12 traceability, concurrency evidence, migration and
manual verification](SEC02_DESIGN.md). Dedicated tests are in
`tests/test_participation_schema.py`, `tests/test_sec02_acceptance.py`,
`tests/test_sec02_routes.py` and `tests/test_sec02_security.py`.

## Routes

| Methods | Path | Purpose |
| --- | --- | --- |
| GET | `/` | Redirect to login or the user's dashboard |
| GET, POST | `/login` | Provisional login |
| GET, POST | `/register` | Create a voter account with a verified synthetic card link |
| GET, POST | `/password` | Required or voluntary authenticated password update |
| GET, POST | `/forgot-password` | FEA-005 reset a forgotten password with an authenticator code |
| GET, POST | `/mfa` | SEC03 admin verification code after the password |
| GET, POST | `/mfa/setup` | SEC03 first-time authenticator setup (QR code) |
| POST | `/logout` | Logout |
| GET | `/admin/` | Admin dashboard |
| GET | `/admin/voters` | List voter accounts and card links |
| GET | `/admin/voters/<id>` | Review a voter's card and election eligibility |
| POST | `/admin/voters/<id>/card` | Verify and link a card for an unlinked voter |
| POST | `/admin/voters/<id>/eligibility` | Approve/revoke one election's eligibility |
| GET, POST | `/admin/elections/new` | Create election |
| GET | `/admin/elections/<id>` | Manage election |
| GET, POST | `/admin/elections/<id>/candidates/new` | Add candidate |
| POST | `/admin/elections/<id>/status` | Change status |
| GET | `/admin/elections/<id>/results` | Results |
| GET | `/admin/audit` | SEC12 audit log and integrity check |
| GET | `/admin/approvals` | SEC13 pending and recent approval requests |
| POST | `/admin/approvals/<id>/<approve, reject or cancel>` | SEC13 decide a request |
| GET | `/admin/alerts` | SEC14 open and acknowledged security alerts |
| POST | `/admin/alerts/<id>/acknowledge` | SEC14 mark an alert as reviewed |
| GET | `/voter/` | Open elections dashboard |
| GET, POST | `/voter/card` | Verify/link own card; view election eligibility |
| GET, POST | `/voter/elections/<id>` | Candidate display and authenticated ballot review |
| POST | `/voter/elections/<id>/confirm` | Verify review and atomically accept ballot |
| GET | `/voter/elections/<id>/confirmation` | Confirm recorded vote |

Role-specific routes perform simple login/role checks. Missing resources return
404; the wrong role returns 403. Ballot routes additionally enforce SEC-01,
returning 403 for eligibility denial or 503 when registry reads fail. This is
an election-specific control, not a full RBAC redesign.

## Run tests

```bash
python -m pytest -q
```

SEC-05 tests cover policy boundaries, protected routes, re-authentication and
audit/workflow regressions in `tests/test_session_policy.py`,
`tests/test_session_timeouts.py`, `tests/test_session_reauthentication.py` and
`tests/test_session_security.py`. They control server time without waiting for
real inactivity periods. See [the SEC-05 guide](docs/SEC05.md) for targeted commands.

Tests use temporary application AND registry SQLite files, independent of the
development databases. Coverage
includes app creation, voter registration and validation, demo and registered-voter
login, invalid credentials, dashboard navigation,
election creation, candidate addition, status changes, voting, confirmation,
results including zero counts, relationships, SQLite persistence across app
instances, repeatable seeding, and explicit database reset. These are functional
tests; they do not establish completion of future SEC-XX security requirements.

SEC12 security tests are in `tests/test_audit_chain.py` (hash chain and tamper
detection), `tests/test_audit_events.py` (events written by the app) and
`tests/test_audit_page.py` (admin page and `audit-verify`).

SEC03 tests are in `tests/test_mfa_service.py` (code checking), `tests/test_mfa_login.py`
(login flow) and `tests/test_mfa_reset.py` (reset command). The shared `login`
fixture in `tests/conftest.py` completes MFA automatically for admin accounts.

SEC-01 tests are in `tests/test_registry.py`, `tests/test_eligibility_service.py`,
`tests/test_eligibility_routes.py`, and `tests/test_eligibility_security.py`.
The `grant_eligibility` fixture simulates trusted provisioning only within test
databases; production routes never accept that test helper or client grants.

SEC13 tests are in `tests/test_approvals_service.py` (approval rules) and
`tests/test_approvals_pages.py` (pages and `create-admin`). The `change_status`
fixture requests a change as `demo-admin` and approves it as `demo-admin2`.

SEC14 tests are in `tests/test_monitoring.py` (rules, including normal activity
that must not raise alerts) and `tests/test_alerts_page.py` (alerts page).

FEA-005 tests are in `tests/test_password_reset_service.py` (reset rules) and
`tests/test_forgot_password_pages.py` (Forgot password page).

## Continuous integration with GitHub Actions

`.github/workflows/tests.yml` defines the **EVP Tests** workflow. It runs on
pushes to any branch, pull requests when opened or updated, merge-queue checks
(if a queue is enabled), and manual runs from the Actions tab. PR runs test
GitHub's proposed merge result, while push runs test the pushed commit. A push
with an open PR can produce both runs.

The **Pytest** job uses Ubuntu and Python 3.14, installs
`requirements-dev.txt`, and runs:

```bash
python -m pytest tests/ -vv --tb=short
```

The existing fixtures create temporary SQLite databases and test configuration.
CI does not need Docker, a local `.env`, GitHub secrets, or the development
SQLite database. This workflow tests Python functionality; it does not build the
Docker image, deploy the app, or generate tests.

### Adding tests for a feature

Include tests in the same change as the feature. Put them under `tests/`, using
filenames such as `test_feature_name.py` and functions named `test_*`. Use the
shared `app`, `client`, and `login` fixtures where appropriate. Check successful
behavior and meaningful rejected/error cases without using the real database.

Pytest automatically discovers new matching tests on each run, so there is no
per-feature workflow edit. Existing tests also run to catch regressions.

### Enable CI and require it before merging (maintainer setup)

1. Review, commit and push the workflow through the maintainer's normal process,
   and merge it into `main`. Branches need the workflow file for push runs.
2. On GitHub, open **Actions → EVP Tests**, select a run, then open **Pytest →
   Run all tests** to inspect the test names and failures. Confirm a successful
   run before selecting the check in branch protection. If Actions is disabled
   by repository or organization policy, a maintainer must enable it first.
3. In repository **Settings → Branches**, add or edit the protection rule for
   `main` (or use an equivalent branch ruleset).
4. Enable **Require a pull request before merging** and **Require status checks
   to pass before merging**. Select this workflow's **Pytest** check.
5. Enable **Require branches to be up to date before merging**. If the rule
   should apply to administrators too, enable **Do not allow bypassing the above
   settings**. Save the rule. Availability depends on the GitHub plan and
   repository visibility.

The workflow produces a pass/fail check; branch protection separately enforces
it. Without that GitHub setting, a failed workflow alone does not block merges.
Keep the job name **Pytest** stable after making it required. Fix the feature or
its tests and push again to rerun checks. Manual **Run workflow** is available
when the workflow exists on the default branch. `merge_group` support does not
itself enable a merge queue.

## SEC-01 — Voter Authentication and Eligibility Validation

### Integrating this branch with foundations

The integration preserves SEC-01 card/name verification, demographics,
per-election voter approval, password updates and CSRF-protected registry forms,
alongside foundations preferential voting, voter/admin MFA, two-admin election
status changes and explicit result publication. Voter eligibility approval is a
separate action from the two-admin approval of an election status change.

Back up both SQLite files before using integrated code with existing data.
`init-db` creates new tables but **does not add columns to an existing election
table**. SEC17 needs `results_released`, `results_released_at` and
`results_released_by`; an older SEC-01 database lacking these fields needs a
reviewed schema upgrade, or the documented reset if its data is disposable.
Do not reset valuable data to work around a schema mismatch. Existing
single-choice ballots remain stored but cannot be converted into full rankings;
create a new election for preferential testing.

### Implementation summary

This section describes SEC-01 and its integration with foundations and SEC08.
Ballots use full preferential rankings with authenticated review/confirmation,
voters and admins complete MFA, election status changes require two admins,
and closed results require explicit publication after stored-ballot verification.
These foundations features retain their own SEC03/SEC13/SEC17 scope.

| Component | Implemented behavior |
| --- | --- |
| Synthetic citizens registry | Separate `citizen_registry.sqlite` with 25 fictional profiles, full name, DOB, calculated exact age, citizenship, active/enrolled status and election-specific decisions |
| Verified registration | Requires a compliant password, unclaimed card reference and valid verification code; username must match the citizen's full name after NFC, case and whitespace normalization |
| Card linking | Existing voters can verify/link their own card; admins can assist using the same card credentials; one card cannot be shared between accounts |
| Election approval | Admin can approve or revoke a linked voter for one election, recording the card, reviewer and review time |
| Demographic rules | Voting and positive admin approval require citizenship and age 18+, alongside active/enrolled status |
| Ballot enforcement | Current server-side authority is checked before ballot display, before processing a submission, and within the vote service; missing data or registry errors deny access |
| Password policy | 15–128 characters, offline common-password rejection, salted password hashing, required updates for weak existing passwords and rejection of sessions tied to old credentials |
| Supporting controls | CSRF protection on the new registration, card, review and password forms; integration with existing SEC03 voter/admin MFA and SEC12 audit logging |

**Registration is not permission to vote.** A minor or non-citizen can register
with a valid synthetic card and matching name, but cannot receive positive
election approval or access a ballot. DOB and citizenship come from the registry,
not user-submitted age fields. Existing seeded account names are preserved; the
citizen-name requirement applies to new registration.

### Registration, card linking and approval flow

GitHub renders the following Mermaid diagrams directly in this README.

```mermaid
flowchart TD
    A[New voter submits registration] --> B{Username available and password compliant?}
    B -->|No| X[Reject registration]
    B -->|Yes| C[Look up synthetic card and hashed verification credential]
    C --> D{Code valid and card unclaimed?}
    D -->|No| X
    D -->|Yes| E{Username matches registered citizen name?}
    E -->|No| X
    E -->|Yes| F[Create account and card link together]
    F --> G[Await approval for selected election]

    H[Existing voter without card link] --> I[Voter or admin submits card credentials]
    I --> J{Card verified and unclaimed?}
    J -->|No| K[Reject linking]
    J -->|Yes| G

    G --> L[Admin reviews voter for one election]
    L --> M{Active, enrolled, citizen and age 18 or older?}
    M -->|No| N[Positive approval denied]
    M -->|Yes| O[Admin chooses approval or revocation]
    O --> P[Store election decision and review record]
```

Revocation remains possible even after a record becomes inactive or its
demographic eligibility changes. Card linking alone never creates approval.

### Login and voting flow

```mermaid
flowchart TD
    A[Enter username and password] --> B{Credentials valid?}
    B -->|No| C[Reject login]
    B -->|Yes| E[Complete MFA for voter or admin]
    E -->|Success| F{Password meets policy?}
    E -->|Failure| Z[No authenticated access]
    F -->|No| G[Require password update and another login]
    F -->|Yes| H[Open role dashboard]

    H --> I[Voter requests selected election ballot]
    I --> J[Read current account link, registry data and election approval]
    J --> K{All eligibility checks pass?}
    K -->|No or registry error| L[Deny ballot access]
    K -->|Yes| M[Display ballot]
    M --> N[Submit ranking for authenticated review]
    N --> V[Review choices and confirm signed ballot]
    V --> O[Recheck eligibility and verify review before acceptance]
    O --> P{Eligible, election open, complete ranking and no previous vote?}
    P -->|No| Q[Reject submission]
    P -->|Yes| R[Save vote and show confirmation]
```

The eligibility decision requires a linked card, active/enrolled elector,
verified citizen profile aged 18+, positive registry permission for the selected
election, and admin approval matching that voter, election and current card.

### Integration pointers for other developers

- **Keep both databases configured.** Application accounts, links, approvals,
  passwords, votes, MFA and audits live in `evp.sqlite`. Registry electors,
  profiles, card-code hashes and election eligibility live in the `registry`
  SQLAlchemy bind. Docker files are under `instance/docker/`; local Python files
  are under `instance/`. Never commit either database or `.env`.
- **Preserve both ballot gates when merging voting changes.** Retain the
  `check_eligibility()` guard in `evp/voter/routes.py` and the submission-time
  check in `evp/services/voting.py`. The integrated payload is a complete
  ranking; retain these guards and the `EligibilityDenied` handling when
  changing ballot processing. Do not replace the decision with a client flag or cached session value.
- **Reuse registry services.** Call `link_voter_card()` and
  `review_voter_eligibility()` in `evp/services/registry.py` rather than writing
  links or approvals directly from new routes. Preserve authenticated ownership,
  admin role checks, CSRF protection, rollback handling and existing MFA checks.
- **Approval belongs to an election and card.** New elections do not inherit
  approval from another election. Admins can change the synthetic election grant
  and approval, but cannot use approval to bypass age, citizenship or
  active/enrolled checks. Resolve real persisted IDs instead of assuming election 1.
- **Preserve password handling.** Use `User.set_password()` and the password
  service rather than storing plaintext. Keep the central password-update and
  credential-version checks in the application factory. Foundations MFA applies
  to both voters and admins before either dashboard or required password update.
- **Initialize without erasing developer data.** Normal startup runs `init-db`
  and `seed-demo`; seeding preserves existing edits. `create_all()` creates
  missing tables but does not migrate changed columns. Back up both databases
  before schema work. `init-db --reset` intentionally clears both managed stores;
  use it only for disposable data. Docker source changes require a rebuild.
- **Adapt tests to the actual access rules.** Use isolated `app`, `client` and
  `login` fixtures. For authorized voting in a newly created election, use
  `grant_eligibility(username, election_id=...)`. Use `form_post` or
  `submit_registration` for CSRF-protected forms; successful registration tests
  must use an unclaimed card and its matching citizen name. Shared login fixtures
  use compliant TEST-ONLY passwords, distinct from public demo credentials.
- **Test denials as well as success.** Cover missing/invalid cards, duplicate
  claims, name mismatch, minors, non-citizens, inactive/unenrolled records,
  absent/revoked approval, another election, direct GET/POST attempts and registry
  outages. Existing eligibility tests must continue passing after integration.
- **Keep audit details free of secrets and ballot choices.** Reuse the existing
  audit service; do not include passwords, verification codes, MFA secrets or
  candidate selections in audit payloads.

Run the complete regression suite before handing off an integration:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

Or use Docker after rebuilding the source image:

```bash
docker compose build web
docker compose run --rm web python -m pytest -q
```

The existing GitHub Actions workflow discovers new `tests/test_*.py` files
automatically. Add tests alongside each feature; no per-feature workflow edit is
needed. Consult the detailed sections below for demo records, acceptance-criteria
traceability and security boundaries.

### Requirement and selected solution

**Requirement:** The platform shall authenticate a voter and independently verify
that the voter is eligible to participate in the selected election before
permitting ballot access.

**Selected solution:** trusted server-side eligibility validation against
an authoritative **synthetic** citizen/elector registry. Existing username/password
voter authentication is reused. No AEC, myID or external identity service is used.
The server treats its configured synthetic registry as the authority for the demo;
this does not make it a real electoral roll.

### Architecture and enforcement

- `evp/models.py`: `User` remains the application account. `VoterRegistryLink`
  maps one account to one fake elector reference in the application database;
  neither a new User column nor migration of existing User rows is needed.
- `SyntheticElector` and `ElectionEligibility` use Flask-SQLAlchemy's `registry`
  bind and live in `citizen_registry.sqlite`, logically separate from accounts.
  The registry stores active/enrolled flags and one decision per elector/election.
- `evp/config.py`: relative SQLite paths use the Flask instance directory. For
  local Python, optional `CITIZEN_REGISTRY_DATABASE_URL` changes the registry URI.
  Standard Compose uses its default path within the existing instance mount.
- `evp/cli.py`: `init-db` creates both stores; `seed-demo` seeds fake registry
  records, sample-election decisions, and known demo mappings. IDs come from the
  persisted election, not a hard-coded assumption that it is election 1.
- `evp/services/eligibility.py`: `check_eligibility(user, election)` resolves a
  stored mapping, rereads the authority, checks active/enrolled status, and
  checks the synthetic citizen's age (18+) and citizenship, and requires an
  explicit positive registry decision AND a matching administrator
  approval for the selected election and currently linked card. Missing or
  negative data denies access. Registry read errors return an unavailable result.
- `evp/voter/routes.py`: existing login/role checks run first. Both GET and POST
  `/voter/elections/<id>` call the service before exposing candidate details or
  processing a vote. Denials use `voter/eligibility_denied.html`.
- `evp/services/voting.py`: `cast_vote()` independently rechecks eligibility before
  saving. A denial cannot fall through to rendering a ballot as a form error.
- Registration verifies the submitted synthetic card reference and separate code
  against the registry, then links the account without granting eligibility.
  Submitted approval/role flags cannot replace an administrator review. Ballot
  query parameters and cookies do not override the stored card link or decisions.

Decision statuses are `ELIGIBLE`, `NOT_ELIGIBLE`, `NO_REGISTRY_RECORD`,
`INACTIVE_OR_INVALID`, `NOT_AUTHENTICATED`, and `REGISTRY_UNAVAILABLE`.
Only `ELIGIBLE` allows ballot access. Election-open and candidate-membership
checks remain separate. SEC-02 adds database-enforced duplicate-vote prevention
and atomic single-use acceptance; neither login nor a client field grants eligibility.

### Card verification and administrator approval

The data/services and browser workflows are covered by
`tests/test_registry_management.py`, `tests/test_registry_routes.py` and the
updated registration tests. No additional dependency or Docker service is needed.

- `evp/services/registry.py::link_voter_card` verifies an existing synthetic card
  reference and a separate code against `ElectorVerificationCredential`. Codes
  use [Werkzeug's salted scrypt hashes](https://werkzeug.palletsprojects.com/en/stable/utils/#werkzeug.security.generate_password_hash);
  neither submitted codes nor hashes may
  enter audit details. A voter may link their own unlinked account; an admin may
  assist, with the same card verification. Existing links cannot be replaced
  through this service. One card may belong to only one account.
- `review_voter_eligibility` allows a persisted admin to approve/revoke one
  account/card/election combination and updates the synthetic eligibility record.
  Inactive, missing, unenrolled, underage or non-citizen electors cannot be approved. Linking does not
  imply approval, and a registry flag alone does not permit ballot access.
- The service records successful link/review actions using the existing SEC12
  audit service. Callers must commit or roll back; the two SQLite files do not
  provide a distributed atomic commit. Admin routes enforce existing role/MFA
  checks. Registration, self-linking, assisted linking and review forms require a
  random session-bound CSRF token, compared using `hmac.compare_digest`.
  See [Flask's CSRF guidance](https://flask.palletsprojects.com/en/stable/web-security/#cross-site-request-forgery-csrf).
  Missing/invalid tokens return 403 before changes; registry operation failures
  return 503.
  Protection is scoped to these forms; unrelated baseline forms are unchanged.
- `init-db` creates the two new tables without resetting existing records.
  `seed-demo` supplies the explicit sample-election approval for `demo-voter1`,
  preserving an existing review, including revocation. Other existing users do
  not receive automatic approvals. Admins review existing and newly registered
  voters through **Manage voters**. Revocation does not delete an existing vote.
- The new unclaimed active cards `DEMO-ELECTOR-004` and `DEMO-ELECTOR-005` are
  initially ineligible. Their public coursework codes are respectively
  `DEMO-ONLY-card-004` and `DEMO-ONLY-card-005`. All 25 demo cards use the same
  clearly labelled pattern: `DEMO-ONLY-card-NNN`. These public demo credentials
  simulate possession verification; they do not prove real identity.

For existing installations, run the normal initialization and demo commands
before starting the changed application, or rebuild/start with Compose. No
database reset is necessary:

```bash
python -m flask --app evp init-db
python -m flask --app evp seed-demo
```

### Synthetic citizen demographics and database inspection

The registry contains **25 invented people with realistic names**, not records
copied from real people or an electoral roll. They span children (0–12), teens
(13–17), young adults (18–24), adults (25–39), middle age (40–59), and seniors
(60+), as of the October 2026 demonstration. Names and fixed DOBs are defined in
`evp/demo_citizens.py`; current ages and groups update automatically.

`synthetic_citizen_profile` stores each elector's **full_name, date_of_birth and
is_citizen** in `citizen_registry.sqlite`. It is an additive one-to-one table;
existing account, card, password, MFA, vote and eligibility records need no reset.
Normal initialization creates the new table and read-only view. Seeding adds only
missing profiles/records and preserves existing demographic edits, verification
hashes, election decisions and reviews. Custom electors need trusted profiles;
missing details do not imply permission.

For the agreed **coursework rule**, a voter must be a citizen aged at least 18,
active and enrolled, with a positive selected-election decision and matching
admin approval. This is a synthetic demo policy, not legal eligibility advice.
`evp/services/citizens.py` enforces age/citizenship for both ballot access and
admin approval. Linking/registration can still verify a minor's or non-citizen's
card, but this never grants voting permission. Browser-supplied ages and
citizenship flags are ignored. Registration uses the username as the citizen
name and matches it against this profile; no separate DOB field is collected.
Card reference plus the hashed verification credential remains required.

Age is derived from completed years using the **UTC calendar date**, consistently
in Python and SQLite ([SQLite date-function reference](https://www.sqlite.org/lang_datefunc.html)).
No stored age becomes stale after a birthday. The demo treats a February 29
birthday as March 1 in non-leap years. Missing or future DOBs deny eligibility.

In VS Code, open `instance/docker/citizen_registry.sqlite` and inspect the
**`citizen_registry_overview` view** or run:

```sql
SELECT elector_reference, full_name, date_of_birth, age, age_group,
       is_citizen, active, enrolled, election_id,
       citizen_eligible, registry_eligible, eligible
FROM citizen_registry_overview
ORDER BY elector_reference, election_id;
```

The view has one row per elector/election (or a row with no election if none is
recorded). SQLite booleans are `1` for yes and `0` for no:

- `citizen_eligible`: verified demographic profile, age 18+, citizen, active and enrolled.
- `registry_eligible`: the stored election-specific flag, before demographic checks.
- `eligible`: both of those registry conditions pass. The application must still
  check its separate admin approval; this view alone does not grant ballot access.

Useful seeded examples:

| Card suffix | Fictional name | DOB | Citizenship | Scenario |
| --- | --- | --- | --- | --- |
| 001 | Aarav Sharma | 1999-04-12 | Citizen | Existing eligible demo voter |
| 004 | Amelia Patel | 2001-02-14 | Citizen | Adult; unclaimed card awaiting approval |
| 006 | Isla Wilson | 2020-05-11 | Citizen | Child; voting denied |
| 009 | Lucas Chen | 2009-07-08 | Citizen | Teen; voting denied |
| 010 | Chloe Anderson | 2008-02-19 | Citizen | Young adult; approval required |
| 013 | Daniel Kim | 2002-04-09 | Non-citizen | Voting denied despite adult age |
| 020 | Mei Tan | 1970-01-31 | Citizen | Unenrolled; voting denied |
| 021 | Samuel Okafor | 1967-11-14 | Citizen | Inactive; voting denied |
| 024 | Margaret Evans | 1950-09-07 | Citizen | Senior; approval required |
| 025 | George Walker | 1944-04-18 | Non-citizen | Senior; voting denied |

Full references use `DEMO-ELECTOR-NNN`; public coursework verification codes use
`DEMO-ONLY-card-NNN`. Only the first two cards are initially linked to demo
accounts. Adding citizen records does not create 25 application user accounts.
Refresh/reopen the SQLite viewer after rebuilding and starting Docker. No reset
is needed. Tests in `tests/test_citizen_profiles.py` cover demographics, birthday
boundaries, the view, repeatable upgrades, outage denials and client override attempts.

### Synthetic demo scenarios and manual verification

These scenarios assume freshly seeded, unedited demo data. Do not reset valuable
local records merely to run the demo. If you intentionally want disposable fresh
data, follow the documented reset procedure first; it also clears MFA and audits.

| Account | DEMO-ONLY password | Elector | Sample-election decision |
| --- | --- | --- | --- |
| `demo-voter1` | `DEMO-ONLY-voter1` | `DEMO-ELECTOR-001` | Active/enrolled, eligible |
| `demo-voter2` | `DEMO-ONLY-voter2` | `DEMO-ELECTOR-002` | Active/enrolled, explicitly ineligible |
| `demo-voter3` | `DEMO-ONLY-voter3` | No mapping | Denied: no registry record |
| `demo-admin` | `DEMO-ONLY-admin` | No voter mapping | Existing admin workflow with SEC03 MFA |

`DEMO-ELECTOR-003` is an inactive synthetic elector with a positive sample-election
flag, deliberately not mapped to a demo account. Service tests link it temporarily
to demonstrate that inactivity independently denies access despite that flag.
No real names, addresses, dates of birth or electoral identifiers are used.

1. Run `docker compose up --build` and open <http://localhost:5056>, or use the
   documented local initialization/seeding commands and <http://127.0.0.1:5000>.
2. Log in as `demo-voter1`; select **Demo: Student Representative**. Candidate
   details and vote controls are available. Submit a vote and verify confirmation.
   If this account already voted, the ordinary repeat-submission message applies.
3. Log out and log in as `demo-voter2`. Selecting the same election returns a
   denial page saying the account is not eligible, without ballot controls.
4. Repeat with `demo-voter3`; the denial explains that no elector record is linked.
5. Register a new fake voter using `DEMO-ELECTOR-005` and
   `DEMO-ONLY-card-005` (if still unclaimed). Log in; ballot access is denied until
   an admin approves this account for that election.
6. Inspect `voter_registry_link` in the application DB, and `synthetic_elector` /
   `election_eligibility` in the registry DB. Under Docker, both files are under
   `instance/docker/`; refresh your SQLite viewer after changes. The relevant
   election ID can be read from the application `election` table or URL.

To demonstrate the new screens on fresh data:

1. Log in as `demo-voter3`, choose **My voter card and eligibility**, and link
   `DEMO-ELECTOR-004` with `DEMO-ONLY-card-004`. The ballot remains denied.
2. Log in as `demo-admin` and finish MFA. Choose **Manage voters → Review voter**
   for `demo-voter3`; approve the sample election. That voter can now access it.
   Revoke the approval and check that a direct ballot GET/POST is denied again.
3. Review `demo-voter2` and approve the sample election to demonstrate changing an
   already linked, ineligible voter to eligible. Other elections remain denied.
4. Review the newly registered account from step 5 above and approve its sample
   election. Log in as that voter and cast a vote.
5. To demonstrate admin-assisted linking instead of self-linking, use an unlinked
   voter and an unclaimed card. The admin must enter both card fields too.

Use different unclaimed synthetic records if the demo cards are already linked;
one card cannot belong to multiple accounts. Creating arbitrary new citizens,
changing active/enrolled flags, and replacing links are not exposed in these
screens. The seeded mappings and public codes simulate the coursework workflow,
not real identity proofing.

### Acceptance-criteria traceability

| AC | Implemented behavior | Automated evidence |
| --- | --- | --- |
| AC1 | Authenticated eligible voter can view a ballot and cast a vote | `tests/test_eligibility_routes.py::test_eligible_voter_can_view_and_submit_ballot` |
| AC2 | Existing authentication rejects incorrect credentials | `tests/test_eligibility_security.py::test_invalid_credentials_cannot_reach_eligibility_protected_ballot`; existing `tests/test_auth.py` |
| AC3 | Ineligible account cannot view or submit a ballot | `tests/test_eligibility_routes.py::test_denied_voter_never_receives_ballot_or_records_vote`; `test_vote_service_rejects_ineligible_user_without_route` |
| AC4 | Server consults the synthetic authority for the specific election | `tests/test_eligibility_security.py::test_other_election_requires_its_own_authoritative_grant`; `test_voter_can_be_ineligible_for_sample_but_eligible_for_another_election` |
| AC5 | Client-controlled eligibility/reference claims cannot grant access | `tests/test_eligibility_security.py::test_client_eligibility_claims_cannot_grant_ballot_access`; `test_registration_cannot_self_assign_registry_authority` |
| AC6 | Missing mapping or missing elector denies access | `tests/test_eligibility_routes.py::test_denied_voter_never_receives_ballot_or_records_vote`; `tests/test_eligibility_security.py::test_invalid_registry_state_blocks_direct_ballot_requests` |
| AC7 | Direct GET/POST requests still undergo authentication and eligibility checks | GET/POST cases in `tests/test_eligibility_security.py`; `tests/test_eligibility_routes.py::test_unauthenticated_ballot_access_keeps_login_redirect` |
| AC8 | Unrelated admin, authentication, MFA, audit, tally and baseline behavior remains tested | Full `tests/` suite; authorised legacy vote scenarios use the isolated `grant_eligibility` fixture |

Additional tests in `tests/test_registry.py` cover separate storage, actual election
IDs, repeatable seeds and resets. `tests/test_eligibility_service.py` covers mapping,
active/enrolled states, current authority reads, missing decisions and failures.
`tests/test_eligibility_security.py::test_submission_rechecks_authority_after_route_check`
verifies the submission-time recheck after a route-level grant.

### Verification commands and performance

```bash
python -m pytest tests/ -q
python -m pytest tests/test_eligibility_service.py::test_eligible_account_receives_positive_decision -q -s
docker compose build web
docker compose run --rm web python -m pytest tests/ -q
```

CI automatically discovers these tests through its existing full-suite command.
The service timing test prints an observation without a fragile pass/fail timing
threshold. One observed local lookup was approximately 0.001 seconds; this is
consistent with the approximately 3-second design target, not a performance SLA.
There are no artificial delays. The current dependency combination emits a
SQLAlchemy reserved-`metadata` warning when binding registry models; this is
reported rather than suppressed and did not fail the verification suite.

### Limitations and security boundaries

- Synthetic registry only; no real AEC connection, myID integration, external
  identity proofing, or production electoral-roll claim.
- Logical separation uses two SQLite files in one Flask process, not an
  independently secured external authority. Trusted server/file access can
  modify the demo data; the registry is not encrypted or tamper-evident by SEC-01.
- SQLite cannot enforce foreign keys across database files. Account references
  and election IDs are resolved/checked in application code. There is no
  cross-database atomic provisioning or locking across the entire check/save
  interval; submission-time revalidation is not a concurrency guarantee.
- New self-registered voters must verify an unclaimed synthetic card, then await
  an admin's per-election approval. The public demo codes are not suitable for
  real identity proofing or real accounts; no personal data is collected.
- SEC-01 does not claim completion of SEC-02–SEC-20. Integrated foundations
  features include SEC03 voter/admin MFA, SEC12 auditing, SEC13 status-change
  dual approval and SEC17 publishing. Ballot secrecy, encryption, cryptographic
  integrity, result signing, receipt and production availability/backup
  architecture remain outside this integration.
- Ballots still link users to choices. Password hashing and normal framework
  defaults remain enabled. This is a local coursework prototype.

## FEA-005 Forgot Password

Issue #46. A user who has forgotten their password can reset it from the login
page with **Forgot password?**. There is no email in this prototype, so the user
proves who they are with the current 6-digit code from the authenticator app
they set up for SEC03.

### How it works

1. The user enters their username, the current authenticator code, a new
   password and the confirmation.
2. The new password is checked first (must match and pass the password policy),
   so a typo does not use up the code.
3. The username and code are checked. The code must be valid and not already
   used (SEC03 replay protection).
4. On success the password is changed, every existing session of the account is
   logged out (SEC-05), `auth.password_reset` is written to the audit log
   (SEC12), and the user logs in again with the new password and MFA.

Security details:
- Every identity failure (unknown username, no authenticator set up, wrong,
  expired or used code) shows the same message, so the page does not reveal
  which usernames exist. The real reason is only stored in the audit log.
- After 5 failed attempts for a username within 10 minutes, resets for that
  username are refused for the rest of the window, so codes cannot be guessed.
  SEC14 raises a `password_reset_failures` alert.
- The form uses the existing CSRF token protection. Logged-in users are sent to
  the normal **Update password** page instead.

### Demo

1. Log in once as `demo-voter1` so the authenticator app is set up, then log out.
2. Click **Forgot password?**, enter `demo-voter1`, the current code and a new
   password that meets the policy.
3. Log in with the new password and the next authenticator code.

### Known limitations

- The reset relies only on the authenticator app. Someone with the user's
  unlocked phone and username could reset the password.
- Accounts that never set up MFA, or users who lost their phone, cannot reset
  themselves. An admin can use `mfa-reset`; an admin-issued reset code could be
  added later.
- Repeated failures block resets for that username for 10 minutes, which an
  attacker could use to delay a genuine reset (login itself is not affected).

## SEC14 Security Monitoring and Anomaly Alerting

Issue #21. Every new SEC12 audit log entry is checked against a few simple
rules in `evp/services/monitoring.py`. When a rule matches, a security alert is
saved and shown to administrators.

### Rules

All rules look at the last 10 minutes of the audit log.

| Rule | Raised when | Severity |
| --- | --- | --- |
| `failed_logins_user` | 5 failed logins for the same username | medium |
| `failed_logins_ip` | 10 failed logins from the same IP address, any usernames | high |
| `mfa_failures` | 3 wrong MFA codes for one account (the password was correct) | high |
| `access_denied` | 5 blocked requests by one account to pages outside its role | medium |
| `self_approval` | An admin tries to approve their own SEC13 request | high |
| `password_reset_failures` | 5 failed FEA-005 password resets for the same username | high |

The same rule does not raise another alert for the same username or IP address
within the 10 minutes, so one attack does not flood the page. A single wrong
password or MFA code is normal and does not raise anything.

### Reviewing alerts

Admins open **Security alerts** from the dashboard (a red badge shows how many
are open). Each alert shows the time, severity, rule and a short message.
**Acknowledge** records which admin reviewed it and when, and writes
`alert.acknowledge` to the audit log. Voters cannot see or acknowledge alerts.

### Demo

1. Log out, then try to log in as `demo-voter2` with a wrong password 5 times.
2. Log in as `demo-admin`. The dashboard shows **Security alerts 1**.
3. Open it to see the `failed_logins_user` alert, then click **Acknowledge**.

### Known limitations

- Alerts are only shown in the app; there are no emails or other notifications.
- Thresholds are fixed in code (`monitoring.py`) rather than configurable.
- Rules run when an event is logged, so they only see what the audit log records.
- Monitoring raises alerts but does not block anyone. Account lockout and rate
  limiting are separate requirements.

## SEC13 Dual Authorisation for Sensitive Election Changes

Issue #20. Changing an election's status (open, close or back to draft) needs two
different administrators.

### How it works

1. Admin A chooses a new status and clicks **Request status change**. Nothing
   changes yet; the election page shows the pending request.
2. Admin B opens **Approvals** from the dashboard and clicks **Approve** or
   **Reject**. Only on approval does the status change.
3. Admin A cannot approve their own request (no button, and a direct request is
   refused). They can only cancel it.

Rules:
- Only one pending request per election. A decided request cannot be reused.
- The approval re-checks the election (same status as when requested, and at
  least one candidate before opening).
- The `approval_request` table has a check constraint
  `decided_by IS NULL OR decided_by != requested_by`, so the database also refuses
  self-approval if the application code is bypassed.
- Audit log entries (SEC12): `approval.request`, `approval.reject`,
  `approval.cancel`, a denied `approval.approve` for self-approval attempts, and
  `election.status_change` with `requested_by` and `approved_by`.

### Second administrator for the demo

```bash
python -m flask --app evp create-admin demo-admin2
docker compose run --rm web python -m flask --app evp create-admin demo-admin2
```

The command asks for a password twice and enforces the same 15–128 character
password policy and common-password checks as registration. The new admin
sets up MFA at first login like any admin. Use a second browser or a private
window so both admins can be logged in at the same time.

### Known limitations

- Only election status changes need two admins. Other admin actions (creating
  elections and candidates) still need one.
- Requests do not expire; a pending request stays until it is approved,
  rejected or cancelled.
- There are no notifications; the second admin has to check the Approvals page.

## SEC03 Multi-Factor Authentication for Voters and Administrators

Issue #10. Every user (administrators and voters) must enter a 6-digit code from
an authenticator app (Google Authenticator, Microsoft Authenticator or similar)
after their password. The first version (PR #30) covered administrators only;
the scope was then extended to voter accounts.

### Login flow

1. The user enters a correct username and password. They are **not** logged in
   yet; the session only remembers that the password step passed.
2. First time: `/mfa/setup` shows a QR code (and the key for manual entry). The
   user scans it and enters a code to confirm the app works. Newly registered
   voters do this at their first login.
3. Later logins: `/mfa` asks for the current code.
4. A valid code starts a new session marked as MFA verified and opens the admin
   or voter dashboard. Admin and voter pages also check this flag, so a session
   without it is sent back to the login page.

### Rules

- Codes use TOTP (RFC 6238) through the `pyotp` library: 6 digits, 30 seconds.
- One 30-second step either side is accepted for small clock differences.
- A code that was already accepted cannot be used again (replay protection).
- 5 wrong codes, or 5 minutes without a code, cancel the login and the password
  must be entered again.
- MFA applies to every role in `MFA_REQUIRED_ROLES` in `evp/services/mfa.py`
  (`admin` and `voter`).
- The shared `login` test fixture completes MFA for any account, so tests that
  log in as a voter or admin keep working.
- Audit log entries (SEC12): `auth.password`, `auth.mfa_enrol`, `auth.mfa`
  failures, `auth.login` with `mfa=True`, and `mfa.reset`. Secrets and codes are
  never logged.

### Demo and reset

Install the new dependencies first (`docker compose up --build`, or
`python -m pip install -r requirements-dev.txt`). Log in as `demo-admin` or a
demo voter, scan the QR code with a phone, and enter the code. Each account gets
its own entry in the authenticator app.

To remove a user's authenticator (lost phone, or to show the setup again):

```bash
python -m flask --app evp mfa-reset demo-admin
docker compose run --rm web python -m flask --app evp mfa-reset demo-admin
```

### Known limitations

- The TOTP secret is stored in the database without encryption (encryption at
  rest is SEC11).
- The first setup trusts whoever passes the password step. In production the
  setup link would be sent separately to the verified account holder.
- There are no backup codes; a lost phone needs `mfa-reset`.
- The wrong-code counter lives in the signed session cookie, so restarting the
  login resets it. Account lockout is a separate requirement.

## SEC12 Tamper-Evident Audit Logging

Issue #19. Privileged and security-relevant actions create audit entries that
record who did what, when, and whether it worked. Changing or deleting a stored
entry can be detected.

### What is logged

| Action | When |
| --- | --- |
| `auth.login` | Every login attempt. Failures store the username tried, never the password. |
| `auth.password_change` | Successful password replacement, without old/new passwords or hashes |
| `auth.logout`, `auth.register` | Logout and new voter accounts |
| `access.denied` | A user opens or posts to a page outside their role |
| `election.create`, `candidate.create` | Admin creates an election or candidate |
| `election.status_change` | Admin changes status (from and to), including rejected changes |
| `election.results_view` | Admin views results |
| `audit.view` | Admin opens the audit log page |

Each entry stores the actor (ID, username, role), action, UTC timestamp, outcome
(`success`, `failure` or `denied`), target, small details and source IP.

Votes are deliberately not logged. A "voter X voted at 10:42" entry could be
matched against ballot records stored at the same time, which would break ballot
secrecy. The audit service also refuses detail fields such as `candidate_id`,
`vote`, `preferences`, `password` or `totp`.

### How tampering is detected

- Every entry has `entry_hash = HMAC-SHA256(key, entry fields + previous entry hash)`.
  Editing any entry changes its hash and breaks the link to the next one.
- The HMAC key is not stored in the database, so someone who edits the database
  cannot recalculate valid hashes. A plain SHA-256 chain would not stop this.
- Sequence numbers must be continuous, so deleting an entry leaves a visible gap.
- `AuditChainHead` stores the newest sequence and hash with its own MAC, so
  deleting the newest entries is also detected.
- SQLite triggers reject `UPDATE` and `DELETE` on `audit_log`. The hash chain is
  the second layer if someone with file access removes the triggers.
- Each audit entry is committed in the same transaction as the admin change it
  describes, so one is never saved without the other.
- Appends lock the chain head row first, so concurrent requests cannot split the chain.

### Configuration

`AUDIT_HMAC_KEY` in `.env` sets a separate signing key (generate it like
`SECRET_KEY`). If it is empty, a key is derived from `SECRET_KEY`. Do not change
the key after entries exist, or those entries will fail verification.

### Checking the log

- Web: log in as an admin and open **Audit log** on the dashboard (`/admin/audit`).
  The whole chain is checked each time the page loads.
- Command line (exit code 1 if tampering is found):

  ```bash
  python -m flask --app evp audit-verify
  docker compose run --rm web python -m flask --app evp audit-verify
  ```

### Demonstrating tamper detection

1. Log in a few times (including one wrong password) and change an election status.
2. Open **Audit log** and see **Chain verified**.
3. Open the database (`instance/evp.sqlite` for local Python, or
   `instance/docker/evp.sqlite` for Docker) in a SQLite viewer and run, as an
   attacker with file access would:

   ```sql
   DROP TRIGGER audit_log_no_update;
   UPDATE audit_log SET outcome = 'success' WHERE outcome = 'failure';
   ```

4. Reload **Audit log**. It shows **Integrity check failed** and names the changed
   entry. Deleting a row (after `DROP TRIGGER audit_log_no_delete;`) is reported
   as missing entries.

This modifies demo data permanently. Reset the demo database afterwards
(see the reset steps above).

### Known limitations

- Someone who has both database access and the HMAC key can forge entries. In
  production the key would be kept in a secrets manager or HSM, separate from
  the database.
- Restoring an older copy of the whole database (entries and head together)
  produces a valid shorter chain. Copying the head hash to external
  write-once storage would detect this.
- `init-db --reset` drops the audit tables along with all other demo data.
- `source_ip` uses the direct client address; behind a reverse proxy the proxy
  would need to be trusted explicitly.

## KNOWN BASELINE LIMITATIONS

- Authentication is deliberately basic and uses local demo accounts.
- SEC07 removes identity from new-schema ballots; server observation, backups and
  transaction timing can still correlate voter activity. Legacy stores require the explicit offline upgrade.
- SEC-01 uses a synthetic registry; other unselected security controls remain deferred.
- The application is for local development/demonstration only.
- It must not be treated as a production voting system.
- SEC08 authenticates reviewed submissions and verifies stored ballots before
  tallying. SEC07 compares election-level participation and ballot counts to detect
  missing pairs; coordinated removal of participation and ballot data, or whole-DB
  rollback, remains outside this protection.

- SEC-02 prevents duplicate accepted ballots using SQLite writer serialization
  and database uniqueness; SQLite still permits only one writer at a time.
- CSRF protection covers SEC-01 registration, card-linking, review and password
  forms; other baseline state-changing forms still need broader CSRF coverage.
- Election status and candidate management are deliberately permissive.
- SEC07 initialization rejects legacy ballot schemas; an explicit preservation
  migration supports signed v2 ballots only. There is no general-purpose migration framework.

Intentionally deferred controls include
lockout, session controls beyond the SEC-05 inactivity lifecycle
(such as an absolute session lifetime and session-management UI), RBAC redesign,
application-wide CSRF protection,
security headers, ballot secrecy/anonymity,
encrypted ballots or storage, vote signatures, cryptographic integrity,
broader SEC-09 anti-replay mechanisms and secure token architecture, and
other SEC-XX requirements. Normal Flask/Jinja defaults remain in place,
including template escaping; they have not been deliberately disabled.

## SEC08 reviewed ballot acceptance — issue #15

### Integration with foundations

SEC08 is combined with SEC01 eligibility/password controls, voter/admin MFA,
SEC13 election status approvals and SEC17 explicit publication. These controls
are cumulative: a signed review is never proof of current eligibility.

- Ballot GET/POST and `/confirm` require current SEC01 eligibility. The shared
  preparation/acceptance service checks it again, including citizenship, age,
  active/enrolled status and approval for the linked card and selected election.
  Revocation after review rejects confirmation without consuming the review or
  saving ballot/evidence rows. Direct service calls cannot bypass the check.
- SEC17 publication verifies current stored ballots before setting release state.
  Both admin results and already-published voter results verify again on access;
  altered or unsigned records return an error without totals or candidate counts.
  Restoring a release flag alone cannot bypass verification. Reopening still
  requires SEC13 approval and revokes publication.
- Keep `BALLOT_INTEGRITY_KEY` separate from session/audit secrets. Add a newly
  generated 64-character lowercase hex key to your local `.env` if absent; never
  replace a working key casually because existing evidence depends on it. Compose
  passes the key into the existing web service. Do not commit `.env`.
- Tests isolate both SQLite binds and configure an explicit TEST-ONLY integrity
  key. Use `tests.ballot_helpers.post_ballot()` for successful HTTP voting flows
  and its `cast_vote()` helper for legitimate reviewed service flows. Helpers
  do not grant eligibility: use `grant_eligibility` only for authorized scenarios.
  Keep raw POSTs for malformed/tampered review and confirmation tests.
- `init-db` creates the additional review/evidence tables. It does not migrate
  old election columns or manufacture evidence for historical unsigned ballots.
  Back up both stores; create a new election to test verified ballots. Reset only
  intentionally disposable data using the existing documented reset command.

Integration regression coverage is in `tests/test_sec08_foundation_integration.py`.


SEC08 now covers preparation and final acceptance. The UI requires **Review ballot**
then **Confirm vote**. Preparing a review creates no accepted Vote. Its authenticated
payload is rendered in rank order, bound to the voter, session, election and current
candidate IDs, names, descriptions, display orders and election membership. A new review replaces the older server-side review for that
voter/election, even if an old signed cookie is replayed. Confirmation accepts only
the payload and tag, revalidates them and checks current eligibility/candidate state.

Confirmation atomically consumes the current nonce and writes Vote, ordered
VotePreference rows, minimal v3 BallotIntegrity evidence and separate participation.
Participation enforces voter/election uniqueness; completed reviews are deleted.
Stored evidence contains no voter identity or submission nonce digest. An unsigned direct `cast_vote` call is rejected. Errors
roll back every accepted row and consumption together; a valid unexpired review can
be retried after a failed storage transaction. SQLite write locking serializes these
operations with other app writes, including election closure and candidate additions.
Existing SQLite foreign-key enforcement is unchanged; this increment relies on
explicit service checks and enforced unique constraints, not foreign keys alone.

The SEC08 tally gate now reconstructs and verifies every ballot from current
Vote, VotePreference and BallotIntegrity rows before computing any totals or rounds.
The first-choice table is derived from that same verified collection; there is no
independent raw-count query. A SQLite write transaction keeps verification, counting
and any saved-draw creation coherent with concurrent application writes. ORM state
is refreshed on every count, so an earlier successful verification cannot certify
later-modified rows. Missing evidence, unsigned ballots, altered records or metadata,
candidate text/display-order changes, and moved/orphaned ballot/evidence records
block the entire election result.

The application returns HTTP 409 with no counts, rounds, winner or draw on integrity
failure, and records a sanitized `integrity.tally_blocked` event without voter/ballot
identity, source IP, rankings, payloads or tags. Missing/malformed key configuration
or database/event-write failures produce a generic 503, never partial results.
Success and failure result pages use `Cache-Control: no-store`. Operational recovery
means investigating/restoring known-good data and keys, not re-signing suspect data.

These controls cover the AC1–AC4 flow for the documented server-issued payload and
per-record tampering threat model. They do not implement ballot secrecy, voter
signatures, encryption or end-to-end verifiable voting. Complete deletion of a Vote
and its evidence together, whole-database rollback, and tampering with a valid saved
draw or election-level metadata (such as the election title) are not authenticated by the
per-ballot MAC. Do not claim election completeness or universal tally integrity.

### Setup and existing data

Set an independent `BALLOT_INTEGRITY_KEY` as 64 lowercase hex characters (32 random
bytes), with `BALLOT_INTEGRITY_KEY_ID` defaulting to `v1`. Generate locally and place
only the output in the untracked `.env`:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Never reuse Flask or audit secrets. Compose already passes the ballot settings at
runtime; keys are not stored in SQLite or copied into the image. Missing/invalid
key configuration returns an operational 503 for review/confirmation, never an
accepted ballot. Up to eight retired verification keys may be configured through
`BALLOT_INTEGRITY_VERIFICATION_KEYS`, a JSON object mapping IDs to old hex keys.
Retain old verification keys through rotation; back them up separately from SQLite.

Stop the app, back up the database, and initialize the two new additive tables:

```bash
python -m flask --app evp init-db
```

This creates `ballot_review` and `ballot_integrity`; no ALTER/reset or automatic
re-signing is performed. Docker startup initializes them after rebuilding with
`docker compose up --build`. Elections with existing unsigned ballots are preserved, but results are blocked
and they cannot accept new protected ballots.
Create a new election to demonstrate SEC08 submissions; do not certify old ballots
by signing them retrospectively. Pending reviews are not votes and contain only
nonce/payload digests, session binding, expiry and consumption state, not rankings.

### Failure responses and bounds

- Invalid/missing/modified/stale review: HTTP 400, generic explanation and a sanitized
  `integrity.submission_rejected` audit event. No voter identity, source IP, ballot
  choices, payload, tag or nonce is included in that event. Invalid unsigned ranking
  input at preparation still displays the ordinary validation message.
- SEC01 eligibility denial: HTTP 403; unavailable registry: HTTP 503. Both review
  and confirmation remain blocked, including correctly signed submissions.
- Closed election, already accepted ballot or acceptance constraint conflict: HTTP
  409 with no new accepted ballot.
- Missing key or storage failure: HTTP 503 with no raw database error or false success.
- Voter POST bodies are limited to 256 KiB before form parsing. The authentication
  service additionally bounds canonical payloads to 64 KiB and 1,000 candidates.
- Reviews expire at five minutes; up to 30 seconds of future clock skew is allowed.
  Ranked choices are read from the verified payload, and review pages use no-store.

The authentication primitives retain strict canonical JSON, purpose-separated
HMAC-SHA256 subkeys for submission/storage, constant-time tag comparison and strict
schema/version/key checks. Context comes from server state, not unsigned form values.
A valid MAC proves application issuance, not human voter intent; a compromised
browser before review, stolen session or compromised application key remains outside
this guarantee. This feature does not replace general CSRF protection or HTTPS.

Tests cover review/confirmation, valid-shape tampering, superseded reviews/old
cookies, context changes, expiry, direct-call bypass, failed commits, evidence
creation and concurrent confirmation. Tally tests mutate database rows using SQL,
including structurally valid preference swaps, identities, evidence metadata/tags,
missing records, moved ballots, unsigned insertion, cached-ORM rereads and blocked
draw creation. Missing keys, rotation and failure-event write errors are covered. Existing regression helpers now
perform both review and confirmation rather than bypassing the new gate.

### SEC08 acceptance evidence and manual verification

Run automated security checks without changing the local/Docker database:

```bash
python -m pytest -q tests/test_ballot_integrity.py tests/test_ballot_submission.py tests/test_ballot_tally_integrity.py
python -m pytest -q
node --test tests/frontend/voting.test.cjs
```

| Criterion | Executable evidence |
| --- | --- |
| AC1: valid unmodified ballot verifies | Authentication roundtrip, review/confirm persistence, valid verified totals and restart tests |
| AC2: modified ballot fails | Every signed-field mutation, valid-ranking swap, direct SQL preference/evidence changes, stale review/context tests |
| AC3: failed ballot is not accepted/counted | No accepted rows on failure, atomic rollback/nonce retry, replay/concurrent confirmation, whole-tally blocking and no draw creation |
| AC4: appropriate response/event | Generic 400/409/413/503 responses, sanitized SEC12 events, event-write failure and outage tests |

For a browser demonstration, use a disposable database/application instance with
the normal demo setup, not the database containing work you need to preserve.
Use a new election with at least two candidates. Never tamper with a real account's
ballot or a database shared with another maintainer.

1. Log in, rank every candidate, and select **Review ballot**. Verify no Vote row
   has been created. Confirm without changing anything: one Vote, its preferences
   and one BallotIntegrity record should appear, and admin results should verify.
2. With another demo voter, prepare a review. In browser developer tools, change
   the signed payload's ranking while leaving its tag unchanged:

   ```javascript
   const input = document.querySelector('#ballot-confirmation input[name="payload"]');
   const data = JSON.parse(input.value);
   [data.ranking[0], data.ranking[1]] = [data.ranking[1], data.ranking[0]];
   input.value = JSON.stringify(data);
   document.querySelector('#ballot-confirmation').requestSubmit();
   ```

   Expect HTTP 400 and no new accepted Vote/Preference/Integrity records. The swap
   remains a structurally valid full ranking: rejection proves more than rank
   validation. Start a fresh review to continue normally.
3. Confirm a valid review and resend the same confirmation request: expect HTTP
   409 and one accepted ballot only. Prepare two valid reviews before confirming;
   the older review must fail, even if its old signed cookie is restored.
4. On the disposable database only, change one existing evidence tag in the SQLite
   viewer, replacing `DEMO_VOTE_ID` with the accepted test Vote ID:

   ```sql
   UPDATE ballot_integrity
   SET tag = (CASE WHEN substr(tag, 1, 1) = '0' THEN '1' ELSE '0' END) || substr(tag, 2)
   WHERE vote_id = DEMO_VOTE_ID;
   ```

   Open admin results. Expect HTTP 409 with no first-choice counts, total, rounds,
   winner or draw. It must not silently drop the modified ballot and tally others.
5. Check the audit page/`audit-verify`: failures have the appropriate integrity
   event, an election target and an allowlisted reason. The event has no voter
   identity, source IP, choices, token, nonce or MAC. Existing login/MFA events
   continue their normal actor/IP behaviour.
6. Restore the known-good disposable backup and unchanged verification keys, or
   discard that disposable database. Do not "repair" tampering by re-signing it.

Additional edge checks cover exact 65,535/65,536/65,537-byte parsing boundaries,
UTF-8 byte length versus character count, 1,000/1,001 candidates, duplicate fields,
malformed server review state, concurrent distinct reviews, configuration/key
rotation, and database/event failures without exposing payloads or driver errors.
These tests validate the scoped threat model; they do not establish protection
against a compromised browser before review, stolen session, compromised server
key, whole-election deletion/rollback, or altered saved-draw priorities.


### SEC08 version 2 — authenticated candidate meaning

Version 2 binds each candidate's exact ID, election ID, name, description and
integer display order into the authenticated candidate-set digest. The snapshot
is canonically sorted by candidate ID, so query/input ordering is irrelevant;
changing a display-order value, candidate label or description changes the digest.
The candidate metadata is hashed rather than embedded in ballot envelopes. Hashing
streams canonical JSON, so long descriptions and 1,000 candidates do not consume
the envelope's 64-KiB allowance. Ranking order remains authenticated separately.

Preparation and confirmation query fresh candidate metadata under the acceptance
lock; tally verification reconstructs the same snapshot from fresh rows. Review
names come from the exact prepared snapshot, and result labels are copied while
the verified snapshot lock is held. Rendering does not reload changed labels after
the commit. Changes after preparation reject the confirmation; changes after
acceptance block all results without publishing altered candidate names or counts.

This is an authenticated format change from version 1 to version 2, not a key-ID
change: `BALLOT_INTEGRITY_KEY_ID=v1` can remain unchanged. No new tables or key
rotation are required. **Version-1 pending reviews must be prepared again. Existing
version-1 accepted ballots are preserved but cannot produce verified results or
share an election with new version-2 submissions. Create a new election for the
new format.** Do not change their version column or re-sign them from current
metadata: version 1 never authenticated those original labels, so their historical
meaning cannot be certified retrospectively. No automatic reset, data deletion or
historical re-signing is performed.

Additional regression checks are in `tests/test_candidate_metadata_integrity.py`:
SQL name swaps, descriptions, display order and membership changes; corrupted
snapshot fields; large Unicode metadata; genuine old-format signatures; and label
changes between verification commit and template rendering. Foreign-key policy,
request throttling, recovery workflows and saved-draw authentication remain
separately scoped as described in the issue dependency assessment.

### SEC08 blocking further voting after an integrity failure

Preparation and confirmation now verify the election's existing accepted ballots
under the same SQLite write lock before issuing a fresh review or accepting a vote.
If candidate metadata changes or existing evidence fails verification, both paths
return HTTP 409 with an election-unavailable message. A fresh signed review cannot
be used to accept changed metadata alongside older ballots that no longer verify.
No new accepted ballot or replacement review is saved, and a pending confirmation
is not consumed. A sanitized `integrity.submission_rejected` event records only the
election and `election_integrity_failed` reason, with no actor/IP or ballot data.

The election status is not automatically changed. Voting/results remain blocked
while integrity verification fails. Recovery requires independently known-good
metadata/data and the original verification keys, or a new election; do not re-sign
tampered evidence. Existing unconsumed reviews can only be retried if the restored
snapshot matches and the review is still unexpired. Recovery workflows remain SEC20.

Before the first accepted ballot, there is no historical accepted snapshot to
compare against. A fresh review authenticates the candidate metadata currently
held by the server; it cannot prove that metadata was trustworthy before issuance.
This is the documented server-issued authenticity boundary. The new check performs
full existing-ballot verification on review/acceptance; load-resilience/throttling
remains separately scoped to SEC19.

### Voter pages after submission

After voting, the election page shows a read-only recorded-vote message and verified
candidate information. It does not show empty ranking dropdowns or reveal stored
preferences. Both that page and the confirmation page verify current stored ballot
integrity before showing success. If verification fails, HTTP 409 shows a warning,
withholds candidate labels/descriptions and hides the confirmation link. Missing
keys/database failures return a generic 503; no result is implied. These pages use
`Cache-Control: no-store`, and displayed informational fields are copied from the
verified snapshot before releasing its lock. Verification reads create no vote,
receipt token or successful-voting audit event. This is a UI/integrity correction,
not the SEC18 voter-receipt feature.


## SEC17: Controlled Result Release

### Summary of Implementation
Enforces strict server-side access control preventing premature exposure of election tallies. Election results remain confidential and inaccessible across all public/voter-facing endpoints while the election is in `draft` or `open` status, or in `closed` status prior to explicit authorized publication.

### Key Changes
- **Data Model (`evp/models.py`):** Added `results_released` (Boolean), `results_released_at` (DateTime), and `results_released_by` (ForeignKey to User) to track publication state independently of the election lifecycle.
- **Service Layer (`evp/services/voting.py`):** Implemented `are_results_public()` and `release_election_results()` enforcing role checks, election state preconditions, and idempotent release behavior.
- **Admin Workflow (`evp/admin/routes.py`, admin templates):**
  - Added `POST /admin/elections/<id>/release` route protected by `@role_required("admin")` and integrated with `SEC12` audit logging.
  - Added dedicated **Publish Results** actions on both the election management dashboard and the internal tally inspection page.
  - Reopening a closed election automatically revokes previous public release flags to prevent state inconsistency.
- **Voter Gatekeeper (`evp/voter/routes.py`, voter templates):**
  - Enforced route-level redirect and warning if unreleased results are directly requested (`GET /voter/elections/<id>/results`).
  - Added a "Completed elections" section to `voter/dashboard.html` that exposes results only once published.
- **Automated Verification (`tests/test_results_release.py`):**
  - Unit tests covering AC1 (blocking unreleased view), AC3 (authorized admin publication), and AC4 (unauthorized voter rejection).

## SEC10: Transport policy (increment 1)

The reusable `evp/security/transport.py` module provides transport admission policy.
`SEC10_TRANSPORT_MODE=development` is the default and preserves existing local HTTP
workflows. `secured` requires `SEC10_HTTPS_ORIGIN` to be a fixed HTTPS origin, such
as `https://evp.test:5443`, and rejects invalid configuration or debug mode.

In secured mode, plaintext GET/HEAD requests redirect to the configured HTTPS
root, discarding the original path/query. Other plaintext methods return 403.
Invalid hosts return 400. These responses occur before Flask opens sessions or
runs authentication, CSRF or database handlers, and do not refresh session cookies.
HTTPS requests must match the configured host and port; existing application
permissions still apply. Forwarded headers alone never establish HTTPS authority.

Secured mode enforces Secure and HttpOnly session cookies while preserving other
cookie defaults. Admitted HTTPS responses receive HSTS with
`SEC10_HSTS_MAX_AGE=300` by default (configurable from 1 to 31536000 seconds), without
includeSubDomains or preload. Use a dedicated test hostname: browsers apply HSTS
to a hostname across ports. Runtime debug/cookie downgrades return 503.

This increment does not create a TLS listener or provision certificates. Keep
local `.env` in development mode until the TLS server and gateway increments are
installed. The secured deployment must supply the actual encrypted socket scheme
and disable forwarded-header scheme rewriting; do not add an unrestricted
ProxyFix. Browser-to-gateway and gateway-to-application TLS remain deployment work.
No database migration is needed.

### Staging and production configuration

Both staging and production should use `secured` mode after the TLS server,
certificates and gateway are configured. Replace these example origins with the
actual hostname for each environment.

Staging:

```dotenv
SEC10_TRANSPORT_MODE=secured
SEC10_HTTPS_ORIGIN=https://staging.example.com
SEC10_HSTS_MAX_AGE=300
```

Production:

```dotenv
SEC10_TRANSPORT_MODE=secured
SEC10_HTTPS_ORIGIN=https://vote.example.com
SEC10_HSTS_MAX_AGE=300
```

Use separate configuration, certificates, secrets and databases for each
environment. Increase the production HSTS duration after validating HTTPS
deployment. Local development can continue using `development` mode.

These settings enforce transport policy; they do not encrypt connections by
themselves. Both browser-to-gateway and gateway-to-application traffic require
TLS before enabling secured mode in staging or production. Completing these
deployment steps does not by itself make this prototype production ready.

Run policy checks with `python -m pytest -q tests/test_transport.py`. These use
synthetic WSGI schemes to check admission behavior; they do not demonstrate a real
TLS handshake. SEC10 acceptance requires the subsequent TLS deployment and live
certificate/connection checks.

### SEC10 increment 2: certificates and TLS application listener

Install the updated dependencies (`python -m pip install -r requirements-dev.txt`)
with OpenSSL 3.x available on PATH. The explicit TLS launcher uses Gunicorn
26.2.0 and supports Unix platforms (including Linux/macOS); use Docker on Windows.
The normal Flask/Compose development launch is unchanged. The Docker development
image includes the OpenSSL CLI and certificate script for running these tests.

Generate disposable local certificates from the project root:

```bash
python scripts/generate_tls_certs.py
```

This exclusively creates `local-certs/` with owner-only directories/files, a
365-day test CA and separate 30-day server certificates: `gateway/tls.crt` and
`gateway/tls.key` for `evp.test`, and `app/tls.crt` and `app/tls.key` for `app`.
The public trust anchor is `ca/ca.crt`; `ca/ca.key` is the CA signing secret.
Existing destinations are never overwritten. A failed generation can leave an
incomplete directory; inspect it and explicitly choose a new destination to retry.
Git and Docker context exclusions cover the default certificate directory.
Do not put generated material elsewhere in the source tree or copy it into images.

No system/browser trust is installed. Keep the CA signing key offline and out of
all containers; mount only each service's own leaf key/certificate and required
public CA, read-only. Local test certificates are for synthetic demonstrations.
Staging/production require environment-specific certificates and managed issuance
and renewal; do not reuse this local CA or its keys there.

To smoke-test the application listener alone, keep the existing SECRET_KEY and
other required application variables exported in your shell (without printing
them). This module does not load `.env` automatically. In a dedicated terminal:

```bash
SEC10_TRANSPORT_MODE=secured SEC10_HTTPS_ORIGIN=https://app:5444 FLASK_DEBUG=0 \
python -m evp.security.serve \
  --cert local-certs/app/tls.crt \
  --key local-certs/app/tls.key \
  --ca local-certs/ca/ca.crt \
  --bind 127.0.0.1:5444
```

From another terminal, verify the certificate and hostname without bypassing trust:

```bash
curl --noproxy '*' --cacert local-certs/ca/ca.crt \
  --resolve app:5444:127.0.0.1 https://app:5444/login
```

The launcher validates certificate chain, expiry, server purpose, DNS hostname and
matching key before binding. Private keys accessible to group/others are rejected.
TLS 1.2 is the minimum; TLS 1.3 is supported. Missing or invalid material stops
launch; there is no HTTP fallback. Plain HTTP sent to this TLS socket cannot reach
Flask. Access logging is disabled to avoid recording sensitive request URLs, and
forwarded headers/Gunicorn environment arguments cannot change the socket scheme
or override the secured launch settings. Existing authentication and permissions
still apply. The launcher neither initializes, seeds nor resets either database.

Inspect expiry with `openssl x509 -in local-certs/app/tls.crt -noout -dates`.
For local renewal, generate into a new private directory, verify both new leaf
certificates and update service mounts together; a new CA also requires updating
client/gateway trust explicitly. Restart to load replacement material. The server
checks validity at startup and clients check it on new handshakes; it does not
hot-reload certificates or terminate existing connections at certificate expiry.
Never overwrite an in-use key or relax trust checks to recover a failed launch.

Run `python -m pytest -q tests/test_tls_server.py tests/test_transport.py` for real
loopback handshakes and policy checks. Tests generate temporary certificates,
isolate both SQLite binds, reject plaintext/obsolete TLS/wrong trust/hostname,
and check that existing database files are preserved. A runner must permit local
socket binding. The verified HTTPS gateway and isolated secured Compose deployment
remain the next increment; the complete SEC10 deployment is not finished yet.

Implementation references: [Gunicorn TLS and forwarding settings](https://gunicorn.org/reference/settings/)
and the [pinned Gunicorn release](https://pypi.org/project/gunicorn/26.2.0/).

### SEC10 increment 3: verified HTTPS gateway and secured Compose

`compose.secure.yaml` is a standalone local secured configuration. Its connection
path is browser -> Caddy HTTPS -> certificate-verified Gunicorn HTTPS. Caddy pins
upstream trust to the supplied public CA and verifies the application DNS name
`app`. The external origin is fixed at `https://evp.test:5443`. These hostname/port
values are deliberately fixed together in Compose and `deploy/Caddyfile`; changing
only `.env` does not retarget this demonstration deployment.

Only the gateway publishes ports, both on host loopback: HTTPS 5443 and the HTTP
landing/rejection port 5080. The app listens on TLS 5444 on an internal Docker
network and has no published port. Only the gateway also joins an edge network
for its published ports. Both TLS services require TLS 1.2 or newer.
Each service mounts its own leaf certificate/key and the public CA read-only;
neither receives the CA signing key or the other service's private key. Missing
certificate bind sources fail instead of becoming directories.

Use the existing local test certificates from increment 2; generate them only if
`local-certs/` does not yet exist. Keep the existing local `.env` SECRET_KEY,
SEC08 verification keys and audit configuration. This configuration preserves the
whole `instance/docker/` directory, including both SQLite files. Do not run the
normal development Compose deployment against that directory concurrently. Stop
it explicitly with `docker compose -f compose.yaml down` before switching, and
retain a backup of both database files. Stop the standalone increment-2 TLS
listener with Ctrl+C before checking Docker port isolation. No reset or re-signing
is required.

Build and, on a first launch, initialize missing tables without resetting data:

```bash
docker compose -f compose.secure.yaml build app
docker compose -f compose.secure.yaml run --rm --no-deps app \
  python -m flask --app evp init-db
```

For a fresh synthetic demonstration only, optionally run the existing `seed-demo`
command in the same way. The secured server does not automatically seed accounts
or reset databases. Start the services:

```bash
docker compose -f compose.secure.yaml up --build -d
docker compose -f compose.secure.yaml ps
```

Always specify this file explicitly. Do not merge it with the development Compose
file, which publishes an HTTP application port. For isolated manual experiments,
`SEC10_INSTANCE_DIR` can select another host directory and `SEC10_CERT_DIR` another
certificate directory; default paths are `./instance/docker` and `./local-certs`.
The directory must retain the certificate layout documented above.

Verify the complete proxy connection with explicit certificate trust:

```bash
curl --noproxy '*' --cacert local-certs/ca/ca.crt \
  --resolve evp.test:5443:127.0.0.1 -i https://evp.test:5443/login
```

Expect HTTP 200 and HSTS. A plaintext GET/HEAD returns a 302 to the fixed HTTPS
root, dropping path/query; plaintext writes return 403 without a redirect or
session cookie. Use synthetic payloads for negative checks:

```bash
curl --noproxy '*' --resolve evp.test:5080:127.0.0.1 \
  -I 'http://evp.test:5080/login?discard-this-query'
curl --noproxy '*' --resolve evp.test:5080:127.0.0.1 \
  -i -X POST http://evp.test:5080/login
```

Unknown Host values are rejected. HTTP requests are never sent upstream. The
HTTPS proxy preserves the fixed external Host, strips client forwarding claims,
and relies on the actual upstream TLS socket; no ProxyFix is installed. The
application sees the gateway address as its network peer; audit client-IP
reconstruction is not added by this increment. Invalid
upstream CA/name/expiry causes a generic 502, with no plaintext retry. Gateway
error responses retain HSTS. Requests may briefly receive 502 while the app starts.
No gateway access log is enabled; gateway runtime logging is restricted to fatal
messages to avoid proxy errors containing sensitive request URLs. This limits
transport diagnostics; it does not modify the application's existing audit events.

Stop this configuration while preserving host-mounted data:

```bash
docker compose -f compose.secure.yaml down
```

Configuration checks are in `tests/test_secure_compose.py`. Real gateway tests are
explicitly opt-in because they build/start Docker services:

```bash
SEC10_DOCKER_TESTS=1 python -m pytest -q tests/test_gateway_tls.py
```

These tests require Docker Compose 2.24.4+ (for isolated port overrides), generate
temporary certificates and both SQLite stores, and use a unique Compose project
with temporary loopback ports. They verify encrypted proxying, plaintext/Host
handling, port isolation, and wrong upstream CA/name failures. Test services are
removed afterward; the existing `.env`, certificates, databases and running
application are not used. Ordinary Pytest runs skip these live Docker checks when
not explicitly enabled; those skips are not evidence that gateway TLS works.

This provides a reproducible local secured deployment. Staging/production require
an environment-specific hostname, certificates, trust and deployment configuration;
a managed hosting gateway can replace Caddy when it provides equivalent verified
transport. Workflow acceptance evidence and operational threat modelling are documented
in the increment 4 and increment 5 sections below.

Gateway implementation reference: [Caddy verified upstream TLS and Host handling](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy).

### SEC10 increment 4: workflow acceptance and smoke verification

Run the read-only gateway smoke check against an already running secured Compose
instance from the project root:

```bash
python scripts/check_tls_deployment.py
```

It verifies the gateway certificate chain and `evp.test` hostname using the local
public CA, reports the negotiated TLS version, checks HTTPS/HSTS, and checks the
fixed HTTP redirect and plaintext POST rejection. It submits no credentials or
ballots and never bypasses certificate verification. Failure exits nonzero with a
sanitized message. `--ca`, `--connect-address`, `--https-port` and `--http-port` can
select another trust file or connection address/port; the expected local identity
and authority remain `evp.test:5443` / `evp.test:5080`. This smoke check verifies the
frontend connection and responses; upstream verification is covered separately
by the live Docker tests and their wrong-CA/hostname cases.

Acceptance evidence is split deliberately between policy tests and real sockets:

| SEC10 criterion | Automated evidence |
| --- | --- |
| AC1: protected endpoints require encrypted transport in secured configuration | `test_transport.py` rejects plaintext before Flask sessions/auth/database work; `test_secure_compose.py` checks exposed ports; `test_transport_live_workflows.py` exercises actual protected requests through both TLS hops |
| AC2: plaintext is rejected or redirected as designed | `test_gateway_tls.py` checks HTTP methods, fixed redirects, forwarding spoofing and hostile hosts; the live workflow deliberately supplies an authenticated cookie over HTTP and verifies no vote is accepted |
| AC3: configuration/tests demonstrate encryption | `test_tls_server.py` and `test_gateway_tls.py` perform certificate-verified TLS 1.2/1.3 handshakes, reject obsolete TLS/wrong trust/name, and verify upstream trust failures; the smoke command provides repeatable frontend evidence |

`tests/test_transport_workflows.py` uses the real application in secured mode with
synthetic WSGI HTTPS requests. It checks voter/admin MFA, registry/application and
age eligibility, CSRF/password replacement, the weak-password gate, authenticated
SEC08 review/acceptance and replay rejection, SEC13 separate approval, SEC17 release
and verification of public tallies. These logical tests are not handshake evidence.

`tests/test_transport_live_workflows.py` repeats the protected voting/publication
flow using real browser-session cookies through Caddy and Gunicorn, with valid
TOTP codes and actual rendered CSRF tokens. It accepts one signed ballot, rejects
modified/replayed submissions, denies ineligible/unmapped voters, rejects own
status approval, and blocks admin/public tallies and a fresh publication attempt
after controlled corruption of disposable evidence. No authenticated session or
MFA result is injected. The application container runs its normal configuration;
there is no TESTING transport bypass. It also checks that fixture passwords and
signed envelopes do not appear in container logs.

All acceptance fixtures isolate both SQLite binds and provision only the existing
explicit synthetic eligibility scenarios. Controlled SQLite mutation while the
Docker app is active is performed inside the disposable container so host/VM
filesystem synchronization cannot distort the test. Tests never use live instance
data or `.env` and clean up their unique Compose projects afterward.

Run all tests, including the opt-in real deployment checks:

```bash
SEC10_DOCKER_TESTS=1 python -m pytest -q
```

The existing GitHub Actions `Pytest` job keeps its name and normal regression
coverage. A separate `SEC10 TLS integration` job enables the live Docker checks on
the existing workflow triggers. Its configuration is included for review; local
execution does not claim that the hosted Actions job has already run. Docker-only
skips in an ordinary local run are not proof of AC3. These checks do not certify
this demonstration prototype for production use; see increment 5 for the threat
model and operational review.


### SEC10 increment 5: threat model and operations

The tracked [SEC10 threat model and operator guide](docs/security/SEC10-operations.md)
contains the architecture/trust-boundary diagram, UML sequence, attack tree, STRIDE
assessment, AC1–AC3 evidence map, certificate inspection/rotation and failure
handling, staging/production checklist and remaining issue boundaries. The guide
is under `docs/security/` so the existing ignore rule for root `docs/*.md` planning
files does not hide it. No ignore rules or local planning-document policy changed.

TLS rollout does not require a database reset. Existing schema incompatibilities
(such as missing SEC17 `election.results_released` columns) need separate migration
review: `init-db` creates missing tables but does not upgrade existing columns.
Do not use `--reset` as an implicit transport setup step; it deletes both stores.
The local certificate generator also does not install trust, move its CA signing
key offline, automate renewal or configure a production hostname. Those operator
actions and the chosen hosting architecture must be reviewed explicitly.

## Security incidents and SEC08 tamper detections

Admins can open `/admin/audit` and choose **Failures** or **Denied**, or use
`/admin/audit?outcome=failure`. The entire SEC12 HMAC chain is verified before the
filtered newest entries are displayed. Authentication/authorization events already
recorded by SEC12 remain available. New failure paths use the same signed chain;
there is no new table or database migration.

| Event | Detection |
| --- | --- |
| `integrity.stored_ballot_failed` | Stored vote, preferences, evidence or candidate snapshot fails verification on a post-vote/confirmation page or operator scan |
| `integrity.tally_blocked` | Admin/public tally or fresh result publication fails stored verification |
| `integrity.submission_rejected` | Invalid reviewed envelope, election integrity failure or oversized submission |
| `integrity.submission_conflict` | Conflicting/repeated confirmation; this may be an ordinary retry, not malicious activity |
| `integrity.verification_unavailable` | Verification configuration/storage prevents a check; not proof of tampering |
| `security.csrf_rejected` | A protected form token is absent or invalid |
| `application.error` | Unhandled application error returning 500 |
| `transport.request_rejected` | Direct WSGI admission rejects host, plaintext write, unknown scheme or downgraded secured configuration; server event only |
| `audit.chain_verification_failed` | Admin page or `audit-verify` detects an invalid audit chain; independent server event, with existing audit-page verification record preserved |
| `audit.persistence_failed` | An incident could not be written to the audit store; independent server event only |

Each new incident has a UTC **detection** timestamp, fixed event/reason code and,
for SEC08 events, an election ID. Ballot-related incidents deliberately omit voter
identity, source IP, vote IDs, preferences, payloads, tags and keys. Operational
error text, SQL statements, request URLs/query strings and form contents are not
copied into these records. An integrity failure can result from corruption,
legacy/missing evidence or wrong configuration as well as an attacker; it does not
identify the person who made a direct SQL edit or the exact original edit time.

Failure handlers roll back failed/pending changes before appending their audit
entry, so recording an incident cannot commit a rejected ballot. Invalid data
remains blocked; an incident-write failure on an integrity rejection yields an
unavailable response rather than a success. When storage has already failed, no
additional database query is attempted to record the incident. Healthy read-only
post-vote pages do not create incident entries.

The dedicated Python logger `evp.security.events` also emits sanitized JSON with
`detected_at`, `action`, `reason`, `status` and optional `election_id` to the normal
server logging pipeline. This provides evidence when the database audit write
fails. These independent log records are **not HMAC-protected** and need operator
retention/access control; no external log collector or alerting service is set up.
Existing framework/server diagnostic logging is separate from this event stream.
Pre-Flask transport rejections only emit server events, preserving the rule that
plaintext admission must not open Flask sessions or access the database. Requests
rejected by Caddy or TLS handshakes never reach Flask and are not recorded by this
application trail; their separate gateway/transport observability remains outside
this change.

Inspect the secured app's server output with:

```bash
docker compose -f compose.secure.yaml logs --since 1h app
```

For ordinary development Compose use `docker compose logs --since 1h web`.

Run an operator scan without accepting, repairing or re-signing any ballot:

```bash
python -m flask --app evp verify-ballots
python -m flask --app evp verify-ballots --election-id 1
```

Use the same loaded environment and original integrity keys as the application.
For a running secured Docker deployment:

```bash
docker compose -f compose.secure.yaml exec -T app \
  python -m flask --app evp verify-ballots
```

The command scans the specified election or all current elections, records detected
failures and exits nonzero if any check fails or is unavailable. Successful scans
report only election IDs/status; no ballot content is printed or rewritten.
It is an operator-triggered scan, not a background database watcher. Verification
also runs at the existing protected reads/submission/tally boundaries. It cannot
detect every arbitrary database edit: information never authenticated by SEC08,
or deletion of both a ballot and all its evidence without an independent inventory,
requires additional trusted monitoring/backups. Scheduling scans, alerts and
broader recovery belong to separately reviewed SEC14/20 work.

To reproduce a tamper detection, use a disposable synthetic election with an
accepted signed ballot. Alter one evidence tag or candidate snapshot inside its
application container, then open its post-vote page or run `verify-ballots`. Expect
409 on the page (503 if incident persistence is unavailable), a failed scan and a
new timestamped incident visible to an MFA-authenticated administrator. Do not
edit live ballots for a demonstration, re-sign changed data, or reset databases
to conceal an incident; investigate against independently known-good evidence.


## SEC-18: Voter Receipts

New accepted ballots receive an independent opaque 32-character hexadecimal
receipt inside the atomic SEC08 acceptance transaction. Receipt delivery is a
one-time redirect fragment: the confirmation script displays it and removes the
fragment from browser history. The fragment is not sent in subsequent HTTP
requests. No receipt is stored in the login cookie, participation record,
localStorage or sessionStorage. JavaScript is required for this display.

Save the receipt on initial confirmation. A later confirmation GET is generic:
the server cannot recover a receipt from voter identity without recreating the
link SEC07 removes. Use **Verify a Ballot Receipt** or public `/voter/verify` to
check the saved code. Verification displays no identity, rankings, election
labels or timestamps, and blocks a matching election with failed stored-ballot
verification. Voter responses remain no-store/no-referrer. A receipt-holder may
choose to disclose their code; this does not establish complete ballot secrecy.

With writers stopped and both stores backed up, normal `init-db` adds a nullable
receipt field and unique index to the compatible anonymous SEC07 schema. Older
identity-bearing schemas still require explicit `migrate-sec07`; ordinary startup
must not bypass verification to add receipts. Supported v2 migrations preserve
existing opaque receipts, while records without one retain NULL. Initialization
never fabricates or recovers historical receipts. No reset is required.

The optional receipt is required SEC18 lookup data rather than a voter identifier.
It is not part of SEC08's v3 semantic ballot MAC. Successful lookup confirms a
matching record and verified stored election ballots, not independent receipt
mapping authenticity, voter intent, published tally inclusion or encryption.


## SEC-19 availability and load resilience

The default development Compose stack publishes Nginx at `http://localhost:5056`
and runs two configurable Gunicorn workers internally. Run `docker compose up
--build` after source changes. Existing host-visible `instance/docker` databases,
SEC07 schema compatibility checks and explicit offline migration remain in use.
The standalone SEC10 `compose.secure.yaml` TLS deployment is preserved separately.

Public `/health/live` and `/health/ready` endpoints do not refresh browser sessions;
readiness checks both required databases. SEC-04 explicitly classifies these routes.
Nginx limits general, authentication and ballot request bursts before forwarding.
SQLite lock waits are bounded, with controlled busy responses and no automatic
ballot replay. Existing participation uniqueness and acceptance transactions remain
unchanged. Local Python still supports the documented Flask development command.

See [SEC-19 architecture and traceability](docs/sec19/IMPLEMENTATION.md),
[proxy configuration](docker/nginx/README.md), and
[isolated load-test commands](tools/README.md). The load verifier uses current
SEC07 participation and review-cleanup invariants, not identity-bearing Vote rows
or retained consumed reviews. Checked-in original measurements describe the
pre-integration SEC-19 branch; fresh integration evidence is recorded separately.

**THIS PROTOTYPE DOES NOT DEMONSTRATE NATIONAL-SCALE DDoS CAPACITY.**


### SEC15 - Independent Tally Validation
Before any election result is officially published by an administrator, the system independently recalculates the tally directly from the verified ballot subset.
- **Validation:** Compares the primary counting engine's output against the raw recalculation.
- **Enforcement:** If a mismatch is detected, a `ValueError` is raised, permanently blocking publication.
- **Auditing:** Every validation attempt (success or failure) generates a tamper-evident audit log under the `integrity.tally_validation` event type.


### SEC16 - Digitally Verifiable Election Results
Official election-result data includes cryptographic integrity and authenticity protection that can be independently verified before use, publication, or consumption.
- **Canonical Result Package (AC1):** Official election results are serialized into a deterministic, sorted JSON payload containing election metadata, winner, total ballot count, first-choice tallies, and round-by-round preferential distributions.
- **Cryptographic Sealing (AC1):** A domain-separated HMAC-SHA256 digital signature (`evp-result-package-v1`) is generated using the platform's integrity key and persisted in the `ElectionResultCertificate` model.
- **Verification Routine (AC2 & AC3):** The package is verified via constant-time signature comparison (`hmac.compare_digest`). Unmodified packages verify successfully; any alteration to the payload (such as modifying the winner, vote counts, or round data) or signature immediately causes verification failure (`ResultIntegrityError`).
- **Enforcement Gating (AC4):** Verification is enforced prior to election result publication in `release_election_results()`. Any verification failure immediately blocks publication and rolls back changes. Furthermore, the voter-facing results route verifies stored certificate integrity before rendering; tampered certificates are rejected with `409 Conflict`.
- **Auditing:** Successful result certification is permanently logged in the audit chain under `integrity.result_certified`.
