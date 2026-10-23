# SSS-A3-G24-EVP — Electronic Voting Platform

**Secure Software Systems · Assignment 3 · Group 24**

A Flask coursework application for full preferential elections, built on the
FEA-001 functional baseline and extended with the merged security and feature
work in `main`. Voters register against a synthetic citizen registry, complete
MFA, obtain election-specific approval, review and confirm ballots, save receipts
and view published results. Administrators manage elections, eligibility, dual
approvals, publication, audit records and security alerts.

This is a demonstration prototype, not a production voting system or a real
electoral-roll integration. The people, cards and demo credentials are fictional.
The default Docker demonstration uses HTTP and plaintext SQLite; TLS and encrypted
storage require the separate configurations documented below.

The stack is Python, Flask, Flask-SQLAlchemy/SQLAlchemy, SQLite, Jinja,
Bootstrap and pytest. Runtime dependencies are pinned in
[requirements.txt](requirements.txt); [requirements-dev.txt](requirements-dev.txt)
includes the runtime packages and test dependencies. Docker and CI use Python
3.14. There is no frontend build step; optional frontend regression tests use
Node.js. Passwords are stored using Werkzeug password hashes, not plaintext.

## Contents

- [Quick Start with Docker](#quick-start-with-docker)
- [Demo accounts and first login](#demo-accounts-and-first-login)
- [Demo walkthrough](#demo-walkthrough)
- [Stop, restart and reset](#stop-restart-and-reset)
- [Local Python Setup](#local-python-setup)
- [Operating modes](#operating-modes)
- [Implemented controls](#implemented-controls)
- [Architecture and directory structure](#architecture-and-directory-structure)
- [Routes](#routes)
- [Useful commands](#useful-commands)
- [Tests and continuous integration](#tests-and-continuous-integration)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)

## Quick Start with Docker

**Option A — Docker** is recommended for assessment on Windows and macOS.
**Option B — [Local Python Setup](#local-python-setup)** is an alternative;
you do not need both.

### Prerequisites

- Git and Docker Desktop with Docker Compose, with Docker Desktop running.
- An authenticator app for administrator and voter MFA.
- Internet access for initial image downloads and Bootstrap CDN styling.
- Port **5056** available. No local Python or Node.js installation is required
  for the Docker application and ordinary Python test suite.

Use a current Docker Desktop; disposable integration/load overrides require
Compose **2.24.4 or newer**. Run all commands from the repository root (the folder
containing `compose.yaml`).

### 1. Clone the repository

```bash
git clone https://github.com/Ashwin-Ganti/SSS-A3-G24-EVP.git
cd SSS-A3-G24-EVP
```

### 2. Create the local environment file

Do not overwrite an existing `.env`.

macOS/Linux:

```bash
test -f .env || cp .env.example .env
```

Windows PowerShell:

```powershell
if (!(Test-Path .env)) { Copy-Item .env.example .env }
```

### 3. Configure two independent keys

For a new installation, run this command **twice**:

```bash
docker run --rm python:3.14-slim python -c "import secrets; print(secrets.token_hex(32))"
```

Open `.env` in a text editor, place the first value in `SECRET_KEY` and the
second in `BALLOT_INTEGRITY_KEY`, and save:

```ini
SECRET_KEY=<first generated value>
BALLOT_INTEGRITY_KEY=<different second generated value>
```

Keep existing working keys unchanged. `.env` stays local and Git-ignored.
`AUDIT_HMAC_KEY` may be set independently; if empty, it is derived from
`SECRET_KEY`. These are not SQLCipher storage keys.

### 4. Start the application

```bash
docker compose up --build -d --wait
```

Alternatively, `docker compose up --build` keeps logs visible in the terminal.
Initial startup builds the images, initializes compatible missing database tables
and seeds missing demonstration records. It does not reset existing data.

### 5. Open the application

Open **<http://localhost:5056>**, then follow the accounts and walkthrough below.

### How Docker works

Three services run: Nginx `proxy`, Gunicorn `web` (two workers by default), and one
SEC20 `backup` worker. Only Nginx publishes port 5056. Source is copied during
build; rebuild after code or dependency changes. No host virtual environment is
mounted. The image excludes `.env`, private keys, local environments and databases.

| Store | Host file | Container file |
| --- | --- | --- |
| Application | `instance/docker/evp.sqlite` | `/app/instance/evp.sqlite` |
| Synthetic registry | `instance/docker/citizen_registry.sqlite` | `/app/instance/citizen_registry.sqlite` |

For the default plaintext setup, open these host files in a VS Code SQLite
viewer. `vote` and `vote_preference` contain ballot choices;
`voter_participation` contains voter/election participation without a ballot
reference. `citizen_registry_overview` shows registry demographics and status.
Local Python uses different files under `instance/`. An ordinary SQLite viewer
cannot read SQLCipher stores without compatible support and their original keys.

## Demo accounts and first login

These public starter credentials are for local demonstration only. Never reuse
them for real accounts or an internet-facing deployment.

| Role | Username | Starter password | Sample election |
| --- | --- | --- | --- |
| Administrator | `demo-admin` | `DEMO-ONLY-admin` | Manages elections and voters |
| Voter | `demo-voter1` | `DEMO-ONLY-voter1` | Eligible and approved |
| Voter | `demo-voter2` | `DEMO-ONLY-voter2` | Ineligible |
| Voter | `demo-voter3` | `DEMO-ONLY-voter3` | No registry mapping |

Seeding creates **Demo: Student Representative**, initially open, with Alex
Example, Blair Example and Casey Example if that demo election is missing.
Repeated seeding preserves existing records and does not reset changed passwords,
MFA, election status, votes or authority decisions. It supplies 25 fictional
citizen profiles, not 25 application accounts.

Both voters and administrators use an authenticator app. First login proceeds:

1. Enter the starter username/password.
2. Scan the MFA QR code and confirm a current code.
3. Replace the public starter password with a compliant private password.
4. Log in again with the new password and MFA.

Password policy uses 15–128 NFC-normalised Unicode characters, an offline common
and expected-password check, and salted Werkzeug scrypt hashes. It permits spaces
and password managers; there are no composition rules or scheduled expiry.
The bundled list's provenance/license is in [evp/data/README.md](evp/data/README.md).
Existing password strength is assessed only after a correct password is entered.
Changing a password invalidates sessions bound to its previous credential.

## Demo walkthrough

Use separate browser profiles for each administrator/voter. Tabs within the same
profile share authentication. The following assumes a fresh demonstration database;
previous votes, card links, changed passwords and MFA enrolments are preserved.

### 1. Cast a vote in the sample election

1. Log in as `demo-voter1`, complete MFA and the required password update.
2. Open **Demo: Student Representative** from the dashboard.
3. Rank every candidate using each rank exactly once.
4. Select **Review ballot**, inspect the ranking, then **Confirm vote**.
5. Save the receipt shown on the first confirmation page.
6. Use **Verify a Ballot Receipt** to check recording status.
7. Attempt another vote in this election; another accepted ballot must be refused.

Log in as `demo-voter2` to demonstrate ineligibility, and as `demo-voter3` to
demonstrate missing card linkage. Complete their MFA/password steps first.

### 2. Create a second administrator

Run from another terminal in the repository root:

```bash
docker compose run --rm --no-deps web python -m flask --app evp create-admin demo-admin2
```

Choose a private password at the prompt. Log in as `demo-admin2` in another
browser profile and complete MFA. The original administrator is `demo-admin`.
Only create this account once; use another name if it already exists.

### 3. Register a new voter

On a fresh database, this fictional card is available:

| Field | Value |
| --- | --- |
| Username matching the citizen name | `Ethan Nguyen` |
| Voter/card reference | `DEMO-ELECTOR-005` |
| Card verification code | `DEMO-ONLY-card-005` |

1. Select **Register as Voter** and supply the matching name and card details.
2. Choose a private password meeting the displayed policy.
3. Log in and complete MFA setup.
4. Open **My voter card and eligibility** to inspect the linked card.

The card must be unclaimed. Registration does not grant voting eligibility.
The server derives age from the registry DOB; voting requires citizenship, age
18+, active/enrolled status and approval for the selected election.

### 4. Create, open, vote, close and publish

1. As `demo-admin`, create **Demonstration Election** in draft status.
2. Add three candidates/options before voting starts.
3. In **Manage voters**, approve `demo-voter1` and the newly registered voter for
   this particular election.
4. Request opening the election.
5. As `demo-admin2`, open **Approvals** and approve that request. The
   requester cannot approve their own status change.
6. As each approved voter, open the new election, rank candidates, review,
   confirm and save the receipt. Different devices can use the same reachable
   hosted deployment; separate local Docker installations have separate data.
7. As an administrator, inspect provisional results and request closure.
8. As the other administrator, approve closure.
9. As an administrator, select **Publish Results** for the closed election.
10. As a voter, view the published winner, totals and counting rounds. Use the
    browser's print option to inspect the print layout.

Participation is per election, so voting in the sample election does not prevent
voting in a new one. Closing does not publish results automatically.

### 5. Check expected denials and monitoring

| Check | Expected result |
| --- | --- |
| Incorrect password or MFA code | Authentication rejected |
| Incorrect card code or mismatched citizen name | Registration/card linking rejected |
| Already-linked card used for a second account | Rejected |
| Voting without current election approval | Rejected |
| Incomplete or duplicate rankings | Rejected |
| Repeat vote in the same election | Another accepted ballot prevented |
| Requester approves their own status change | Rejected |
| Voter requests unpublished results | Results unavailable |
| Admin inactive for over 3 minutes | Next protected request requires login/MFA |
| Voter inactive for over 10 minutes | Next protected request requires login/MFA |

Inspect **Audit log** and **Security alerts** as an administrator. Alerts depend
on repeated failures and configured thresholds, not every individual rejection.
Use synthetic data; do not modify live ballots to demonstrate tamper detection.

## Stop, restart and reset

Stop while preserving data:

```bash
docker compose down
```

Start again:

```bash
docker compose up -d --wait
```

Rebuild after source or dependency changes:

```bash
docker compose up --build -d --wait
```

Normal shutdown preserves both host databases and the named backup volume.
**`docker compose down -v` removes the backup volume, but does not clear the
host-mounted application and registry databases.**

### Reset disposable demonstration data

A reset is destructive and clears **both** managed stores, including accounts,
MFA, votes, registry and audit records. Use it only when that data is disposable.
Stop the application first. For the development Docker stack:

```bash
docker compose down
docker compose run --rm --no-deps web python -m flask --app evp init-db --reset
docker compose up --build
```

Confirm the deletion prompt only when intended. For local Python, stop the server,
run `init-db --reset`, then `seed-demo`. Ordinary `down -v` does not reset the
host-mounted development stores.

## Local Python Setup

Python 3.14 is used by Docker and CI. Install the pinned dependencies from
[requirements-dev.txt](requirements-dev.txt), which includes the runtime packages
in [requirements.txt](requirements.txt). SQLCipher requires a compatible binary
wheel; installation stops if none is available for your Python/platform.
The Gunicorn TLS launcher runs on Unix; use Linux containers on Windows.

Reuse an existing `SSSA3` or other project environment when available. For a new
environment:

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

If activation is restricted, call the environment's Python executable directly;
no system-wide execution-policy change is required.

```bash
python -m pip install -r requirements-dev.txt
```

Create `.env` without overwriting an existing one, as in the Docker setup. For
missing keys on a new installation, run the following separately for each key
and paste the different values into `SECRET_KEY` and `BALLOT_INTEGRITY_KEY`:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

The Flask CLI loads `.env` through python-dotenv. Direct `create_app()` calls and
`python -m evp.security.serve` require exported environment variables or an
explicit environment loader; they do not automatically load `.env`.

For a new plaintext demonstration:

```bash
python -m flask --app evp init-db
python -m flask --app evp seed-demo
python -m flask --app evp run --debug
```

Open <http://127.0.0.1:5000>. Debug mode is for local development only and is
rejected by the secured transport configuration. Keep `TRUST_PROXY_HEADERS`
disabled when accessing Flask directly.

Defaults are `instance/evp.sqlite` and `instance/citizen_registry.sqlite`.
`DATABASE_URL` and `CITIZEN_REGISTRY_DATABASE_URL` can select separate stores;
relative SQLite paths resolve under Flask's instance directory. Encrypted stores
require the explicit key configuration and initialisation procedure below.

Run local tests with `python -m pytest -q tests/`. Keep `SSSA3/` out of Git.

## Operating modes

Transport and storage are separate choices. HTTPS does not encrypt the database,
and database encryption does not encrypt HTTP traffic.

| Mode | Browser connection | Application connection | Storage and startup |
| --- | --- | --- | --- |
| Local Python | HTTP at `http://127.0.0.1:5000` | Flask development server | Two files under `instance/`; initialise and seed explicitly |
| Development Compose | HTTP at `http://localhost:5056` | Nginx → two internal Gunicorn workers | Plaintext files under `instance/docker/`; startup runs `init-db` and `seed-demo` |
| Standalone TLS Compose | HTTPS at `https://evp.test:5443` | Caddy → certificate-verified Gunicorn TLS on internal port 5444 | Plaintext storage by default; initialise separately |
| TLS + encrypted overlay | Same HTTPS deployment | Same verified TLS connection | Separate SQLCipher application/registry files and key mounts; no automatic creation, conversion or seeding |

The development Nginx stack provides SEC19 request limits. The standalone TLS
stack uses Caddy and does not inherit those Nginx limits. Only the proxy/gateway
publishes browser ports; the Compose application services are internal.

For TLS setup, use [SEC10 operations](docs/security/SEC10-operations.md).
For SQLCipher key files, initialization and conversion, use
[SEC11 operations](docs/security/SEC11-operations.md). These configurations require
explicit preparation; do not combine them with the default HTTP Compose stack
or run two stacks against the same database pair.

## Implemented controls

The table describes current implementation paths, not an independent security
certification or blanket closure of every acceptance criterion.

| Requirement | Current implementation and reference |
| --- | --- |
| SEC01 eligibility | Verified synthetic card links, demographic rules, election-specific authority and admin approval |
| SEC02 duplicate votes | SQLite writer serialization, atomic review consumption and unique participation; [design](SEC02_DESIGN.md) |
| SEC03 MFA | TOTP for voters/admins, first-login enrolment and accepted-step replay rejection; [service](evp/services/mfa.py) |
| SEC04 access control | Central explicit endpoint/method permissions, deny by default; [policy and route inventory](SEC04_POLICY.md) |
| SEC05 sessions | Server-managed 3-minute admin / 10-minute voter inactivity and credential-bound sessions; [guide](docs/SEC05.md) |
| SEC06 / SEC07 identity and metadata | Shared anonymous ballot schema, separate participation and completed-review cleanup; [SEC06 design](SEC06_DESIGN.md), [SEC07 report](docs/security/SEC07-security-report.md) |
| SEC08 ballot integrity | Authenticated review/confirmation, atomic acceptance and stored verification before counting |
| SEC09 authorisation | Session/election-bound, single-use voting authorisation with a 300-second default lifetime; [design](SEC09_DESIGN.md), [operations](docs/SEC09.md) |
| SEC10 transport | Explicit verified TLS deployment and plaintext rejection/redirect policy; [operations](docs/security/SEC10-operations.md) |
| SEC11 storage | Optional SQLCipher for both binds, independent keys and verified offline conversion; [operations](docs/security/SEC11-operations.md), [report](docs/security/SEC11-security-report.md) |
| SEC12 audit | HMAC-linked entries/head, append-only triggers and verification; [service](evp/services/audit.py) |
| SEC13 dual approval | Two different admins for status changes; [service](evp/services/approvals.py) |
| SEC14 monitoring | Audit-driven threshold alerts with admin acknowledgement; [service](evp/services/monitoring.py) |
| SEC15 tally validation | Recalculation/comparison before publication |
| SEC16 result packages | Canonical result payload authenticated using shared-key HMAC-SHA256 |
| SEC17 release | Explicit admin publication for closed elections; [service](evp/services/voting.py) |
| SEC18 receipts | One-time opaque receipt delivery and public recording-status check |
| SEC19 availability | Development Nginx limits, Gunicorn workers, health probes and bounded SQLite waits; [integration](docs/sec19/INTEGRATION.md) |
| SEC20 recovery | Paired versioned backups, verified restore and isolated drills; [recovery guide](docs/sec20/README.md) |
| FEA-001 baseline | Voter/admin dashboards, elections, candidates, voting and confirmation on Flask/SQLite |
| FEA-004 results presentation | Published winner, counting rounds and print layout |
| FEA-005 password recovery | Existing authenticator code, password policy, CSRF and session invalidation; [service](evp/services/password_reset.py) |

## Architecture and directory structure

The application factory configures transport/storage, SQLAlchemy, session/MFA
and password guards, central permissions and feature blueprints. Eligibility,
ballot validation and transaction checks remain server-side service concerns.

| Data | Store |
| --- | --- |
| Accounts, credential assessments, sessions, links and admin approvals | Application database |
| Anonymous ballots/preferences/evidence, separate participation, result packages and receipts | Application database |
| Audit chain, alerts, dual approvals and saved tie priorities | Application database |
| Fictional electors, profiles, card-code hashes and election registry decisions | `registry` bind |

```text
.
├── .github/workflows/tests.yml    # Pytest and real TLS/encrypted integration jobs
├── .env.example                  # Configuration names; private .env is untracked
├── AGENTS.md                     # Maintainer/development rules
├── README.md
├── SEC02_DESIGN.md               # Duplicate-vote design and evidence
├── SEC04_POLICY.md               # Permissions and complete route inventory
├── SEC06_DESIGN.md               # Shared identity-separated ballot architecture
├── requirements.txt
├── requirements-dev.txt
├── Dockerfile                    # runtime, development and secured image targets
├── gunicorn.conf.py              # Development workers, timeout and forwarding policy
├── compose.yaml                  # HTTP Nginx proxy + internal Gunicorn web
├── compose.secure.yaml           # Standalone Caddy + verified app TLS
├── compose.encrypted.yaml        # SQLCipher overlay for secured Compose only
├── deploy/Caddyfile              # Local verified TLS gateway policy
├── docker/
│   ├── nginx/                   # HTTP proxy template and operations guide
│   ├── compose.sec19-test.yaml  # Disposable real-proxy regression
│   └── compose.sec19-load.yaml  # Disposable opt-in load profiles
├── scripts/generate_tls_certs.py # Disposable local certificate generation
├── evp/
│   ├── __init__.py              # create_app and request guards
│   ├── config.py
│   ├── extensions.py            # Shared SQLAlchemy
│   ├── models.py                # Both binds and current anonymous ballot models
│   ├── cli.py                   # Initialisation, verification and offline maintenance
│   ├── demo_citizens.py         # Fictional registry profiles
│   ├── health.py               # Public process/readiness endpoints
│   ├── auth/routes.py          # Registration, password/MFA, recovery and logout
│   ├── admin/routes.py         # Elections, eligibility, approvals, results and audit
│   ├── voter/routes.py         # Card, reviewed voting, receipts and released results
│   ├── security/
│   │   ├── permissions.py      # Explicit endpoint/method policy
│   │   ├── enforcement.py      # Central permission guard
│   │   ├── transport.py        # Secured HTTP admission and cookie/HSTS policy
│   │   ├── serve.py            # Validated native TLS launcher
│   │   ├── storage.py          # SQLCipher/keyed read-only connection integration
│   │   └── events.py           # Sanitized independent security events
│   ├── services/               # Registry, sessions, voting, integrity and maintenance
│   │   ├── eligibility.py
│   │   ├── registry.py
│   │   ├── voting.py           # Counting, tally validation and release
│   │   ├── ballot_integrity.py # Canonical HMAC envelopes/evidence
│   │   ├── ballot_submission.py # Review and atomic acceptance
│   │   ├── ballot_verification.py # Stored-ballot verification gate
│   │   ├── ballot_migration.py # Supported offline signed-v2 upgrade
│   │   ├── storage_migration.py # Verified plaintext-to-encrypted export
│   │   ├── result_certification.py # Shared-key result-package authentication
│   │   ├── availability.py     # Read-only readiness probes
│   │   └── database_resilience.py # Busy bounds, classification and structural checks
│   ├── data/                   # Licensed offline common-password list
│   ├── templates/              # Shared, auth/, admin/ and voter/ Jinja pages
│   └── static/                 # css/style.css, js/voting.js and js/receipt.js
├── docs/
│   ├── SEC05.md
│   ├── SEC06-operations.md
│   ├── security/               # SEC07 report and SEC10/SEC11 operations/evidence
│   └── sec19/                  # Architecture and scoped load/integration evidence
├── tools/                      # Opt-in disposable load setup and verification
├── tests/                      # Isolated Python and frontend regressions
└── instance/                   # Generated local data; Git-ignored
```

The service tree highlights key integration points rather than listing every
helper. Additional services cover passwords, MFA, sessions, CSRF, participation,
audit, monitoring, approvals and receipt/schema compatibility.

## Routes

All protected routes use explicit central endpoint/method permissions. MFA,
session/password requirements and object/eligibility rules apply in addition.
The complete role and method inventory is in [SEC04_POLICY.md](SEC04_POLICY.md).

| Methods | Path | Purpose |
| --- | --- | --- |
| GET | `/` | Login or role-dashboard redirect |
| GET, POST | `/register`, `/login` | Verified voter registration and password step |
| GET, POST | `/mfa`, `/mfa/setup` | Verification/enrolment for voters and admins |
| GET, POST | `/password`, `/forgot-password` | Authenticated update / existing-authenticator recovery |
| POST | `/logout` | End authentication |
| GET | `/voter/` | Open elections and released-results links |
| GET, POST | `/voter/card` | Card linking and eligibility status |
| GET, POST | `/voter/elections/<id>` | Eligible ballot display and review preparation |
| POST | `/voter/elections/<id>/confirm` | Verify and accept current review |
| GET | `/voter/elections/<id>/confirmation` | One-time handoff or generic recorded-vote confirmation |
| GET, POST | `/voter/verify` | Public receipt recording-status verification |
| GET | `/voter/elections/<id>/results` | Verified, released results for authenticated voters |
| GET | `/admin/`, `/admin/elections/<id>` | Administration and election management |
| GET, POST | `/admin/elections/new`, `/admin/elections/<id>/candidates/new` | Create election / add candidate |
| POST | `/admin/elections/<id>/status` | Request dual-approved status change |
| POST | `/admin/elections/<id>/release` | Publish closed, verified results |
| GET | `/admin/elections/<id>/results` | Verified provisional/closed results |
| GET | `/admin/voters`, `/admin/voters/<id>` | Voter/card review |
| POST | `/admin/voters/<id>/card`, `/admin/voters/<id>/eligibility` | Assisted card link / election approval |
| GET | `/admin/approvals`, `/admin/audit`, `/admin/alerts` | Approval queue, audit verification and alerts |
| POST | `/admin/approvals/<id>/<action>` | Approve, reject or cancel under decision rules |
| POST | `/admin/alerts/<id>/acknowledge` | Record alert review |
| GET | `/health/live`, `/health/ready` | Public minimal liveness/readiness; no session refresh |

Readiness checks both configured stores and expected tables, not complete ballot
integrity, capacity or election correctness. `check-db-integrity` performs an
explicit structure/foreign-key scan; neither replaces SEC08/SEC12 verification.

Developers should read [AGENTS.md](AGENTS.md). Keep `.env`, virtual environments,
private keys and generated databases out of Git. Rebuild Docker after source
changes and add regression tests alongside new functionality.

## Useful commands

Run local commands as `python -m flask --app evp COMMAND`. For development Docker,
use `docker compose run --rm --no-deps web python -m flask --app evp COMMAND`.
For TLS/encrypted Docker, use the matching Compose files and `app` service.

| Command | Purpose |
| --- | --- |
| `init-db` | Check supported schema and create compatible missing tables; preserve records |
| `seed-demo` | Add missing public demo records without resetting existing ones |
| `create-admin USERNAME` | Interactive administrator creation with password-policy checks |
| `mfa-reset USERNAME` | Confirm removal of one user's authenticator enrolment |
| `check-db-integrity` | Read-only structure and foreign-key checks on both stores |
| `verify-ballots [--election-id ID]` | Verify stored ballot evidence; no raw-count fallback |
| `audit-verify` | Verify the audit chain/head; nonzero exit on failure |
| `migrate-sec07 [--apply]` | Check or explicitly convert the supported signed-v2 ballot schema |
| `encrypt-storage --destination NEWDIR [--apply --writers-stopped]` | Check or create separate verified encrypted copies |

These checks answer different questions: healthy SQLite structure does not prove
valid ballots, and valid ballots do not prove a valid audit chain.

For an incompatible legacy schema, back up both stores and follow the
[storage upgrade procedure](docs/SEC06-operations.md). For actual backup/restore
operations, follow [SEC20 operations](docs/sec20/README.md). Never replace live
SQLite files while application or backup writers are running.

## Tests and continuous integration

Run the Python suite using Docker:

```bash
docker compose run --rm --no-deps web python -m pytest -q tests/
```

Or from an activated local Python environment:

```bash
python -m pytest -q tests/
```

Tests use isolated temporary databases. Review the passed, failed and skipped
counts; live deployment tests are opt-in and ordinary skips do not verify them.

Optional frontend regressions require Node.js, with no npm install:

```bash
node --test tests/frontend/*.test.cjs
```

[GitHub Actions](.github/workflows/tests.yml) runs on pushes, pull requests,
merge-group checks and manual dispatch using Ubuntu 24.04 and Python 3.14:

| Job | Coverage |
| --- | --- |
| `Pytest` | Python suite, including native SQLCipher regressions |
| `SEC10 TLS integration` | Real gateway TLS and protected workflows |
| `SEC11 encrypted storage integration` | Encrypted storage through both TLS hops |

Add new tests as `tests/test_*.py` with `test_*` functions; discovery is automatic.
Required merge checks are configured separately by the repository maintainer.

### Optional load and recovery checks

Use the separate disposable load project described in [tools/README.md](tools/README.md).
It leaves normal development data untouched and produces aggregate JSON reports.
Do not point the load tool at shared or live election data.

For a temporary recovery drill with JSON output:

```bash
docker compose run --rm --no-deps web python -m tools.recovery_drill --scenario all
```

This uses its own temporary stores and keys; it does not restore or damage your
normal database. Detailed deployment-test and recovery commands remain in the
corresponding operations documents under `docs/`.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Missing `SECRET_KEY` | Populate the private `.env`; Flask CLI/Compose load it, direct Python modules need exported configuration |
| Port 5056 unavailable | Check existing development stack/host listener; only Nginx should publish this development port |
| Docker edits do not appear | Rebuild; source is copied into the image |
| Registration card/name denied | Use an unclaimed fictional card, its matching profile name and correct separate code |
| Login succeeds but ballot is denied | Complete MFA/password requirements and obtain current election-specific eligibility/approval |
| Legacy/incompatible schema stops startup | Back up both stores and use the supported explicit upgrade; do not reset valuable data |
| Integrity failure hides results | Preserve the files, investigate evidence/candidate changes and restore known-good data/keys; do not re-sign suspect records |
| SQLCipher file cannot open | Verify the correct pair, key-file mounts and native driver; creation is not recovery |
| Health readiness returns 503 | Check both stores/tables and lock availability; liveness alone does not mean ready |
| HTTPS curl cannot connect | Start the correct TLS listener/Compose stack and use its configured port/hostname |
| HTTPS certificate verification fails | Use the correct CA/hostname and valid leaf material; do not bypass validation with `-k` |
| Receipt absent on a later visit | Expected: receipt delivery is one-time; use the code saved at initial confirmation |

## Limitations

- Coursework prototype using synthetic citizens and public demo credentials;
  not suitable for conducting a real election.
- Default local Docker uses HTTP and plaintext SQLite. TLS and SQLCipher require
  their explicitly configured deployment modes.
- Identity-separated ballots and HMAC verification do not provide complete ballot
  secrecy or independent end-to-end verification.
- SQLite is a single-writer database. Local load-test results do not establish
  production capacity or availability guarantees.
- No general-purpose schema migration framework; preserve both databases and
  original verification keys before upgrades or recovery.
