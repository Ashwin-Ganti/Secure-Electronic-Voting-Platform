# SSS-A3-G24-EVP

Secure software systems_Secure Electronic Voting Platform - Assignment 3 Group 24

**Electronic Voting Platform — Assignment 3 — Group 24**

A small local Flask application providing the common functional foundation for
future security work. Voters can participate in open elections; administrators
can create elections, add options, change status, and view full preferential voting results.

## BASELINE STATUS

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

SEC-09 adds an unpredictable voting authorisation bound to the authenticated
voter, session and election. Its default lifetime is **300 seconds**, independently
of session inactivity timeouts. Successful confirmation consumes it atomically
with participation and the anonymous ballot; reopening an unused ballot replaces
the bearer without extending its active deadline. See [SEC-09 design and acceptance
criteria](SEC09_DESIGN.md) and [operations and verification](docs/SEC09.md).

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
only for explicitly disposable demo data and deletes both managed stores.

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
├── compose.yaml               # Web, Nginx, backup worker and persistent data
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
# Electronic Voting Platform

**Secure Software Systems — Assignment 3 — Group 24**

Repository: `SSS-A3-G24-EVP`

A Flask coursework application for full preferential elections. It includes
synthetic voter eligibility, voter and administrator MFA, reviewed ballot
submission, anonymous ballot records with separate participation, verified
counting, controlled result publication, audit logging and optional TLS and
SQLCipher deployments.

This is a local demonstration prototype, not a production voting system or a
real electoral-roll integration. The registry and public demo credentials are
fictional. Implemented controls and their limits are described below; they do
not establish that every SEC requirement is complete.

## Contents

- [Operating modes](#operating-modes)
- [Quick start with Docker](#quick-start-with-docker)
- [Local Python setup](#local-python-setup)
- [Demo accounts and first login](#demo-accounts-and-first-login)
- [Voter and administrator workflows](#voter-and-administrator-workflows)
- [Preferential counting](#preferential-counting)
- [Implemented controls](#implemented-controls)
- [TLS deployment](#tls-deployment)
- [Encrypted storage](#encrypted-storage)
- [Data maintenance and migrations](#data-maintenance-and-migrations)
- [Architecture and directory structure](#architecture-and-directory-structure)
- [Routes](#routes)
- [Tests and continuous integration](#tests-and-continuous-integration)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Detailed guides](#detailed-guides)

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

## Quick start with Docker

Requires Docker Desktop or Docker Engine with Compose. The isolated integration
configurations use Compose 2.24.4+ override tags. Host Python is unnecessary for
the ordinary Docker demonstration. Run commands from the repository root.

1. Create `.env` only if it does not already exist.

   macOS/Linux:

   ```bash
   test -f .env || cp .env.example .env
   ```

   Windows PowerShell:

   ```powershell
   if (!(Test-Path .env)) { Copy-Item .env.example .env }
   ```

2. For a new installation, generate a value for `SECRET_KEY`, then run the
   command again to generate a **different** `BALLOT_INTEGRITY_KEY`. Paste each
   value into its corresponding setting in your local `.env`.

   ```bash
   docker run --rm python:3.14-slim python -c "import secrets; print(secrets.token_hex(32))"
   ```

   Keep existing working keys unchanged. Do not commit `.env` or reuse these keys
   for storage encryption. `AUDIT_HMAC_KEY` may be configured independently; when
   omitted, the audit service derives its key from `SECRET_KEY`.

3. Start the development stack:

   ```bash
   docker compose up --build
   ```

4. Open <http://localhost:5056> once the services are healthy. Use a demo account
   below, complete MFA and replace its public starter password.

The default stack is HTTP with plaintext storage. It does not enable SEC10 TLS
or SEC11 encryption just because those settings exist in a host `.env`; use the
explicit deployment configurations described later.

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

Three services run locally: Nginx publishes port 5056 and forwards requests to
internal Gunicorn workers in `web`; the SEC-20 `backup` service periodically
creates verified recovery sets in a separate named volume. Its default interval
is 300 seconds, retaining the newest 10 verified sets after a successful backup.
See [SEC-20 recovery](docs/sec20/README.md) for commands and limitations.
The application uses `python:3.14-slim`,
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
Nginx forwards to Gunicorn in `web`. Startup creates compatible missing tables
and adds missing demo records. Existing passwords, MFA, elections, votes and
registry decisions are preserved. An incompatible legacy schema stops startup
for an explicit upgrade rather than being reset automatically.

### Development data and routine commands

Containers are removed; both host SQLite files under `instance/docker/` are preserved.
SEC-20 recovery sets in the separate `backup_data` named volume are also preserved.
**`docker compose down -v` removes that backup volume**, while still preserving
the host live databases. See [SEC-20 recovery](docs/sec20/README.md) for automatic
backups, retention, manual verification and the current checkpoint limitations.
| Store | Host file | Container file |
| --- | --- | --- |
| Application | `instance/docker/evp.sqlite` | `/app/instance/evp.sqlite` |
| Synthetic registry | `instance/docker/citizen_registry.sqlite` | `/app/instance/citizen_registry.sqlite` |

The whole `instance/docker/` directory is mounted into `web`. Normal `down` and
`down -v` preserve these host files. Local Python uses a different pair under
`instance/`; a viewer opened on that pair will not show Docker registrations.
Ordinary SQLite viewers work only with plaintext stores.

```bash
# Stop containers while preserving host data.
docker compose down

# Restart; rebuild after source or dependency changes.
docker compose up --build

# Run tests with temporary test databases, without the startup/seed command.
docker compose run --rm --no-deps web python -m pytest -q tests/
```

Source is copied during image build; it is not mounted live. Host virtual
environments, `.env`, databases and private keys are excluded from image builds.
See [the proxy guide](docker/nginx/README.md) for worker settings, request limits,
health checks and the separate disposable proxy test.

## Local Python setup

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

## Demo accounts and first login

These are **public, development-only credentials**. Never use them for real
accounts or an actual deployment.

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
   the separate synthetic registry for that specific election. An authorised
   ballot GET issues a session-bound SEC-09 authorisation in a hidden form field.
4. If eligible, read candidate details, rank every candidate from 1 to N exactly
   once, and select **Review ballot**. Check the displayed ranking, then select
   **Confirm vote**. Review alone does not record a vote. Eligibility is checked
   during review and rechecked at confirmation before saving. Both POSTs require
   separate CSRF and authorisation fields. Confirm before the displayed expiry;
   reopening the ballot replaces its token and invalidates older forms.
5. If ineligible, unmapped, inactive or unenrolled, receive a 403 denial page
   without candidate details or ballot controls. A registry read failure returns
   503 and grants no access.
6. After an authorised vote, receive confirmation and return to the dashboard.

The dashboard marks elections already voted in. SEC08 acceptance uses a server-side
current review, atomic nonce consumption and a unique voter/election participation
primary key. SEC-09 authorisation consumption joins this same transaction. SQLite
write transactions serialize acceptance and admin writes; a failed transaction
cannot leave an accepted ballot or permanently consumed permission/review behind.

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
| VotingAuthorisation | SEC-09: one current voter/election permission; bearer/session digests, server issue/expiry seconds and active/consumed/revoked state; no ballot link |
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
| POST | `/voter/elections/<id>/confirm` | Verify review, CSRF and SEC-09 authorisation; atomically accept ballot |
| GET | `/voter/elections/<id>/confirmation` | Confirm recorded vote |

Role-specific routes perform simple login/role checks. Missing resources return
404; the wrong role returns 403. Ballot routes additionally enforce SEC-01,
returning 403 for eligibility denial or 503 when registry reads fail. This is
an election-specific control, not a full RBAC redesign.

## Run tests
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

**Forgot password?** uses the account's current unused authenticator code and a
compliant replacement password; there is no email recovery. Five failed reset
attempts within ten minutes temporarily block that username's reset flow.

For a lost authenticator, an operator can run `mfa-reset USERNAME`. This removes
MFA enrolment so a user who still knows their password can set it up again. It
does not recover a forgotten password when both factors are lost.

## Voter and administrator workflows

### Voter

1. Use a demo voter, or register with an unclaimed synthetic card and its code.
   A new username must match the registry profile's full name after Unicode,
   case and whitespace normalisation.
2. Complete password/MFA requirements. Registration/card linking does not grant
   election eligibility; an administrator must approve the selected election.
3. Open an election. The server checks the current registry and approval before
   exposing the ballot and again during review/acceptance.
4. Rank **every** candidate once from 1 to N. Select **Review ballot**, inspect the
   authenticated ranking, then select **Confirm vote**. Review alone is not a vote.
5. Save the receipt shown on initial confirmation. Later confirmation is generic
   and cannot recover that receipt using voter identity.
6. Use **Verify a Ballot Receipt** for recording status, or view verified results
   after an administrator closes and explicitly publishes the election.

The frontend helps prevent duplicate ranks; the backend remains authoritative.
An already accepted participation prevents another ballot. Failed acceptance
rolls back the participation claim, preferences, evidence and review changes.
A newer review supersedes an older review for the same voter/election.

### Administrator

1. Log in with MFA and a compliant password.
2. Create a draft election and add candidates. Candidate additions stop after
   the first accepted ballot.
3. Review voter cards and approve/revoke eligibility for that election through
   **Manage voters**. Age, citizenship and active/enrolled rules still apply.
4. Request an election status change. A different administrator approves or
   rejects it through **Approvals**; the requester cannot approve their own change.
5. Inspect verified provisional results. Close through the same two-admin flow.
6. Select **Publish Results** for a closed election. Stored-ballot verification,
   tally validation and result-package certification run before release.
7. Review **Audit log** and **Security alerts** as needed.

Create a second local administrator interactively; the command prompts for a
compliant password rather than accepting it on the command line:

```bash
python -m flask --app evp create-admin demo-admin2
# Docker alternative:
docker compose run --rm --no-deps web python -m flask --app evp create-admin demo-admin2
```

Use separate browser profiles/private windows for two-admin demonstrations.
Voter eligibility approval and dual approval of election status are separate
workflows. Only status changes require two administrators; other admin operations
retain their own permission/business rules.

## Preferential counting

This is full preferential, single-winner instant-runoff counting with a dynamic
candidate count. A ballot must contain the complete candidate set exactly once.
One- and two-candidate elections use the same validation/counting path; rounds
are not hard-coded to three candidates.

1. Count each ballot for its highest-ranked remaining candidate.
2. Declare a winner with **more than half** of the votes; exactly half is insufficient.
3. Otherwise eliminate one lowest candidate and transfer ballots to their next
   remaining preference, repeating for as many rounds as necessary.
4. When lowest candidates tie, compare their **original second-preference totals
   across all ballots** and eliminate the tied candidate with the fewest.
5. If still tied, a closed election uses a persisted random elimination priority.
   Refreshes reuse it. Open/draft provisional results remain unresolved when a
   draw would be required.

Each round records counts, eliminations and tiebreak information. This is the
project's selected rule, not a claim to implement a jurisdiction's statutory
counting method. See [the voting service](evp/services/voting.py),
[preferential tests](tests/test_preferential.py) and [tiebreak tests](tests/test_tiebreak.py).

## Implemented controls

The table describes current implementation paths, not an independent security
certification or blanket closure of every acceptance criterion.

| Requirement | Current implementation and reference |
| --- | --- |
| SEC01 eligibility | Verified synthetic card links, demographic rules, election-specific authority and admin approval; details below |
| SEC02 duplicate votes | SQLite writer serialization, atomic review consumption and unique participation; [design](SEC02_DESIGN.md) |
| SEC03 MFA | TOTP for voters/admins, first-login enrolment and accepted-step replay rejection; [service](evp/services/mfa.py) |
| SEC04 access control | Central explicit endpoint/method permissions, deny by default; [policy and route inventory](SEC04_POLICY.md) |
| SEC05 sessions | Server-managed 3-minute admin / 10-minute voter inactivity and credential-bound sessions; [guide](docs/SEC05.md) |
| SEC06 / SEC07 identity and metadata | Shared anonymous ballot schema, separate participation and completed-review cleanup; [SEC06 design](SEC06_DESIGN.md), [SEC07 report](docs/security/SEC07-security-report.md) |
| SEC08 ballot integrity | Authenticated review/confirmation, atomic acceptance and stored verification before counting; details below |
| SEC10 transport | Explicit verified TLS deployment and plaintext rejection/redirect policy; [operations](docs/security/SEC10-operations.md) |
| SEC11 storage | Optional SQLCipher for both binds, independent keys and verified offline conversion; [operations](docs/security/SEC11-operations.md), [report](docs/security/SEC11-security-report.md) |
| SEC12 audit | HMAC-linked entries/head, append-only triggers and verification; [service](evp/services/audit.py) |
| SEC13 dual approval | Two different admins for status changes; [service](evp/services/approvals.py) |
| SEC14 monitoring | Audit-driven threshold alerts with admin acknowledgement; [service](evp/services/monitoring.py) |
| SEC15 tally validation | Recalculation/comparison before publication; limitations below |
| SEC16 result packages | Canonical result payload authenticated using shared-key HMAC-SHA256; limitations below |
| SEC17 release | Explicit admin publication for closed elections; [service](evp/services/voting.py) |
| SEC18 receipts | One-time opaque receipt delivery and public recording-status check; details below |
| SEC19 availability | Development Nginx limits, Gunicorn workers, health probes and bounded SQLite waits; [integration](docs/sec19/INTEGRATION.md) |
| FEA-005 password recovery | Existing authenticator code, password policy, CSRF and session invalidation; [service](evp/services/password_reset.py) |

### SEC-01 — Voter Authentication and Eligibility Validation

Authentication and election eligibility are separate. Ballot access requires all
of the following, read from current server-side records:

- An authenticated voter linked to a verified synthetic card.
- An active, enrolled elector with a known profile marked as a citizen and aged
  18 or older.
- A positive registry decision for the selected election.
- Administrator approval matching the voter, election and current card.

Missing/negative records deny access; unavailable registry reads deny access with
503. Registration may verify a minor's or non-citizen's card but does not make
them eligible. Admin approval cannot override demographic/active/enrolled rules.
Positive admin review updates the simulated registry grant and separate
application approval; it cannot override those demographic or enrolment checks.
Age is derived from DOB using the UTC calendar date, not a stored age or browser
claim. The February 29 rule is March 1 in non-leap years.

Card references use `DEMO-ELECTOR-NNN`; public demonstration codes use
`DEMO-ONLY-card-NNN`. Names/DOBs are fictional and defined in
[demo_citizens.py](evp/demo_citizens.py). New registration must use the matching
full-name username. For example, card `004` belongs to **Amelia Patel**, and card
`010` to **Chloe Anderson**. Existing/demo usernames are preserved.

Useful scenarios: cards `006`/`009` are underage, `013`/`025` are non-citizens,
`020` is unenrolled and `021` is inactive. Eligible adult cards still require an
explicit per-election grant/approval. In plaintext mode, inspect
`citizen_registry_overview` in the registry file; its `eligible` value covers
registry rules only, not the separate application approval.

| SEC01 acceptance criterion | Evidence |
| --- | --- |
| AC1 eligible voter can vote | [eligibility route tests](tests/test_eligibility_routes.py) |
| AC2 incorrect credentials denied | [authentication tests](tests/test_auth.py), [security tests](tests/test_eligibility_security.py) |
| AC3 ineligible voter denied | [eligibility route tests](tests/test_eligibility_routes.py) |
| AC4 election-specific authority consulted | [eligibility service](evp/services/eligibility.py), [security tests](tests/test_eligibility_security.py) |
| AC5 client claims cannot grant authority | [security tests](tests/test_eligibility_security.py) |
| AC6 missing mapping/elector denied | [service tests](tests/test_eligibility_service.py), [route tests](tests/test_eligibility_routes.py) |
| AC7 direct requests retain guards | [security tests](tests/test_eligibility_security.py) |
| AC8 integrated flows preserved | Full test suite with isolated, explicitly authorised fixtures |

### SEC07 / SEC08 ballot lifecycle

Submission reviews bind the election, voter, browser session, complete ranking,
candidate metadata, expiry and nonce using purpose-separated HMAC-SHA256 keys.
Strict canonical JSON and schema validation reject duplicate/unknown fields,
invalid integer types and malformed inputs. This authenticates application-issued
content; it is not encryption or a personal voter signature.

Candidate integrity covers IDs, election membership, names, descriptions and
display order. Changing candidate meaning invalidates reviews and existing
stored-ballot verification. Reviews last five minutes; canonical payloads are
limited to 64 KiB and 1,000 candidates, and voter POST bodies to 256 KiB.

Acceptance rechecks authority/state while holding the application write lock.
The transaction stores participation, an independently random 256-bit ballot ID,
first choice, full preferences and minimal v3 evidence, then deletes the completed
review. The ballot/evidence has no voter ID, acceptance timestamp, IP, session or
review nonce. Participation contains only the voter/election pair, without a
ballot reference or timestamp. Pending reviews remain voter/session-bound but
store digests rather than rankings.

Before further review/acceptance and before admin/voter counting or publication,
stored ballots are verified from current records. First-choice totals and rounds
come from the same verified set. A failed ballot blocks the election tally;
there is no raw-count fallback or silent removal of the failed ballot.

| Failure | Application response |
| --- | --- |
| Missing/modified/expired/superseded review | Generic 400; nothing accepted |
| Eligibility denied | 403; no ballot authority |
| Closed election or duplicate accepted participation | 409 |
| Stored ballot/candidate integrity failure | 409; no unverified totals or winner |
| Oversized voter request | 413 |
| Missing keys, failed storage or lock pressure | Generic 503; no false success |

Integrity failure events use allowlisted reasons and omit voter identity, source
IP, ballot choices, payloads, nonces and tags. An independent sanitized event
stream remains available when database audit persistence fails. Login/admin audit
events retain their separately defined identity/IP fields. Voter responses use
`no-store` and `no-referrer`; acceptance clears the ballot binding while preserving
valid login/MFA. There is no ballot local/session storage or remember-me flow.

### Audit, monitoring and publication

SEC12 chains audit entries and the chain head using HMAC-SHA256. SQLite triggers
reject audit UPDATE/DELETE; verification detects supported tampering even when
those triggers are removed. Keep audit keys stable. It does not detect restoring
a complete older database and matching head without an external anchor.

SEC14 applies fixed ten-minute audit thresholds to login, MFA, access-denial,
self-approval and password-reset failures. Alerts are shown to administrators and
can be acknowledged. They are not an external notification service or universal
account lockout.

SEC15 compares winner, total and rounds with a second calculation over reloaded,
verified ballots before release. Both calculations use the same counting
function; this is not an independently implemented tally engine. A mismatch
blocks the publication attempt and requires investigation.

SEC16 authenticates canonical result packages with a shared-key HMAC. This is
not a public-key digital signature or publicly independent verification. Release
creates/verifies the package; voter results reject an invalid existing package.
Compatibility currently permits absent certificates on historical released
results, and package contents are not compared against a newly computed tally by
the certificate verifier. SEC08 ballot verification still gates the displayed
results. See [result certification](evp/services/result_certification.py) and
[its tests](tests/test_result_integrity.py).

Closing an election does not publish it. SEC17 requires a separate authorised
release action after closure and verification. Published result pages require
voter authentication; the receipt-verification page is public.

### FEA-004: Published Results Presentation

The voter results interface (`/voter/elections/<id>/results`) provides a clear, structured presentation of certified election outcomes:
- **Status & Turnout Badges**: Displays official `"Certified & Published"` status alongside verified ballot totals, election status, and Instant-Runoff counting metrics.
- **Winner Hero Card**: Prominently highlights the officially elected candidate upon majority declaration.
- **Vote Share Indicators**: Includes dynamic percentage progress bars across both the First-Preference tally and each Instant-Runoff elimination round.
- **Print & Export Utility**: Enables voters to print or export an official verified record of election outcomes.
- **Verification Tests**: Automated presentation tests are located in [tests/test_results_presentation.py](tests/test_results_presentation.py).

### Receipts

New ballots receive a random 32-character hexadecimal receipt, delivered once in
the confirmation URL fragment. JavaScript displays it and removes the fragment
from browser history. It is not stored in the login cookie, participation row,
localStorage or sessionStorage. Save it immediately: a later confirmation cannot
retrieve it through voter identity.

Public `/voter/verify` checks a supplied code against verified stored ballots,
without showing identity, ranking, election labels or time. Historical ballots
may have NULL receipts; startup never invents them. Receipt mapping is outside
the v3 semantic ballot MAC. Recording-status lookup does not independently prove
receipt mapping authenticity, voter intent or inclusion in a published tally.

## TLS deployment

The local secured configuration uses Caddy HTTPS → verified Gunicorn HTTPS.
It requires TLS 1.2+, validates CA/hostname/expiry, rejects untrusted forwarding
claims and enables Secure/HttpOnly cookies and HSTS while preserving other
cookie defaults. Plaintext GET/HEAD redirects to the fixed HTTPS root, discarding path/query; plaintext
writes are rejected. No HTTP request is forwarded to the application.

<a id="sec10-increment-3-verified-https-gateway-and-secured-compose"></a>

### Standalone secured Compose

Always use `compose.secure.yaml` explicitly; do not combine it with the ordinary
HTTP Compose file. The TLS-only stack defaults to `instance/docker/`, so stop any
other stack using that pair or choose a separate `SEC10_INSTANCE_DIR` first.

Generate disposable local certificates only into a new certificate directory:

```bash
python scripts/generate_tls_certs.py
```

The default output is `local-certs/`, with `ca/`, `app/` and `gateway/` material.
No system/browser trust is installed. Keep the CA private key outside containers;
each service mounts only its own leaf key/certificate and the public CA.
For browser use, configure the test hostname and trust explicitly as described
in the [SEC10 operations guide](docs/security/SEC10-operations.md).

For compatible existing storage or a fresh demonstration pair:

```bash
docker compose -f compose.secure.yaml build app
docker compose -f compose.secure.yaml run --rm --no-deps app python -m flask --app evp init-db
# Optional for a fresh synthetic demonstration:
docker compose -f compose.secure.yaml run --rm --no-deps app python -m flask --app evp seed-demo
docker compose -f compose.secure.yaml up --build -d
```

Only Caddy publishes loopback ports: HTTPS 5443 and HTTP landing/rejection 5080.
The app's TLS port 5444 is internal. The configured external origin is fixed at
`https://evp.test:5443`; changing only `.env` does not retarget all hostnames/ports.
`SEC10_CERT_DIR` and `SEC10_INSTANCE_DIR` select host certificate/data directories.
The server does not automatically initialise or seed data.

```bash
curl --noproxy '*' --cacert local-certs/ca/ca.crt \
  --resolve evp.test:5443:127.0.0.1 -i https://evp.test:5443/login

docker compose -f compose.secure.yaml down
```

Staging/production need their own hostname, trusted certificates, issuance,
renewal and deployment configuration. The local test CA is not for those
systems. A hosting provider's browser HTTPS does not by itself establish verified
encryption on the gateway-to-application connection. See
[SEC10 operations and threat boundaries](docs/security/SEC10-operations.md) for
standalone listener commands and certificate checks.

## Encrypted storage

`STORAGE_ENCRYPTION_MODE=sqlcipher` encrypts both complete database files using
SQLCipher 4. Default `plaintext` mode remains readable by ordinary SQLite and
does not satisfy SEC11. Password hashing and SEC08/SEC12 HMACs remain separate
controls; encryption does not replace them.

| Setting | Meaning |
| --- | --- |
| `STORAGE_ENCRYPTION_MODE` | Exact `plaintext` or `sqlcipher` |
| `STORAGE_APPLICATION_KEY_FILE` | Absolute application-key file path |
| `STORAGE_REGISTRY_KEY_FILE` | Absolute separate registry-key file path |
| `STORAGE_ALLOW_CREATE` | Default `false`; allow only deliberate initial creation of a new pair |

Each key file contains an independent random 32-byte key as 64 lowercase hex
characters, optionally one newline. Keep owner-readable files outside source/data
directories and separately protected from backups. Never reuse Flask, ballot or
audit keys. Keys are not stored in connection URLs or database records.

Each encrypted connection applies its key before schema access and checks native
encryption; there is no plaintext fallback. Wrong keys, missing/empty files or
unavailable support fail closed. Startup validates the schema/key, not every data
page. SQL echo/custom connection overrides are rejected, temporary data stays in
memory, and protected WAL/journal page content is encrypted. Filesystem metadata
and authorised plaintext in process memory remain outside that protection.

For **new local stores**, use an existing dedicated data directory and separate
key files, set both database URLs to new paths, and enable creation only for
initialisation. Return `STORAGE_ALLOW_CREATE=false` afterward. Never use creation
to replace a missing companion store or bypass a wrong-key error.

### TLS with encrypted Compose storage

Use both the standalone secured file and its encrypted overlay:

```bash
docker compose -f compose.secure.yaml -f compose.encrypted.yaml up --build -d
```

Required host settings:

```text
SEC11_INSTANCE_DIR=/absolute/path/to/initialised-encrypted-pair
SEC11_APPLICATION_KEY_FILE=/absolute/path/outside-data/application.key
SEC11_REGISTRY_KEY_FILE=/absolute/path/outside-data/registry.key
```

The data directory must contain `application.sqlite` and `registry.sqlite`.
Prepare it through verified offline conversion or explicit new-pair creation in
the [SEC11 operations guide](docs/security/SEC11-operations.md). The overlay mounts
the two keys read-only into the app, gives the gateway no storage keys/data,
disables automatic creation, and does not seed/reset/convert at startup. It uses
the same gateway ports as TLS-only Compose; select one configuration for them.

SEC19 health/structural checks use keyed native read-only connections in encrypted
mode. Both initial and replacement pooled connections retain the configured busy
timeout. Missing/corrupt stores return redacted unavailable results without
creating replacements. See the [SEC11 security report](docs/security/SEC11-security-report.md)
for implementation, boundary tests and platform evidence.

## Data maintenance and migrations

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
voter/election, even if an old signed cookie is replayed. Confirmation accepts exactly
the payload, tag, separate CSRF token and SEC-09 authorisation token, revalidates
them and checks current eligibility/candidate state.

Confirmation atomically consumes the current nonce and SEC-09 authorisation,
and writes Vote, ordered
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
Back up both stores consistently and keep existing application, ballot and audit
keys before a schema/storage change. SQLite WAL may contain committed data not yet
in the main file; copying only a live main file is not a reliable backup.
Use the [offline backup/restore procedure](docs/security/SEC11-operations.md).
Two files do not provide distributed atomic commits for registry provisioning.

### Commands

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

### Legacy ballot schemas

`create_all()` is not a general schema migration. `init-db`, `seed-demo` and
development Compose startup reject legacy identity-bearing/incompatible ballot
layouts instead of silently anonymising or re-signing them. Direct Flask/TLS
startup does not perform that compatibility upgrade/check; run `init-db` before
serving updated code. SEC06 uses the shared SEC07 `Vote` schema and migration; earlier
parallel SEC06 `ballot*` layouts require a separately reviewed conversion.

With writers stopped, both stores backed up and original verification keys
available:

```bash
python -m flask --app evp migrate-sec07
# Only after a successful check:
python -m flask --app evp migrate-sec07 --apply
python -m flask --app evp init-db
python -m flask --app evp verify-ballots
python -m flask --app evp audit-verify
```

The supported migration verifies known signed SEC08 v2 full ballots, preserves
rankings/participation and existing opaque receipts, creates minimal v3 evidence,
and clears pending/consumed reviews atomically. It rejects unsigned/single-choice
ballots, invalid evidence and unsupported dependencies; missing preferences cannot
be inferred. Running on a current schema is a no-op, not ballot verification.
See [SEC06 operations](docs/SEC06-operations.md) and the
[SEC07 report](docs/security/SEC07-security-report.md) for limits and recovery.

### Plaintext-to-encrypted conversion

Keep the source configuration in plaintext mode, stop writers, retain consistent
backups and configure the two independent storage key files. Use a new destination
under an existing parent directory:

```bash
python -m flask --app evp encrypt-storage --destination /absolute/path/to/new-encrypted-pair
# Only after successful verification, with writers still stopped:
python -m flask --app evp encrypt-storage --destination /absolute/path/to/new-encrypted-pair --apply --writers-stopped
```

Successful output contains both encrypted files and `VERIFIED.json`. Sources are
retained; the command does not change `.env`, switch URLs or restart services.
An incomplete pair/absent marker is not usable. Manual cutover changes both URLs
and storage mode together, keeps creation disabled, and verifies ballots/audit
before reopening. Follow the full [conversion/cutover guide](docs/security/SEC11-operations.md);
do not repair suspect evidence by re-signing it. Existing plaintext backups and
obsolete copies are not encrypted or erased by conversion.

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

## Tests and continuous integration

Run from an activated environment with `requirements-dev.txt` installed. Native
TLS tests also need OpenSSL on PATH and permission to bind loopback sockets; use
the Linux Docker environment when the host cannot run those tests. Some Compose
configuration checks skip when the Docker CLI is unavailable.

```bash
python -m pytest -q tests/
```

Tests isolate **both** database binds and explicitly provision authority for
successful voter scenarios. Helpers submit real CSRF tokens and perform reviewed
ballot acceptance; they do not bypass the production gates. Test credentials/keys
are synthetic. Shared login helpers complete MFA for voters and administrators.

Frontend regressions need Node.js but no npm install or build step:

```bash
node --test tests/frontend/*.test.cjs
```

Real TLS/encrypted deployment checks require Docker, Compose and OpenSSL, and are
opt-in locally:

```bash
SEC10_DOCKER_TESTS=1 python -m pytest -q tests/test_gateway_tls.py tests/test_transport_live_workflows.py
SEC11_DOCKER_TESTS=1 python -m pytest -q tests/test_storage_live_workflows.py
```

These fixtures use temporary databases, synthetic keys/certificates, unique
projects and ephemeral loopback ports, then remove their own deployments. They
do not use an existing `.env` or development database. An ordinary suite's skipped
live cases do not demonstrate successful TLS deployment.

The SEC19 real-proxy ballot test and load profiles use their documented disposable
Compose configurations, with no development database mount. Follow
[the proxy test guide](docker/nginx/README.md) and [load tool guide](tools/README.md);
never opt those tests into a shared development instance. Load figures are scoped
to their recorded workloads, not national-scale voting or DDoS capacity.

[EVP Tests](.github/workflows/tests.yml) runs on push, pull request, merge group and
manual dispatch, using Ubuntu 24.04 and Python 3.14. All three jobs pin
`ubuntu-24.04` to avoid an automatic OS release change through `ubuntu-latest`;
moving to another Ubuntu release requires an explicit workflow update and CI
verification.

| Stable job name | What it runs |
| --- | --- |
| `Pytest` | Entire `tests/` directory, including native SQLCipher regressions |
| `SEC10 TLS integration` | Real gateway TLS and protected workflows with Docker |
| `SEC11 encrypted storage integration` | Real encrypted storage through both TLS hops |

Add `tests/test_*.py` / `test_*` tests with feature changes; discovery is automatic.
Branch protection and required checks are maintainer-controlled GitHub settings;
a workflow's existence does not configure them. Historical test totals/platform
evidence belong in the feature reports, not as a permanent repository-wide count.
The existing SQLAlchemy reserved-`metadata` warning is recorded in those reports.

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

- Synthetic registry and public demo credentials only; no real identity proofing
  or external electoral-roll integration.
- Identity-separated storage removes direct ballot identity metadata. The server
  observes submissions, and timing, backups and transaction observations can still
  correlate activity; this is not complete ballot secrecy or end-to-end voting.
- SEC08 authenticates reviewed/stored ballots, not voter intent. Coordinated
  deletion/whole-database rollback, compromised keys/processes and saved-draw
  tampering remain outside the per-ballot guarantee.
- Default development transport/storage is plaintext. SQLCipher protects files
  without their keys, not authorised process memory, plaintext exports or old
  backups. Key rotation, online backup and automated SEC20 recovery are not
  implemented by this increment.
- Two SQLite files do not provide distributed atomic registry updates. SQLite
  remains a single-writer database; local load results are not production capacity.
- CSRF protection exists on specific forms; application-wide coverage, broader
  SEC09 authorisation, universal account lockout and additional session lifecycle
  controls are not implied by the implemented features.
- Result HMAC authentication and receipt lookup have the explicit limits above;
  neither provides public independent end-to-end verification.
- Only selected sensitive changes require two administrators. There is no general
  schema migration framework, scheduled election lifecycle or complete production
  operations/security certification. Normal Flask/Jinja escaping remains enabled.

## Detailed guides

| Guide | Content |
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


## SEC-20 critical-service and election-data recovery

SEC-20 recovery is documented in [the recovery guide](docs/sec20/README.md),
including [AC1–AC15 traceability](docs/sec20/README.md#acceptance-criteria-and-traceability),
exact backup/restore commands, RPO/RTO observations and the
[isolated manual demonstration](docs/sec20/DEMONSTRATION.md).
Default Compose now includes a single backup worker and independent backup volume.
Normal `down` preserves recovery sets; `down -v` deletes that named backup volume.
Restore always targets a fresh directory; switching both live mounts is an offline
operator step. No backup encryption or production disaster recovery is claimed.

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
| [SEC02 design](SEC02_DESIGN.md) | Duplicate prevention, concurrency and traceability; current SEC07 participation schema supersedes historic Vote-index guidance |
| [SEC04 policy](SEC04_POLICY.md) | Permission matrix, complete route inventory and checks |
| [SEC05 guide](docs/SEC05.md) | Inactivity/session lifecycle and verification |
| [SEC06 design](SEC06_DESIGN.md) and [operations](docs/SEC06-operations.md) | Shared identity-separated storage and supported upgrade boundary |
| [SEC07 report](docs/security/SEC07-security-report.md) | Metadata inventory, cleanup and integration evidence |
| [SEC10 operations](docs/security/SEC10-operations.md) | TLS threat model, certificates, deployment and failure checks |
| [SEC11 operations](docs/security/SEC11-operations.md) and [report](docs/security/SEC11-security-report.md) | Encryption, offline conversion, backup/restore and acceptance evidence |
| [Nginx/proxy guide](docker/nginx/README.md) | Development workers, request limits, health and disposable proxy test |
| [SEC19 integration](docs/sec19/INTEGRATION.md) and [measurements](docs/sec19/README.md) | Integration constraints and workload-scoped results |
| [Load tools](tools/README.md) | Disposable load profiles and aggregate verification |

Local ignored planning notes are not required to follow these tracked guides.
