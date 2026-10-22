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

The login implementation is provisional. This baseline must not be described as
a secure voting system.

## Technology stack

Python, Flask, Flask-SQLAlchemy / SQLAlchemy, SQLite, Jinja templates, Bootstrap
via CDN, and pytest. There is no Node.js build step or separate API service.
Passwords use Werkzeug's password hashing helpers; application secrets come from
local environment configuration. Forms use ordinary Flask request handling.

Verified locally with Python 3.14.5 and in Docker with Python 3.14.8. Use
Python 3.11 or newer; other versions have not been exercised in this baseline. Runtime dependencies are pinned in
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
│   ├── models.py              # User, Election, Candidate, Vote, AuditLog, AuditChainHead
│   ├── cli.py                 # init-db, seed-demo and audit-verify
│   ├── auth/                 # Voter registration, login, logout, basic role navigation
│   ├── admin/                # Election management and results
│   ├── voter/                # Dashboard, selection, confirmation
│   ├── services/voting.py     # Small vote submission operation
│   ├── services/audit.py      # SEC12 tamper-evident audit log
│   ├── services/mfa.py        # SEC03 authenticator codes for admins
│   ├── templates/            # Base, errors, auth/, admin/, voter/
│   └── static/css/style.css
├── tests/                    # Isolated SQLite functional tests
└── instance/                 # Generated local SQLite data; Git-ignored
```

Choose **OPTION A — Docker** or **OPTION B — local Python environment**.
You do not need both.

## Quick Start with Docker

**OPTION A.** Prerequisites: Git and Docker Desktop, which includes Docker
Compose. Start Docker Desktop before running commands. On Windows, use Linux
containers. **Python does not need to be installed on your computer.**

1. Clone the group repository and change into `SSS-A3-G24-EVP`.
   Until this baseline is merged, use the maintainer's baseline branch when
   cloning: `git clone --branch foundation/baseline-prototype <repository-url>`.
   Replace `<repository-url>` with the group's repository URL.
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

4. Start the application:

   ```bash
   docker compose up --build
   ```

5. Open <http://localhost:5056> after the startup log shows Flask is running.

The first startup creates the SQLite tables and seeds the existing demo data.
Use these **DEMO-ONLY** accounts:

| Role | Username | Password |
| --- | --- | --- |
| Administrator | `demo-admin` | `DEMO-ONLY-admin` |
| Voter | `demo-voter1` | `DEMO-ONLY-voter1` |
| Voter | `demo-voter2` | `DEMO-ONLY-voter2` |

The example election has Alex Example, Blair Example, and Casey Example.

### How the Docker option works

One service, `web`, uses the official `python:3.14-slim` image, matching the
baseline's tested Python minor version. Runtime dependencies are installed from
`requirements.txt`. Compose builds the Dockerfile's `development` target, which
also installs `requirements-dev.txt` and copies the existing tests. There are no
extra OS packages, database servers, or production web servers.

Startup runs the existing `init-db` and `seed-demo` commands, followed by Flask
bound to `0.0.0.0:5056`, with debug mode off. Repeated startup preserves existing
demo records and votes. Compose reads `SECRET_KEY` from the local `.env` (or shell
environment); the file itself is not copied into the image. A blank or missing
secret produces a clear Compose configuration error.

Compose sets `DATABASE_URL=sqlite:///evp.sqlite` to keep SQLite at
`/app/instance/evp.sqlite`, using Flask's existing path behavior. The host folder
`./instance/docker` is bind-mounted at `/app/instance`, so the same database is
visible in VS Code at **`instance/docker/evp.sqlite`**. Docker creates the host
folder on first startup if it does not exist. The folder remains Git-ignored and
excluded from image builds.

Local Python still uses `instance/evp.sqlite`; Docker uses the separate
`instance/docker/evp.sqlite`. They are independent databases.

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

Containers are removed; the host database at `instance/docker/evp.sqlite` is preserved.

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
longer clears it.** To intentionally reset Docker accounts, elections, candidates,
and votes, stop the app and use the existing CLI reset command:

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

Resetting deletes all local accounts, elections, candidates, and votes.
`create_all()` does not migrate an existing schema. Future model changes will
need a deliberate migration approach or a reset of disposable demo data.

## DEMO-ONLY credentials

**These are public, fake development credentials for local demonstration only.**
Never use them for real accounts or a deployed application.

| Role | Username | Password |
| --- | --- | --- |
| Administrator | `demo-admin` | `DEMO-ONLY-admin` |
| Voter | `demo-voter1` | `DEMO-ONLY-voter1` |
| Voter | `demo-voter2` | `DEMO-ONLY-voter2` |

`seed-demo` creates an open election called **Demo: Student Representative**, with
three fictional candidates: Alex Example, Blair Example, and Casey Example.
It initially has zero votes.

Repeating the seed command preserves existing demo accounts, election status,
candidates, and votes. It does not reset passwords or restore edited demo data.
It identifies the demo election by its title and creator; use a database reset
if you need a pristine demo. Demo passwords are stored as hashes, not plaintext.
Public password strings in the seeding code are intentionally demo-only.

Since SEC03, every demo account needs an authenticator app. The first login of
each account shows a QR code to scan; see the SEC03 section below.

## Run the application

For local Python, with `SSSA3` active:

```bash
python -m flask --app evp run --debug
```

Open <http://127.0.0.1:5000>. Debug mode and Flask's development server are for
local demonstration only.

## Voter workflow

Register → Login → Voter Dashboard → Vote

Self-registration creates a demonstration voter account only. It does
not perform real-world identity or voter-eligibility verification.

1. From the login page, select **Register as Voter** and enter a unique username
   (1–80 characters), password, and matching password confirmation. All
   self-registered accounts receive the voter role.
2. After successful registration, log in with the new credentials. Alternatively,
   log in as either existing demo voter.
3. View the voter dashboard listing currently open elections.
4. Open an election and read its candidate descriptions.
5. Rank every candidate from 1 to N, using each rank once, and select **Review ballot**.
6. Check the reviewed order, then select **Confirm vote** within five minutes.
7. Receive the confirmation page and return to the dashboard.

The dashboard marks elections already voted in. SEC08 acceptance uses a server-side
current review, atomic nonce consumption and a unique voter/election evidence
constraint. SQLite write transactions serialize acceptance and admin writes; a
failed transaction cannot leave an accepted ballot or consumed review behind.

## Administrator workflow

1. Log in as `demo-admin`.
2. View all elections from the admin dashboard.
3. Create an election, initially in draft status.
4. Add candidates/options and descriptions.
5. Change its status to open when it has at least one candidate.
6. Log out, demonstrate voting as a voter, then log back in as the admin.
7. View first-choice totals, instant-runoff rounds, eliminations, winner or unresolved tie, and status.
8. Change the status to closed to remove it from the open-election listing.

The baseline allows all changes between draft, open, and closed, including
reopening. Candidate additions are allowed in any status until the first ballot is recorded; afterwards the candidate set is fixed. Status changes do not
clear existing votes. There are no scheduled opening times, candidate editing or
deleting, election deletion, or account-management screens.

## Models and ordinary business rules

| Model | Fields / relationships |
| --- | --- |
| User | ID, unique username, password hash, voter/admin role, creation time; created elections and votes |
| Election | ID, title, description, draft/open/closed status, creator, creation time; candidates and votes |
| Candidate | ID, election, name, description, display order; recorded votes |
| Vote | ID, voter, election, first-choice candidate (retained for compatibility), creation time; ordered preferences |
| VotePreference | ID, ballot, candidate, rank; unique candidate and rank per ballot |
| BallotReview | SEC08: one current review per voter/election; nonce and payload digests, binding, expiry, consumption |
| BallotIntegrity | SEC08: accepted ballot evidence; authenticated payload/tag, key/version and unique voter/election/nonce |
| AuditLog | SEC12: sequence, time, actor, action, outcome, target, details, source IP, previous hash, entry hash |
| AuditChainHead | SEC12: single row with the latest sequence, latest hash and its MAC |
| MfaCredential | SEC03: user, authenticator secret, confirmed flag, last used time step |

All voters can participate in open elections accepting full preferential ballots.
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
stop the app, back it up, then run `python -m flask --app evp init-db` to create the
new `vote_preference` table before restarting. Docker initializes it on startup
after `docker compose up --build`. Existing single-choice votes are preserved:
their elections cannot accept protected ballots or publish unverified counts or
a preferential winner. Create a new election; missing preferences cannot
be inferred. No reset is required.

Vote records directly link voter identities to their selections. This is
intentional for the baseline and must be revisited if ballot secrecy is selected
as a future requirement. The legacy `vote` table itself has no voter/election unique constraint. New SEC08
acceptance requires a matching evidence row whose voter/election pair and nonce
digest are unique, and serializes eligibility checks with acceptance. Raw unsigned
service calls are rejected.

## Routes

| Methods | Path | Purpose |
| --- | --- | --- |
| GET | `/` | Redirect to login or the user's dashboard |
| GET, POST | `/login` | Provisional login |
| GET, POST | `/register` | Create a demonstration voter account |
| GET, POST | `/mfa` | SEC03 admin verification code after the password |
| GET, POST | `/mfa/setup` | SEC03 first-time authenticator setup (QR code) |
| POST | `/logout` | Logout |
| GET | `/admin/` | Admin dashboard |
| GET, POST | `/admin/elections/new` | Create election |
| GET | `/admin/elections/<id>` | Manage election |
| GET, POST | `/admin/elections/<id>/candidates/new` | Add candidate |
| POST | `/admin/elections/<id>/status` | Change status |
| GET | `/admin/elections/<id>/results` | Results |
| GET | `/admin/audit` | SEC12 audit log and integrity check |
| GET | `/voter/` | Open elections dashboard |
| GET, POST | `/voter/elections/<id>` | Candidate display and authenticated ballot review |
| POST | `/voter/elections/<id>/confirm` | Verify review and atomically accept ballot |
| GET | `/voter/elections/<id>/confirmation` | Confirm recorded vote |

Role-specific routes perform simple login/role checks. Missing resources return
404; the wrong role returns 403. These support baseline navigation, not an
advanced authorization framework.

## Run tests

```bash
python -m pytest -q
```

Tests use temporary SQLite files independent of `instance/evp.sqlite`. Coverage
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

## SEC03 Multi-Factor Authentication for Privileged Users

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
- Ballot selections are linked directly to voter identities.
- Advanced security controls have not yet been implemented.
- The application is for local development/demonstration only.
- It must not be treated as a production voting system.
- SEC08 authenticates reviewed submissions and verifies stored ballots before
  tallying; it does not detect deletion of a complete ballot/evidence pair or a
  rollback of the whole database.
- Forms do not have CSRF protection at this stage.
- Election status and candidate management are deliberately permissive.
- There are no schema migrations yet.

Intentionally deferred controls include password policies and recovery,
lockout, rate limiting, advanced session management and RBAC, CSRF protection,
security headers, security monitoring, ballot secrecy/anonymity,
encrypted ballots or storage, vote signatures, cryptographic integrity,
tamper-evident records, anti-replay mechanisms, secure token architecture, and
other SEC-XX requirements. Normal Flask/Jinja defaults remain in place,
including template escaping; they have not been deliberately disabled.

## SEC08 reviewed ballot acceptance — issue #15

SEC08 now covers preparation and final acceptance. The UI requires **Review ballot**
then **Confirm vote**. Preparing a review creates no accepted Vote. Its authenticated
payload is rendered in rank order, bound to the voter, session, election and current
candidate IDs, names, descriptions, display orders and election membership. A new review replaces the older server-side review for that
voter/election, even if an old signed cookie is replayed. Confirmation accepts only
the payload and tag, revalidates them and checks current eligibility/candidate state.

Confirmation atomically consumes the current nonce and writes Vote, ordered
VotePreference rows and BallotIntegrity evidence. Evidence has unique voter/election
and nonce-digest constraints. An unsigned direct `cast_vote` call is rejected. Errors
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
