# SSS-A3-G24-EVP

Secure software systems_Secure Electronic Voting Platform - Assignment 3 Group 24

**Electronic Voting Platform — Assignment 3 — Group 24**

A small local Flask application providing the common functional foundation for
future security work. Voters can participate in open elections; administrators
can create elections, add options, change status, and view vote counts.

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

Verified with Python 3.14.5. Use Python 3.11 or newer; other versions have not
been exercised in this baseline. Runtime dependencies are pinned in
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
├── requirements.txt
├── requirements-dev.txt
├── evp/
│   ├── __init__.py            # Flask create_app factory
│   ├── config.py
│   ├── extensions.py          # Shared SQLAlchemy instance
│   ├── models.py              # User, Election, Candidate, Vote
│   ├── cli.py                 # init-db and seed-demo
│   ├── auth/                 # Login, logout, basic role navigation
│   ├── admin/                # Election management and results
│   ├── voter/                # Dashboard, selection, confirmation
│   ├── services/voting.py     # Small vote submission operation
│   ├── templates/            # Base, errors, auth/, admin/, voter/
│   └── static/css/style.css
├── tests/                    # Isolated SQLite functional tests
└── instance/                 # Generated local SQLite data; Git-ignored
```

## Local setup

Run all commands from the repository root. If `.venv` already exists, activate
it and skip the creation command. Do not add virtual environments to Git.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
```

Create a local configuration file with a newly generated secret:

```bash
cp .env.example .env
python -c 'import secrets; from pathlib import Path; p = Path(".env"); p.write_text(p.read_text().replace("SECRET_KEY=", "SECRET_KEY=" + secrets.token_hex(32), 1))'
```

These configuration commands are for first setup; do not overwrite an existing
`.env` unnecessarily. `.env` is ignored by Git. The Flask CLI automatically loads
it through python-dotenv. You can alternatively export `SECRET_KEY` in your shell.
The app reports a setup error if it has no secret. Direct Python calls to
`create_app()` must supply environment configuration or a configuration mapping.

The default database is `instance/evp.sqlite`. Optional `DATABASE_URL` overrides
the SQLAlchemy database URI. Relative SQLite paths are relative to Flask's
instance directory. No database server is required.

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

## Run the application

With `.venv` active:

```bash
python -m flask --app evp run --debug
```

Open <http://127.0.0.1:5000>. Debug mode and Flask's development server are for
local demonstration only.

## Voter workflow

1. Log in as either demo voter.
2. View the voter dashboard listing currently open elections.
3. Open an election and read its candidate descriptions.
4. Select one candidate and submit the vote.
5. Receive the confirmation page and return to the dashboard.

The dashboard marks elections already voted in. A simple application-level
check rejects a second sequential submission. This is ordinary baseline
business logic, not a concurrency-safe duplicate-voting security control.

## Administrator workflow

1. Log in as `demo-admin`.
2. View all elections from the admin dashboard.
3. Create an election, initially in draft status.
4. Add candidates/options and descriptions.
5. Change its status to open when it has at least one candidate.
6. Log out, demonstrate voting as a voter, then log back in as the admin.
7. View results showing each candidate's vote count, total votes, and status.
8. Change the status to closed to remove it from the open-election listing.

The baseline allows all changes between draft, open, and closed, including
reopening. Candidate additions are allowed in any status. Status changes do not
clear existing votes. There are no scheduled opening times, candidate editing or
deleting, election deletion, public registration, or account-management screens.

## Models and ordinary business rules

| Model | Fields / relationships |
| --- | --- |
| User | ID, unique username, password hash, voter/admin role, creation time; created elections and votes |
| Election | ID, title, description, draft/open/closed status, creator, creation time; candidates and votes |
| Candidate | ID, election, name, description, display order; recorded votes |
| Vote | ID, voter, election, selected candidate, creation time |

All voters can participate in all open elections. Each ballot selects one
candidate. The voting service checks that the candidate belongs to the election
and the election is open. Results aggregate stored votes and include candidates
with zero votes. Admin results are available in every election status.

Vote records directly link voter identities to their selections. This is
intentional for the baseline and must be revisited if ballot secrecy is selected
as a future requirement. There is no database unique constraint on voter/election
pairs and no concurrency or replay protection for the simple duplicate check.

## Routes

| Methods | Path | Purpose |
| --- | --- | --- |
| GET | `/` | Redirect to login or the user's dashboard |
| GET, POST | `/login` | Provisional login |
| POST | `/logout` | Logout |
| GET | `/admin/` | Admin dashboard |
| GET, POST | `/admin/elections/new` | Create election |
| GET | `/admin/elections/<id>` | Manage election |
| GET, POST | `/admin/elections/<id>/candidates/new` | Add candidate |
| POST | `/admin/elections/<id>/status` | Change status |
| GET | `/admin/elections/<id>/results` | Results |
| GET | `/voter/` | Open elections dashboard |
| GET, POST | `/voter/elections/<id>` | Candidate display and vote submission |
| GET | `/voter/elections/<id>/confirmation` | Confirm recorded vote |

Role-specific routes perform simple login/role checks. Missing resources return
404; the wrong role returns 403. These support baseline navigation, not an
advanced authorization framework.

## Run tests

```bash
python -m pytest -q
```

Tests use temporary SQLite files independent of `instance/evp.sqlite`. Coverage
includes app creation, demo login, invalid credentials, dashboard navigation,
election creation, candidate addition, status changes, voting, confirmation,
results including zero counts, relationships, SQLite persistence across app
instances, repeatable seeding, and explicit database reset. These are functional
tests; they do not establish completion of future SEC-XX security requirements.

## KNOWN BASELINE LIMITATIONS

- Authentication is deliberately basic and uses local demo accounts.
- Ballot selections are linked directly to voter identities.
- Advanced security controls have not yet been implemented.
- The application is for local development/demonstration only.
- It must not be treated as a production voting system.
- The duplicate submission check does not prevent concurrent submissions.
- Forms do not have CSRF protection at this stage.
- Election status and candidate management are deliberately permissive.
- There are no schema migrations yet.

Intentionally deferred controls include MFA, password policies and recovery,
lockout, rate limiting, advanced session management and RBAC, CSRF protection,
security headers, audit logging and monitoring, ballot secrecy/anonymity,
encrypted ballots or storage, vote signatures, cryptographic integrity,
tamper-evident records, anti-replay mechanisms, secure token architecture, and
other SEC-XX requirements. Normal Flask/Jinja defaults remain in place,
including template escaping; they have not been deliberately disabled.
