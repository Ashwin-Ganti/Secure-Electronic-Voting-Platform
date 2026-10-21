# Project

Electronic Voting Platform

Assignment: Assignment 3 - Group 24

Stack: Python / Flask / SQLAlchemy / SQLite / Jinja / Bootstrap / pytest

## Architecture

- Flask application factory in evp/__init__.py.
- auth blueprint for voter self-registration at /register, provisional login/logout and simple role checks.
- voter blueprint for dashboard, election selection, voting and confirmation.
- admin blueprint for election/candidate management, status and results.
- Database models in evp/models.py; shared SQLAlchemy in evp/extensions.py.
- Small voting service in evp/services/voting.py where appropriate.
- SEC12 audit logging in evp/services/audit.py; never write ballot choices to the audit log.
- Feature-grouped Jinja templates; Bootstrap via CDN.
- Functional tests under tests/ with isolated temporary SQLite databases.

## Git rules

Git operations are controlled manually by the project maintainer.

- Work only on the currently checked-out branch.
- Never create or switch branches.
- Never rename or delete branches.
- Never commit or push.
- Never pull, merge, rebase, or reset Git history.
- Never create Pull Requests or interact with GitHub repository settings.
- Leave changes uncommitted for manual review.

## Development rules

- Keep changes scoped to the requested issue.
- Preserve existing functionality unless explicitly changing it.
- Keep dependencies minimal; use requirements.txt and requirements-dev.txt.
- Add/update appropriate tests and run relevant tests before declaring work complete.
- Do not implement unrelated SEC-XX requirements.
- Do not silently introduce additional security features.
- Never commit secrets; keep local secrets and data out of tracked files.
- Preserve normal framework defaults, including Jinja escaping.
- Do not describe the functional baseline as a secure or production voting system.
- Demo credentials are public and development-only; never reuse for real accounts.
- Vote currently links a user directly to a candidate; ballot secrecy is deferred.
- The duplicate submission check is simple business logic, not a security control.
- Keep future selected security changes separate and explicitly scoped.

## Local checks

See README.md for configuration, initialization, demo credentials and workflows.
Use the existing SSSA3 virtual environment if available. With dependencies installed:

```bash
python -m pytest -q
```

## Docker development option

Docker Compose runs the existing baseline on localhost:5056 with the host folder
instance/docker mounted at /app/instance. Open instance/docker/evp.sqlite in a
VS Code SQLite viewer to inspect Docker data. Local Python uses instance/evp.sqlite
and keeps Flask's default port 5000.
See README.md for the local .env setup. Source files are copied during build;
rebuild after source or dependency changes. No host virtual environment is mounted.

```bash
docker compose up --build
docker compose down
docker compose run --rm web python -m pytest -q
```

Normal `down` and `down -v` preserve the host database. For an explicitly requested
Docker data reset, stop the app, run `docker compose run --rm web python -m flask
--app evp init-db --reset`, confirm the prompt, and restart to seed demo data.
Keep Docker changes scoped to local development, not production or SEC-XX work.

## Continuous integration

GitHub Actions workflow .github/workflows/tests.yml runs the entire tests/ folder
on pushes, pull requests, merge-group checks, and manual dispatch using Python
3.14. Add feature tests as tests/test_*.py with test_* functions; discovery is
automatic. Keep the Pytest job name stable because maintainers may configure it
as a required merge check. See README.md for manual GitHub setup. Existing Git
and repository-settings restrictions still apply.
