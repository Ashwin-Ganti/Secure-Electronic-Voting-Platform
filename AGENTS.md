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
- SEC-01 eligibility service in evp/services/eligibility.py; gate ballot GET/POST and cast_vote.
- SEC-01 synthetic registry uses a separate SQLAlchemy bind and SQLite file.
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
- SEC07 stores anonymous ballot IDs and separate voter participation; preserve review cleanup.
- Vote retains first-choice candidate and full VotePreference rankings without voter identity fields.
- Preserve foundations preferential counting, voter/admin MFA, SEC13 status-change approvals and SEC17 publishing alongside SEC-01 gates.
- Eligibility approval and dual approval of election status are separate workflows.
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
SEC-19 publishes only the Nginx `proxy`; `web` runs two Gunicorn worker processes
on the internal network. Preserve the header-replacing proxy boundary and keep
TRUST_PROXY_HEADERS disabled for direct local Python. See docker/nginx/README.md.
SEC-19 bounds SQLite busy waits on both binds without changing journal/isolation
mode. Use `python -m flask --app evp check-db-integrity` for explicit read-only
structure/foreign-key checks. The real proxy ballot regression requires the
isolated docker/compose.sec19-test.yaml project documented in docker/nginx/README.md;
never opt that test into a development database. Preserve existing SEC-02 locks,
uniqueness and acceptance transactions; SEC-19 does not introduce duplicate voting controls.
SEC-19 load profiles are opt-in via docker/compose.sec19-load.yaml and
`python -m tools.load_test`; use only its disposable volume/project. See
tools/README.md for exact commands and docs/sec19/README.md for measured results.
Do not add timing-sensitive benchmarks to mandatory CI or report rejected-request
throughput as successful voting capacity. Keep credentials and row snapshots out
of aggregate reports.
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

## SEC-20 backup maintenance

- Default Compose starts one `backup` worker after web readiness; never start
  background schedulers in Flask/Gunicorn workers or request handlers.
- Live data stays in instance/docker; the backup worker reads it read-only.
  Recovery sets use the independent backup_data volume mounted at /app/backups.
- Normal down preserves recovery sets; down -v deletes the backup volume even
  though the host live database survives. Never remove developer data in tests.
- Backup interval defaults to 300 seconds, retention to 10 verified recovery sets.
  Prune only after a successful backup, keep the newest/current sets and leave
  invalid, in-progress and unrelated artifacts for operator review.
- Preserve the SEC-19 disposable overrides' separate backup source mounts.
- Manual commands: `docker compose exec web python -m flask --app evp backup
  create`, `backup list`, `backup verify <id>`. Inspect `docker compose logs backup`.
- Native automation is explicit: `python -m flask --app evp backup watch`.
  See docs/sec20/README.md for lock, retention, failure and confidentiality limits.
- Restore: stop the backup worker, then `python -m flask --app evp backup restore
  <id> --target-dir <new-directory>`. Refuse existing destinations; verify both
  staged files and the existing audit chain before publishing the directory.
  Never hot-replace live SQLite files. Offline cutover must select both restored
  stores and preserve existing audit/ballot verification keys. Recovery CLI audit
  events are best-effort writes to the current store, not the restored history.
- Isolated drill: `python -m tools.recovery_drill --scenario all`. It creates and
  destroys only its own temporary stores/keys; do not add a live source-path
  argument. Reports must contain aggregate checks/counts/timing, never row data,
  ballot choices or secrets. Keep real waits and hardware timing assertions out
  of CI. See tests/test_recovery_drill.py and docs/sec20/README.md.

## Continuous integration

GitHub Actions workflow .github/workflows/tests.yml runs the entire tests/ folder
on pushes, pull requests, merge-group checks, and manual dispatch using Python
3.14. Add feature tests as tests/test_*.py with test_* functions; discovery is
automatic. Keep the Pytest job name stable because maintainers may configure it
as a required merge check. See README.md for manual GitHub setup. Existing Git
and repository-settings restrictions still apply.

## SEC-01 eligibility maintenance

- Account authentication and per-election eligibility are separate checks.
- Resolve VoterRegistryLink from the application DB and SyntheticElector /
  ElectionEligibility from the registry bind; never trust client eligibility claims.
- Self-registration verifies and links an existing synthetic card without granting
  eligibility. The seeded voter1 is eligible for
  the sample election, voter2 is ineligible, and voter3 has no registry mapping.
- New registration always calls link_voter_card with require_name_match=True:
  username must match the verified profile's full name under NFC/case/whitespace
  normalization. Existing usernames and assisted card-link flows are preserved.
  Do not accept a client bypass flag or a separate claimed name as authority.
- Preserve titled SEC-01 comments explaining the reason for authority checks.
- Card/review service foundation is in evp/services/registry.py. Verify a separate
  hashed synthetic card code before linking; never audit codes or their hashes.
- Ballot permission also requires VoterElectionApproval for the current linked
  card and selected election. Only an admin may approve; inactive/unenrolled
  registry records remain denied. Admin voter-management routes preserve MFA;
  registration and card/review forms use services/forms.py CSRF tokens. Do not
  bypass token validation in tests; form_post submits the actual rendered token.
- Test factories must isolate BOTH database binds. Only use grant_eligibility
  for explicitly authorised test scenarios; never globally permit all voters.
- init-db --reset clears both managed stores. Normal startup preserves records.
- Keep real personal data and real electoral-roll integrations out of this demo.
- SyntheticCitizenProfile stores fictional full name, DOB and citizenship in the
  registry. Age is derived on the UTC date, not stored; citizen_registry_overview
  exposes demographics and registry eligibility to SQLite viewers. Seeding adds
  missing profiles only. Preserve existing demographics and authority decisions.
- The agreed prototype rule requires citizens aged 18+. services/citizens.py
  enforces it for ballots and approval; admins cannot override it. Keep separate
  per-election registry decisions and application approvals. Unknown profiles deny.
- See README.md's SEC-01 section for AC1–AC8 traceability and manual verification.

## Password policy maintenance

- Policy service: evp/services/passwords.py; form: /password. New passwords use
  15–128 normalized Unicode characters and local common/expected-password checks.
  No composition rules, scheduled expiry or external password checking API.
- Assess only a correctly verified password. PasswordPolicyAssessment is bound
  to the stored credential and policy version; do not infer strength from hashes.
- Preserve voter/admin MFA before required updates. The factory guard restricts weak
  sessions and rejects sessions issued for an old hash. Updates require current
  password, confirmation and CSRF, then fresh login/MFA; never log passwords.
- Preserve the bundled data's license/provenance. Increment POLICY_VERSION for
  deliberate policy/list changes. Do not describe the finite list as exhaustive.
- Legacy regression fixtures use compliant TEST-ONLY credentials; policy tests
  explicitly set weak passwords. Never bypass policy checks with TESTING flags.

## SEC08 integration maintenance

- Preserve SEC-01 checks on ballot GET/POST and /confirm, plus current eligibility
  checks inside ballot_submission._lock_and_check for review AND acceptance.
- cast_vote accepts only authenticated SEC08 envelopes; never restore an unsigned
  list-based production path. tests.ballot_helpers explicitly performs both steps.
- SEC17 publication and public tallies must verify stored ballots, using the same
  verification gate as admin results. No raw count fallback on verification failure.
- Preserve SEC13 two-admin status changes and voter/admin MFA/password policy.
- Integrity keys are independent local configuration; never print or commit them.
- Isolate both SQLite binds in tests and provision eligibility only per scenario.

## SEC-19 integration maintenance

- Keep health.live and health.ready explicitly public in SEC-04 policy and route inventory.
- Preserve SEC07 participation uniqueness, anonymous ballots and completed-review deletion.
- Load verification compares votes, participation, evidence and tally counts; consumed reviews must be zero.
- Proxy header trust is for HTTP development only; SEC10 secured mode rejects it.
- Keep compose.secure.yaml, its secured image target and the TLS CI job intact.
