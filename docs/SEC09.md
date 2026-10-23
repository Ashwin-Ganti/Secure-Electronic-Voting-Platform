# SEC-09 operations and verification

See [the design and AC1–AC15 traceability](../SEC09_DESIGN.md) for the schema,
lifecycle, atomicity and privacy analysis.

## Configuration and existing data

`VOTING_AUTHORISATION_TTL_SECONDS=300` is the default, in seconds. It must be a
positive integer. `.env.example`, HTTP Compose `web` and secured Compose `app`
pass this setting. It is independent of session inactivity and SEC08 review
expiry. A changed setting applies to new windows; an already-active replacement
retains its original deadline. Restart the relevant process after configuration
changes. Rebuild Docker after source/dependency changes.

Use the README's normal initialization workflow. Back up both SQLite stores
offline before a deployment/schema change. `python -m flask --app evp init-db`
adds an empty authorisation table to a supported database without changing
existing ballots, participation or registry records. Existing SEC07/SEC18 legacy
schema guards still run first. Follow the separate offline migration guidance if
they stop initialization; do not reset an existing store to bypass the guard.
The schema regression test snapshots both stores and verifies an existing signed
ballot remains unchanged. This SEC-09 verification does not reset or migrate the
development databases.

Docker development remains at `http://localhost:5056` through the existing proxy;
direct local Flask remains on port 5000 with proxy-header trust disabled. SEC10's
secured image/Compose/TLS workflow is retained.

## Manual demonstration with disposable data

Use a separate local terminal and fresh temporary databases so demonstration
votes and short lifetimes do not affect development records. With the project's
virtual environment active, existing local keys/configuration available and
direct local HTTP development settings from README:

```sh
sec09_demo_dir=$(mktemp -d /private/tmp/evp-sec09-demo.XXXXXX)
export DATABASE_URL="sqlite:///$sec09_demo_dir/evp.sqlite"
export CITIZEN_REGISTRY_DATABASE_URL="sqlite:///$sec09_demo_dir/registry.sqlite"
export VOTING_AUTHORISATION_TTL_SECONDS=15
python -m flask --app evp init-db
python -m flask --app evp seed-demo
python -m flask --app evp run --port 5000
```

These exports are limited to this terminal. Close it after the demonstration;
do not copy the overrides into shared configuration. If port 5000 is occupied,
choose a free local port. Use the README's development-only demo credentials and
MFA workflow; never include credentials, POST bodies or tokens in reports.

1. Log in as eligible `demo-voter1`, complete MFA and open the sample election.
2. Inspect the rendered ballot form locally: `authorisation_token` is present
   alongside a separate `csrf_token`. Do not print or share either value.
3. Rank every candidate, review and confirm before the 15-second deadline. Only
   confirmation records the ballot. For a less hurried first run, use 300 seconds.
4. In browser developer tools, resend the exact confirmation request once while
   still authenticated. Keep its body private and do not export a HAR capture.
5. Check the repeated request is rejected (normally duplicate participation 409)
   and no second receipt/accepted ballot is created.
6. Check verified admin results and participation: the election gained exactly
   one ballot. Do not attempt to join voter rows to ballot contents.
7. To demonstrate expiry, create a separate disposable seeded election or a new
   disposable database pair. Open an eligible ballot, wait beyond 15 seconds
   without reopening it, and submit the old form: it must fail. Reopen to obtain
   a replacement, review and confirm once. Automated tests control server time
   instead of waiting. Never shorten the TTL on the shared development instance.
8. Demonstrate wrong-election and revoked-token rejection with the targeted tests
   below. They create isolated stores and a valid SEC08 review for the intended
   election, so another invalid field cannot mask the authorisation check. There
   is intentionally no new revocation route/UI.

Reopening an unexpired ballot invalidates older tabs without extending the
original deadline. Re-login does not reopen a consumed permission. Error text is
generic and does not identify internal bearer/digest values. Do not use terminal
commands containing captured bearer secrets to demonstrate replay.

## Automated verification

```sh
python -m pytest -q tests/test_sec09_model.py tests/test_sec09_lifecycle.py tests/test_sec09_integration.py tests/test_sec09_security.py
python -m pytest -q tests/test_sec09_security.py -k 'wrong_election or retired_permission'
python -m pytest -q
docker compose build web
docker compose run --rm web python -m pytest -q
```

The full runs include the entire existing `tests/` suite, including SEC-02,
RBAC, session, MFA/password, eligibility, integrity, preferential counting,
publication and ordinary TLS regressions. Test factories isolate both SQLite
binds and grant eligibility per scenario. Docker pytest overrides the startup
command and uses test databases; it does not initialize/reset mounted app data.

Checkpoint 5 full-suite results (2026-10-23):

| Environment | Passed | Failed | Skipped | Warnings | Duration |
| --- | --- | --- | --- | --- | --- |
| Local Python 3.13.5 | 1,803 | 0 | 22 | 1 | 431.48 seconds |
| Rebuilt Docker development image, Python 3.14 | 1,797 | 0 | 28 | 1 | 570.08 seconds |

The existing SSSA3 environment was unavailable, so the local run used the
existing `/private/tmp/evp-sec02-venv` environment. Its PATH included the existing
OpenSSL 3 CLI at `/private/tmp/evp-sec06-openssl/bin` for TLS regression flags;
macOS's default LibreSSL is insufficient for those tests. Both full runs used
`-q --tb=short`. The development Docker image was rebuilt successfully before
testing. The local TLS tests required permission to bind disposable loopback
sockets, and Docker required access to its daemon.

The 22 common skips are 20 opt-in live gateway TLS checks, one live HTTPS workflow
and one disposable real proxy test. Docker additionally skips four SEC-09 and
two existing secure-Compose configuration checks because the Docker CLI is not
installed inside the application image; these six checks passed locally. The
single warning in each run is the existing Flask-SQLAlchemy warning about a model
attribute named `metadata`, unrelated to SEC-09. Neither run had a failure.

The dedicated SEC-09 suite contains 164 parametrised native cases: model 45,
lifecycle 46, integration 25 and adversarial/security 48. Compose configuration
inspection requires Docker CLI on the pytest host; the application image does
not contain that CLI. Expiry tests use controlled server time. Race tests use
independent database connections and coordinated starts; failure injection
checks permission, review, participation, ballot, preferences and evidence
rollback, including final commit failure.

Opt-in live TLS gateway workflows, the disposable real proxy ballot regression
and SEC19 load profiles need their separate documented deployment. The ordinary
full suites do not constitute execution of those opt-in environments. No SEC-09
load capacity measurement is claimed. Existing recorded SEC19 measurements
predate this change: ballot GET now writes permission state, so fresh measurement
would be needed for performance comparisons.
