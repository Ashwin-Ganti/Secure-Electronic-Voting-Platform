# SEC-19 local load and resilience verification

This tool measures the existing application through the actual Nginx/Gunicorn
stack using a disposable database volume. It is not a browser simulator, a
production benchmark or evidence of national-scale DDoS capacity. It uses Python's
standard HTTP/threading libraries and existing application dependencies only.

## Reproduce the profiles with Docker

Run from the repository root with Docker Desktop running and the existing local
`.env` configured. Local Python is not needed. Use this separate project and both
Compose files; the override replaces the host instance mount with a named test
volume and removes host port publication. Your ordinary development stack can
remain running. Default application worker, database and proxy limits are kept.

```bash
docker compose -p evp-sec19-load -f compose.yaml -f docker/compose.sec19-load.yaml up --build --wait
docker compose -p evp-sec19-load -f compose.yaml -f docker/compose.sec19-load.yaml exec -T web python -m tools.load_test --profile normal --output /tmp/normal.json
docker compose -p evp-sec19-load -f compose.yaml -f docker/compose.sec19-load.yaml exec -T web python -m tools.load_test --profile overload --output /tmp/overload.json
docker compose -p evp-sec19-load -f compose.yaml -f docker/compose.sec19-load.yaml exec -T web python -m flask --app evp check-db-integrity
docker compose -p evp-sec19-load -f compose.yaml -f docker/compose.sec19-load.yaml exec -T web python -m flask --app evp audit-verify
docker compose -p evp-sec19-load -f compose.yaml -f docker/compose.sec19-load.yaml cp web:/tmp/normal.json ./sec19-normal.json
docker compose -p evp-sec19-load -f compose.yaml -f docker/compose.sec19-load.yaml cp web:/tmp/overload.json ./sec19-overload.json
docker compose -p evp-sec19-load -f compose.yaml -f docker/compose.sec19-load.yaml down -v
```

Copy reports before cleanup. Always run the final cleanup command, including if
a test fails. `down -v` here removes only the **evp-sec19-load** test resources;
ordinary development still uses its separate host-visible data directory. Reports
contain aggregate counts/metrics, not usernames, passwords, cookies, card codes,
MFA secrets or ballot selections. The tool never resets or repairs a database.
Each run adds synthetic fixtures; start with a fresh disposable volume to compare
against the checked-in measurements. The override requires Compose 2.24.4+.

## Defined workload

| Profile | Independent clients | Timed requests | Think time after each response | Route scenario |
| --- | --- | --- | --- | --- |
| Normal | 20 | 500 | 1.25 seconds per client | Mixed protected voter pages |
| Overload | 50 | 1,000 | None | Same mixed protected pages |

Each client has its own authenticated session and performs requests sequentially.
All clients start at a barrier. `peak_in_flight` reports observed overlapping HTTP
requests in addition to configured client concurrency. Requests are divided evenly
among clients. Mixed clients cycle through `/voter/`, `/voter/card` and
`/voter/elections/1`, validating the expected page content on HTTP 200. Static
assets, browser rendering and external Bootstrap/CDN requests are not generated.

The normal profile represents 20 people with reading/think time, around 16
aggregate requests/second. This leaves room below the normal 20r/s shared-IP proxy
limit. All synthetic clients originate from one container/socket client address,
so they share the same proxy buckets. The overload profile removes think time
and deliberately exceeds that allowance. Limits are **not disabled or raised**
for either measured proxy profile.

CLI overrides: `--base-url`, `--concurrency`, `--requests`, `--scenario mixed|dashboard`,
`--think-time`, `--timeout` and `--output`. Use `python -m tools.load_test --help`.
The tool requires `EVP_DISPOSABLE_LOAD=1`, supplied only by the test override.
Only local HTTP targets are accepted; environment HTTP proxies and redirects are
disabled. Do not enable the tool in shared/development/production instance data.

## Setup and data checks outside the timed interval

The fixture adds fictional adult citizens, unique synthetic cards and voter
accounts, verifies card links using existing services, and grants election-specific
approval using the existing trusted admin service. It prepares distinct sessions
through the existing Flask password and MFA routes **in-process**. This avoids
confounding protected-page measurements with proxy login throttling and password
hashing. It does not benchmark login capacity, bypass application auth/eligibility
guards, or add a production authentication shortcut.

Two additional, distinct voters perform the voting checks. One commits a full
preferential vote over HTTP before the timed workload. After all load workers
finish, the tool allows a 3-second recovery interval for the default proxy bucket
to drain, then verifies another distinct voter can vote through the proxy. These
HTTP POSTs are outside the timed page workload; concurrent ballot throughput and
same-voter duplicate races are **not** claims of this benchmark.

Recorded SEC19 measurements predate SEC-09. Ballot GET now writes authorisation
state; rerun the disposable profiles before making performance comparisons.

Before/after the timed workload, the tool compares all stored row values across
both databases, allowing existing session `last_activity_at` changes and SEC-09
unused-authorisation issuance/replacement during legitimate ballot GETs. The
snapshot includes consumed authorisations and still compares all accepted ballot,
participation, evidence and review state.
Digests/underlying rows stay in memory and are not included in reports. This
detects changes to accepted ballots, candidate/election data, registry decisions,
approvals, audit state or session identities. It then checks:

- Both liveness and readiness return healthy.
- Both stores pass SQLite structural and foreign-key checks.
- The existing audit-chain verifier passes.
- Existing SEC08 verification accepts stored ballots and tallies.
- Vote, preference and integrity-evidence counts match participation and verified
  tallies. Completed reviews have been deleted under SEC07; retained consumed
  reviews must be zero. No voter-to-ballot association is reconstructed.
- The post-load voter adds exactly one valid vote.

Counts accumulate while a disposable volume is retained. Each profile adds one
pre-load vote and one post-load vote; existing accepted ballots remain unchanged.

## Metrics and pass criteria

JSON reports separate successful requests, 429s, controlled 503s, unexpected
statuses/content and transport failures. They include throughput and average,
p50, p95 and maximum response latency, both overall and separately for successful
and rejected requests. Latency includes HTTP connection/request/body reading;
throughput includes the profile's think time, but excludes fixture setup and
post-load verification. No requests are automatically retried.

Normal passes only when every timed request succeeds with the expected content.
Overload requires some successful requests, observable 429s and no unexpected
failures. Controlled 503s are reported separately and permitted under overload,
provided recovery and all data checks pass. HTTP 500, redirects, unexpected 4xx,
wrong page content or transport errors fail the run. Latency/throughput are
reported evidence, **not hardware-sensitive CI pass thresholds**.

Deterministic unit/regression tests run normally in pytest and GitHub Actions:

```bash
python -m pytest -q tests/test_load_harness.py tests/test_database_resilience.py tests/test_availability.py
```

The long profiles are explicit local commands and are not part of mandatory CI.
See [recorded measurements](../docs/sec19/README.md) for the environment and results.
