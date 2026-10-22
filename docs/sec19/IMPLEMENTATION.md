# SEC-19 — Election-Service Availability and Load Resilience

> Original SEC-19 checkpoint evidence predates the foundations integration.
> Current SEC07 storage uses separate participation and deletes completed reviews.
> See [integration findings and fresh validation](INTEGRATION.md) for the combined code.

## Requirement and boundary

"The voting platform shall remain responsive under the agreed prototype workload
and shall continue operating safely without corrupting accepted election data
when subjected to excessive demand."

Priority: High. Complexity: High. The selected solution is a layered availability
prototype: reverse-proxy request filtering, concurrent WSGI worker capacity,
liveness/readiness monitoring, controlled lock-pressure responses and reproducible
load/data-integrity evidence.

**THIS PROTOTYPE DOES NOT DEMONSTRATE NATIONAL-SCALE DDoS CAPACITY.**

## Architecture

```text
Client -> localhost:5056 -> Nginx rate/burst/body filtering
       -> internal web:5056 -> Gunicorn master + 2 sync worker processes
       -> existing Flask services, SEC-01/SEC-05 and ballot acceptance
       -> application SQLite + separate citizen-registry SQLite

Docker -> /health/ready -> both required SQLite stores and model tables
Client -> /health/live  -> lightweight process response

Disposable load clients -> same proxy/application path -> aggregate JSON reports
                       -> post-load health, integrity, audit and ballot checks
```

Ordinary Docker development still uses `instance/docker` mounted at
`/app/instance`; both databases remain visible to VS Code. Nginx alone publishes
host port 5056. Gunicorn workers share those stores in one application container;
there are no independently writing application containers. Existing `init-db` and
`seed-demo` run once before Gunicorn. `preload_app=False` gives workers independent
application/SQLAlchemy pool construction. Gunicorn replaces exited workers;
this is process-level capacity, not host/site/geographic redundancy.

Local Python retains the Flask command on port 5000 and bypasses Docker's proxy
limits. Gunicorn is excluded from native Windows installation by a dependency
platform marker; Docker Desktop runs the Linux serving stack on both platforms.

## Filtering, forwarding and response order

| Control | Default / scope |
| --- | --- |
| General bucket | 20r/s per socket client, burst 40, all ordinary routes/assets |
| Authentication POST bucket | 5r/s, burst 10; login, register, password, MFA/setup |
| Ballot POST bucket | 5r/s, burst 10; ballot review and confirmation |
| Health exclusions | Exact `/health/live` and `/health/ready`; no rate buckets |
| Excess demand | Immediate JSON 429, `Retry-After: 1`; no proxy delay queue |
| Body ceiling | 256k, preserving existing voter transport bound; JSON 413 |
| Proxy failure | Controlled JSON 503 for connection/upstream timeout failures |
| Upstream waits | Connect 3s; send 30s; read 35s |
| Client idle waits | Header/body 10s; send 30s; keepalive 15s |
| Application processes | 2 sync workers, 1 thread each, backlog 64 |
| Worker lifecycle | Timeout 30s, graceful timeout 30s; Compose stop grace 35s |

Stricter POST buckets apply alongside the general bucket. A proxy 429 is produced
before forwarding: the rejected request cannot execute a ballot/admin mutation.
`proxy_next_upstream off` prevents automatic request replay. Existing application
responses, including SEC-01 denials and integrity conflicts, pass through. A lost
response or 503 is not proof that a mutation never committed; inspect existing
confirmation/state before deciding to retry. The application does not add retries.

The rate key is the socket peer, not a cookie or submitted IP. Nginx replaces
client address/scheme forwarding headers and clears other forwarding claims.
Only the internal Docker serving mode enables one-hop `ProxyFix` for address and
scheme, preserving existing audit/SEC14 attribution. Do not expose Gunicorn
directly with that trust enabled. Other local containers/host access remain
trusted parts of this prototype boundary. NAT/Docker Desktop clients can share
one bucket. Operational logs record method/path/status/timing/limit outcome,
without query strings, request bodies or cookies; no anomaly system is added.

Optional overrides are documented in `.env.example` and
[the proxy guide](../../docker/nginx/README.md). Invalid Nginx/Gunicorn settings
stop startup rather than silently turn filtering/capacity controls off.

## Health and monitoring

| Endpoint | Purpose | Healthy | Dependency failure |
| --- | --- | --- | --- |
| `/health/live` | Flask process answers without user/DB lookup | 200 `{"status":"ok"}` | Remains 200 if only a database is unavailable; a stopped process cannot respond |
| `/health/ready` | Both stores open and required model tables can be queried | 200 `{"status":"ok"}` | 503 `{"status":"unavailable"}` |

Responses have `Cache-Control: no-store` and expose no paths, records or exception
diagnostics. File probes use read-only connections and cannot create a missing
database. Each probe's lock wait defaults to 1 second. Health requests do not
resolve users, refresh SEC-05 activity, or write auth audit/alert records.

Both Docker services have readiness healthchecks. Compose waits for a healthy
application before starting the proxy. Subsequent unhealthy status is observable
via `docker compose ps`; it is not automatic failover, continuous upstream removal
or an orchestrator restart policy. Docker/application logs and JSON load reports
provide operational evidence without implementing a new SEC-14 monitoring system.

## Database pressure and accepted-data safety

`SQLITE_BUSY_TIMEOUT_MS=1000` applies to newly opened connections in both binds,
including replacement pool connections and independent workers. It bounds each
lock wait, not total transaction duration. Existing journal modes, isolation and
durability settings remain unchanged; WAL was not forced onto the existing
host-visible file workflow. SQLite still serializes writers.

Otherwise uncaught SQLite BUSY/LOCKED errors roll back pending ORM work and return
minimal 503 without an audit attempt, automatic retry or activity refresh. Error
codes, including extended BUSY codes, select this path; an error string containing
"locked" is not enough. The classification is shared with existing SEC-02 error
handling. Schema/programming errors are not falsely classified as transient load.

Existing ballot services already obtain their writer lock before authority
checks and commit acceptance rows atomically. Those transactions, unique indexes,
eligibility checks and MAC verification were not redesigned by SEC-19. Existing
safe session/registration/ballot failure handling remains in use. A later failed
session-activity refresh does not rewrite the response of an already committed
operation. There is no cross-store distributed transaction or database redesign.

Explicit read-only verification:

```bash
docker compose exec web python -m flask --app evp check-db-integrity
docker compose exec web python -m flask --app evp audit-verify
```

`check-db-integrity` runs SQLite structural and foreign-key checks on both stores,
returns only store labels/results, and exits nonzero on failure. It is not a
repair command or a substitute for application ballot/audit verification. Full
scans are deliberately outside public health endpoints.

## Workloads and measurement

| Profile | Clients | Requests | Pacing | Scenario |
| --- | --- | --- | --- | --- |
| Normal | 20 | 500 | 1.25s think time per client | Dashboard, linked-card/eligibility and ballot-page GETs |
| Overload | 50 | 1,000 | None | Same routes, burst demand |

These are independent authenticated clients; observed peak in-flight requests is
reported too. The normal pacing leaves room below the shared-IP 20r/s policy.
The overload profile must show throttling while preserving state and recovering.
Setup issues sessions through existing password/MFA routes in-process and is not
timed. One distinct voter commits before the interval, and another votes through
the proxy after a 3-second recovery interval. Concurrent vote throughput, login
capacity, browser rendering and national-scale terminal simulation are not tested.

Full methodology and exact commands: [tools/README.md](../../tools/README.md).
Measured environment, counts/latency and aggregate reports:
[docs/sec19/README.md](README.md). Reports separate successes, 429s, controlled
503s, unexpected errors and successful versus rejected latency. Rejection
throughput is never reported as voting capacity. No hardware-sensitive timing
threshold is part of mandatory CI.

## Acceptance-criteria mapping

| AC | Requirement | Evidence |
| --- | --- | --- |
| AC1 | Documented repeatable workload | Profile table above; CLI defaults and reproducible commands in `tools/README.md` |
| AC2 | Normal load succeeds | Normal aggregate report; all 500 expected-content responses succeed |
| AC3 | Consistent data after normal load | Protected-row snapshots, both SQLite checks, audit and ballot verification in reports |
| AC4 | Server-controlled request limits | Actual Nginx configuration; opt-in real-proxy throttled-confirmation test; spoofed-header runtime checks |
| AC5 | Controlled overload | Overload status counts distinguish 429/503 from unexpected errors; no unexpected 500s |
| AC6 | Recovery after burst | Post-load readiness, data verification and fresh distinct-voter HTTP vote; lock-recovery tests |
| AC7 | Lightweight liveness | `test_public_health_is_minimal_uncached_and_needs_no_login`; independent-of-DB tests |
| AC8 | Fail-safe dependency readiness | Missing file/table, corruption, lock, recovery and initialization tests in `test_availability.py` |
| AC9 | Concurrent WSGI capacity | Gunicorn two-worker config, actual runtime checks/worker replacement, protected HTTP load peak concurrency |
| AC10 | Throttled ballot cannot mutate | `test_real_proxy_throttled_confirmation_cannot_mutate_ballot_or_session`; row/activity/audit comparisons |
| AC11 | SEC-01/SEC-05 preserved | Full eligibility/session regressions; real eligible fixture traffic; health/activity isolation and lock-failure tests |
| AC12 | Existing functionality preserved | Complete local/Docker pytest including registration, MFA, password policy, administration, SEC-02 and audit |
| AC13 | Honest DDoS boundary | Explicit limitation here, root README, proxy guide and load methodology/results |

## Verification and maintenance

The dedicated SEC-19 files contain **101 ordinary deterministic cases and one
opt-in external proxy integration case**. The existing GitHub Actions discovery
runs the ordinary tests with all prior requirements. The real-proxy test has its
own isolated Docker override; it is intentionally skipped in ordinary pytest.

```bash
python -m pytest -q
docker compose build web
docker compose run --rm web python -m pytest -q
docker compose up --build -d
docker compose exec proxy nginx -t
docker compose ps
```

Keep real-proxy rejection tests on `evp-sec19-test` and benchmarks on
`evp-sec19-load`, using their documented named-volume overrides. Never opt fixture
provisioning into development data. Preserve the proxy header boundary and
session-health exclusion when adding routes. New expensive routes may need an
appropriate bucket; verify ordinary user workflows before changing limits.

## Final validation record — 22 October 2026

| Check | Result |
| --- | --- |
| Complete native pytest suite | 970 passed, 1 skipped, 1 warning; 253.63 seconds |
| Complete Docker pytest suite | 970 passed, 1 skipped, 1 warning; 308.31 seconds |
| Separate opt-in actual-proxy ballot rejection test | 1 passed; both database integrity checks passed |
| `docker compose build web` | Passed |
| Disposable Compose startup with build | Passed; login and readiness HTTP 200 on localhost:5056 |
| Nginx syntax / Gunicorn configuration | Passed; two running workers observed |
| Final normal profile | 500 successes / 500 requests; no 429, 503 or unexpected errors |
| Final overload profile | 43 successes, 957 HTTP 429 / 1,000 requests; no 503 or unexpected errors |
| Post-load checks | Both health endpoints, both SQLite stores, protected-state comparisons, ballot verification and fresh distinct-voter voting passed |
| Final audit-chain verification | 370 entries verified |
| Cleanup | Disposable containers, network, volume and temporary port publication removed |

The ordinary-suite skip is the external proxy integration test, run separately
against its isolated Docker project. The warning is the existing SQLAlchemy
reserved-`metadata` attribute warning. The maintainer's `SSSA3` environment lacks
`pyotp`; native validation used the existing complete environment at
`/private/tmp/evp-ci-validation/bin/python`, without modifying either environment.
Docker used its installed project dependencies and the documented command
`docker compose run --rm web python -m pytest -q`.

Final load profiles ran sequentially on fresh disposable data with no competing
pytest run. Reports, full latency breakdowns and reproducible methodology are in
[the measurements document](README.md), [final-normal.json](final-normal.json) and
[final-overload.json](final-overload.json). Existing development databases and
local secrets were untouched. Interactive browser/video demonstration remains a
manual presentation step; automated tests and real HTTP workflows provide the
recorded functional evidence.

## Limitations and production recommendations

- Local Docker host, one proxy, one application container and SQLite are shared
  points of failure. Worker processes do not provide independent infrastructure.
- Per-IP filtering shares capacity among NAT users and cannot stop distributed
  clients or traffic that saturates the host/network before Nginx handles it.
- Health routes are intentionally outside user buckets. Readiness is not a
  capacity guarantee, full integrity scan or proof that writes will succeed.
- SQLite remains single-writer; busy waits, finite worker/backlog capacity and
  proxy idle timeouts control only bounded prototype scenarios. Existing
  cross-store provisioning is not a distributed atomic transaction.
- The HTTP workload measures protected page traffic, not concurrent ballot
  submissions, full login throughput or 40,000 physical terminals. SEC-02 remains
  separately implemented; this work neither adds nor claims its controls.
- Existing SEC-01, SEC-02, SEC03, SEC-05, SEC08, SEC12, SEC13, SEC14 and SEC17
  functionality is reused. No new MFA, anonymity, cryptography, TLS/mTLS,
  encryption, anomaly architecture, tally/signature/receipt or disaster recovery
  requirement is implemented here.
- Production recommendations outside this implementation include managed DDoS
  mitigation, ISP/edge traffic scrubbing, WAF/CDN, independent load balancing,
  horizontally scaled application capacity and a production database design.
  A real election deployment requires separate infrastructure and assurance.

**THIS PROTOTYPE DOES NOT DEMONSTRATE NATIONAL-SCALE DDoS CAPACITY.**
