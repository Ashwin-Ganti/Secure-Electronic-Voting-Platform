# SEC-19 integration with foundations

This integration was initially prepared on `foundation/baseline-prototype`,
then copied from the GitHub Desktop stash to the maintainer-selected
`sec19-election-service-availability-and-load-resilience` working tree. The agent performed no Git merge, branch change, staging, commit or push. Git history and any PR merge remain maintainer-controlled.

Compared local references:

- Foundations: `8ecf230` (includes SEC04, SEC07, SEC10 and SEC18).
- SEC-19: `e37f279`.
- Common ancestor: `711d0d8`.

## Text conflict resolutions

| File | Resolution |
| --- | --- |
| `.env.example` | Preserve SEC10 options and append SEC19 optional defaults; no `.env` changes |
| `Dockerfile` | Combine Nginx/Gunicorn development support with OpenSSL, scripts, SEC04 inventory and the standalone secured target |
| `README.md` | Preserve foundations documentation and add current SEC19 architecture and integration references |
| `requirements.txt` | Retain pinned Gunicorn with the SEC19 native-Windows platform marker; Docker runs Linux |

The existing two CI jobs and the 25-minute main pytest limit are preserved.
Native Windows retains the local Flask HTTP workflow; use Docker Desktop for
Gunicorn/TLS serving. No tracked database, secret, or virtual environment is added.

## Semantic compatibility fixes

- Health endpoints have explicit SEC04 public policies and inventory entries.
  They skip user lookup and never refresh SEC05 activity. Other unclassified
  endpoints still deny by default.
- Keep SEC07 anonymous ballot IDs, separate participation, participation uniqueness,
  review deletion and receipt acceptance unchanged. Only share the existing
  SQLite-busy classifier with SEC19; do not restore old voter-linked Vote rows.
- Load verification now requires votes, evidence, participation and verified tally
  counts to agree. Consumed review rows must be zero after SEC07 cleanup. It
  does not reconstruct voter/ballot associations. A regression test verifies both
  successful checking and refusal after participation inconsistency.
- Proxy rejection checks include participation in their unchanged-state snapshot.
- Nginx applies the existing authentication POST bucket to Forgot Password too.
- Proxy header trust is limited to development mode. Enabling it with SEC10
  secured mode fails startup, preserving admission based on the TLS socket.
  TLS test fixtures explicitly disable HTTP proxy trust, including subprocesses.
- Test-only diagnostic routes have explicit test policies; production RBAC is
  not disabled to make tests pass.
- Preserve SEC07's explicit legacy storage gate, migration command, SEC18 receipt
  upgrade, SEC10 standalone Compose file and all existing application workflows.

## Validation

Validation was repeated after restoring the combined code to the SEC-19 branch.

| Check | Result |
| --- | --- |
| Full native pytest | 1,520 passed, 22 skipped; 368.91 seconds |
| Full Docker pytest | 1,518 passed, 24 skipped; 460.38 seconds |
| Real SEC10 gateway and protected workflows | 21 passed |
| Real Nginx ballot rejection / both-store integrity | 1 passed |
| SEC18 receipt frontend | 6 passed |
| Docker image build | Passed |

Ordinary pytest skips 21 opt-in TLS integration cases and the one opt-in Nginx
case, all run separately above. Docker additionally skips the two Compose CLI
configuration cases because the application image has no Docker CLI; both pass
in native validation. Both full suites report the existing SQLAlchemy reserved-
`metadata` warning. Native checks use the existing complete temporary validation
environment, not the maintainer's SSSA3 environment. No active database was reset,
migrated or used as a load fixture.
Original `baseline.json`, `normal.json`, `overload.json`, and `final-*.json`
remain historical pre-integration evidence; they are not new combined-code results.

All runtime checks use disposable named volumes and separate Compose projects.
They do not mount or migrate the maintainer's active databases. Load measurements
run after full pytest suites finish, without competing benchmark/test activity.

**THIS PROTOTYPE DOES NOT DEMONSTRATE NATIONAL-SCALE DDoS CAPACITY.**

## Fresh integrated load results

The stack returned HTTP 200 for login and readiness on temporary localhost:5057.
The normal development port 5056 was left undisturbed. Nginx configuration and
Gunicorn checks passed; two workers were observed. Default proxy limits were
retained. Both full pytest runs finished before these measurements began.

| Metric | Normal | Overload |
| --- | --- | --- |
| Clients | 20 | 50 |
| Requests | 500 | 1000 |
| Successful | 500 | 43 |
| HTTP 429 | 0 | 957 |
| Controlled HTTP 503 | 0 | 0 |
| Unexpected errors | 0 | 0 |
| Elapsed seconds | 30.658 | 0.199 |
| All responses/second | 16.309 | 5016.54 |
| Successful responses/second | 16.309 | 215.711 |
| Overall Average latency, ms | 23.874 | 7.729 |
| Overall p50 latency, ms | 21.35 | 5.038 |
| Overall p95 latency, ms | 47.0 | 13.813 |
| Overall Maximum latency, ms | 71.333 | 113.114 |
| Successful-request p95 latency, ms | 47.0 | 109.222 |

Overall overload throughput includes rejected requests and is not voting capacity.
Both profiles preserved protected state, passed pre/post health checks, verified
both databases and stored ballots, and accepted a fresh distinct voter's vote
after the measured traffic stopped. Final disposable state contained four votes,
four participation records, four integrity records, twelve preferences and zero
consumed reviews. All 370 audit entries verified. Containers, network, volume
and temporary port publication were removed after reporting.

Aggregate reports: [normal](integration-normal.json),
[overload](integration-overload.json). Results are local prototype evidence.

## Maintainer-controlled Git merge

Resolved file contents are prepared and tested, but a working-tree integration
does not record foundations as a Git merge parent. A read-only prediction still
finds overlapping history, including add/add paths introduced in foundations.
GitHub may therefore continue to show conflicts until the maintainer records
the actual merge.

The tested source tree is saved outside the repository in
`/private/tmp/evp-sec19-resolved-integration.tar.gz`, with a matching SHA256
manifest. It excludes ignored secrets, instance data and virtual environments.
For the proper merge, use GitHub Desktop to stash the current SEC19 changes,
then merge `foundation/baseline-prototype` into SEC19. Leave conflicts unresolved
for the agent to apply the prepared versions, then review/stage/commit the merge
manually. Do not switch to foundations or overwrite newer unrelated work.
The existing foundations stash is left intact.
