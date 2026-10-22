# SEC-19 checkpoint 4 — Recorded prototype measurements

Measured on 22 October 2026, using a disposable Docker project on the maintainer's
macOS machine. The application container reported Linux/aarch64, 10 visible CPUs,
Python 3.14.8, Gunicorn 26.2.0 and SQLite 3.46.1. Visible CPUs are not a guarantee of
dedicated compute. There were two synchronous application workers, a 1000 ms
SQLite busy timeout on both stores and existing `delete` journal modes.
Nginx used the normal configured 20r/s general rate with burst 40; authentication
and ballot POST rates remained 5r/s with burst 10. No pytest run was executing
alongside these measurements.

## Baseline and selected targets

First, a short direct-Gunicorn reference probe used 5 clients, 100 mixed protected
requests and no think time. It completed 100/100 requests without errors, with
p95 18.564 ms. This probes the current application/server on this machine; it
is **not** the original Flask-development-server baseline or a sustained capacity
estimate. The repeatable proxy profiles were then exercised at 20 clients/500
requests and 50 clients/1,000 requests, without reducing the requested scale.

The normal profile uses 1.25 seconds of think time per client to represent active
voters reading pages while remaining below the shared-IP edge allowance. The
overload profile deliberately removes pacing. Both use authenticated dashboard,
card/eligibility and ballot-page GETs. Fixture preparation, health/integrity
verification and pre/post voting demonstrations are outside the measured interval.

| Metric | Direct reference probe | Normal through proxy | Overload through proxy |
| --- | --- | --- | --- |
| Clients / observed peak in flight | 5 / 5 | 20 / 20 | 50 / 50 |
| Timed requests | 100 | 500 | 1,000 |
| Successful requests | 100 | 500 | 42 |
| HTTP 429 | 0 | 0 | 958 |
| Controlled HTTP 503 | 0 | 0 | 0 |
| Unexpected errors | 0 | 0 | 0 |
| Elapsed seconds | 0.223 | 30.552 | 0.190 |
| All responses/second | 447.709 | 16.366 | 5,254.804 |
| Successful responses/second | 447.709 | 16.366 | 220.702 |
| Overall average latency, ms | 10.795 | 19.909 | 7.088 |
| Overall p50 latency, ms | 10.023 | 18.694 | 4.598 |
| Overall p95 latency, ms | 18.564 | 38.184 | 12.344 |
| Overall maximum latency, ms | 31.606 | 88.728 | 133.280 |
| Successful-request p95 latency, ms | 18.564 | 38.184 | 106.466 |
| Rejected-request p95 latency, ms | — | — | 9.799 |

The overload overall percentile is dominated by fast 429 responses. It does not
mean accepted application requests became faster. Its offered/rejected burst
throughput is **not** sustainable application capacity, vote throughput or a
national-election performance claim. Results vary with Docker allocation, host
activity, database size and workload. This is one measured run of each profile,
not a statistical confidence interval or national-scale DDoS demonstration.

## Post-load evidence

Every profile passed liveness/readiness, both SQLite structure/foreign-key checks,
existing audit-chain validation and stored-ballot MAC/tally verification. Protected
row snapshots matched across the timed interval except permitted session activity.
A new distinct eligible voter successfully voted after every run. No concurrent
same-voter voting was exercised or newly solved by this work.

The profiles ran sequentially on the same disposable volume:

| Profile | Accepted votes during timed load | After fresh post-load vote | Preferences / evidence after verification |
| --- | --- | --- | --- |
| Direct reference | 1 unchanged | 2 | 6 / 2 |
| Normal | 3 unchanged | 4 | 12 / 4 |
| Overload | 5 unchanged | 6 | 18 / 6 |

All six final accepted ballots verified, both stores passed explicit integrity
checks, and all 405 audit-chain entries verified. The disposable containers, network and volume
were removed after reports were copied out. Development databases were never
mounted. One pre-existing SQLAlchemy reserved-`metadata` warning was emitted.

Aggregate machine-readable evidence:

- [Direct reference](baseline.json)
- [Normal profile](normal.json)
- [Overload profile](overload.json)

## Reproduction

Follow [the load-tool commands and methodology](../../tools/README.md). To include
the short direct reference before the two normal commands, run inside that same
disposable stack:

```bash
docker compose -p evp-sec19-load -f compose.yaml -f docker/compose.sec19-load.yaml exec -T web python -m tools.load_test --profile normal --base-url http://127.0.0.1:5056 --concurrency 5 --requests 100 --think-time 0 --output /tmp/baseline.json
```

Using the direct URL intentionally bypasses Nginx only for this reference probe.
The normal and overload acceptance measurements use `http://proxy:5056`.
