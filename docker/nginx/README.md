# SEC-19 prototype serving and request filtering

```text
Browser -> localhost:5056 -> Nginx proxy
        -> internal web:5056 -> 2 Gunicorn sync workers -> existing Flask services
        -> existing application and citizen-registry SQLite stores
```

One application container shares the existing host-visible instance directory
between worker processes. Initialization and seeding run once before Gunicorn;
workers construct independent Flask apps/SQLAlchemy pools. This is process-level
concurrent capacity, not geographic or independent infrastructure redundancy.

## Commands

```bash
docker compose up --build -d
docker compose ps
docker compose logs proxy web
docker compose exec proxy nginx -t
docker compose run --rm web python -m pytest -q
docker compose down
```

Normal shutdown preserves `instance/docker`. Native local Python still uses
`python -m flask --app evp run` and has no proxy/rate limits. Gunicorn's dependency
has a platform marker so Windows users can install local requirements too.

## Limits and configuration

Optional overrides go in the local ignored `.env` or shell. Restart/recreate the
services with `docker compose up -d` after changing settings. The official Nginx
entrypoint renders `default.conf.template`; Nginx validates its rendered syntax
on startup. Invalid values prevent proxy startup rather than silently disabling
filtering. General and stricter limits apply together, with immediate rejection
once their burst allowance is exhausted (`nodelay`, no proxy delay queue).
After editing the template itself, run `docker compose restart proxy` to rerender
and load it; source bind mounting does not automatically reload Nginx.

| Setting | Default | Meaning |
| --- | --- | --- |
| `WEB_CONCURRENCY` | `2` | Positive number of Gunicorn worker processes |
| `GUNICORN_TIMEOUT_SECONDS` | `30` | Positive Gunicorn worker timeout |
| `EVP_GENERAL_RATE` | `20r/s` | Per-client general request rate |
| `EVP_GENERAL_BURST` | `40` | General excess-request burst allowance |
| `EVP_AUTH_RATE` | `5r/s` | Per-client authentication POST rate |
| `EVP_AUTH_BURST` | `10` | Authentication POST burst allowance |
| `EVP_BALLOT_RATE` | `5r/s` | Per-client ballot POST rate |
| `EVP_BALLOT_BURST` | `10` | Ballot POST burst allowance |
| `EVP_MAX_BODY_SIZE` | `256k` | Request body ceiling; matches existing voter transport bound |

The general bucket covers normal application and static routes. Authentication
POSTs to `/login`, `/register`, `/password`, `/mfa` and `/mfa/setup` also use the
authentication bucket. POSTs to `/voter/elections/<id>` and its `/confirm` route
also use the separate ballot bucket. GETs in those locations use only the general
bucket. Buckets are shared by Nginx workers. Clients behind the same NAT may share
a bucket; Docker Desktop may also present multiple host clients as one peer.

`/health/live` and `/health/ready` have exact-match locations with no rate bucket.
Both services use readiness healthchecks; Compose waits for a healthy application
before starting Nginx. Healthchecks report status, not an automatic failover or
restart policy. Ongoing application readiness failures propagate through the
proxy health endpoint; Compose does not continuously withdraw unhealthy workers.

## Request ordering and controlled errors

Filtering occurs before forwarding to Flask, including state-changing POSTs.
Rejected requests return JSON HTTP **429** with `Retry-After: 1`; oversized bodies
return **413**. Proxy connection/timeout failures return controlled **503**.
Existing application responses, including eligibility denial and integrity
errors, pass through. Requests are never automatically retried upstream.

Nginx buffers incoming request bodies and outgoing responses. Connect timeout is
3 seconds; upstream send/read timeouts are 30/35 seconds; client header/body idle
timeouts are 10 seconds. These limit idle waits, not an absolute transfer duration.
Gunicorn has a 64-connection backlog and a 30-second graceful shutdown timeout.
For deliberate worker-timeout changes, review proxy timeouts too.

A proxy timeout or lost response cannot prove a mutation was not committed.
Inspect the application's existing confirmation/state before retrying a ballot.
A proxy **429** is different: that rejected request was not forwarded at all.

Operational access logs include socket client, method, path without query string,
status, elapsed time and rate-limit outcome. They exclude cookies and POST bodies.
These logs provide availability evidence, not a new SEC-14 monitoring system.

## Forwarding trust and scope

Rate keys use the direct socket peer, never submitted forwarding headers. Nginx
replaces `X-Forwarded-For`, `X-Real-IP` and `X-Forwarded-Proto`, clears other
forwarding claims, and preserves the original Host header/port. Docker enables
Flask's one-hop `ProxyFix` only for client address and scheme, preserving existing
audit/SEC14 client attribution. Local Python defaults to ignoring these headers.
Do not publish Gunicorn directly with `TRUST_PROXY_HEADERS=1`, or place another
unconfigured proxy in front of this setup. Containers on the Docker network and
the Docker host remain trusted parts of this local boundary.

This prototype does **not** demonstrate national-scale volumetric DDoS capacity.
Local rate/burst filtering cannot protect a saturated host/network or identify
distributed hostile clients. Managed DDoS mitigation, WAF/CDN, distributed load
balancing, horizontally scaled application instances and a production database
architecture are outside scope. Existing SEC-01/SEC-05/MFA/audit/SEC-02 controls
are reused, not newly implemented by SEC-19. Measured load targets and SQLite
pressure behavior are addressed in later SEC-19 checkpoints.

References: [Nginx request limiting](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html),
[Gunicorn settings](https://gunicorn.org/reference/settings/).
