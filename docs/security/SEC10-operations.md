# SEC10 — Sensitive Data Protection in Transit

This document describes the implemented local secured configuration, its trust
boundaries, acceptance evidence and operator procedures. It is a demonstration
prototype, not a production-readiness certification. No deployment, trust-store
installation, key rotation, database reset or migration is performed by this guide.

## Scope and security contract

Protect voter, authentication, ballot and election information on every network
hop used by this deployment. The secured configuration encrypts browser-to-Caddy
and Caddy-to-Gunicorn traffic. Both local SQLite stores are file I/O, not network
database connections; at-rest protection belongs to SEC11. No outbound Python
registry/API client currently exists. A future remote component needs a reviewed
TLS connection with certificate/hostname verification and timeouts.

The threat actor may observe/modify network traffic, send arbitrary HTTP requests,
forge forwarding headers/Host values, or run an authenticated ineligible account.
The host, Docker administrator, application process, approved configuration and
trust anchors are trusted. An attacker controlling those can replace policy,
read plaintext in process memory, steal keys or join Docker networks. SEC10 does
not protect against that level of compromise.

TLS authenticates servers, not voter identity or voter intent. Existing MFA,
password policy, SEC-01 authority checks, SEC08 ballot verification, SEC13 separate
approval, SEC17 publication and SEC12 audit handling remain independently required.
There is no client-certificate/mTLS requirement in this implementation.

## Architecture and data flow

```mermaid
flowchart LR
    B["Browser or verified TLS client"]
    H["HTTP landing port 5080"]
    subgraph EDGE["Boundary 1: host loopback and edge network"]
        G["Caddy HTTPS port 5443"]
    end
    subgraph INTERNAL["Boundary 2: internal protected network"]
        A["Gunicorn TLS port 5444"]
        P["Flask transport policy and existing security guards"]
    end
    subgraph STORAGE["Boundary 3: host-mounted local storage"]
        D["Application SQLite"]
        R["Synthetic registry SQLite"]
    end
    B -->|"TLS: verify evp.test and gateway CA"| G
    B -->|"Plain HTTP: synthetic negative checks only"| H
    H -->|"GET/HEAD: fixed HTTPS root; other methods: 403"| B
    G -->|"TLS: verify app and upstream CA"| A
    A --> P
    P -->|"Local file I/O"| D
    P -->|"Local file I/O"| R
```

| Component/link | Implemented setting | Authority or limitation |
| --- | --- | --- |
| Browser -> gateway | `https://evp.test:5443`, TLS 1.2/1.3 | Client verifies CA, DNS SAN and certificate validity |
| Plaintext landing | `http://evp.test:5080` | Never proxied; fixed 302 for GET/HEAD, 403 for writes; bad Host gets 400 |
| Gateway -> app | `https://app:5444`, public CA trust pool, verified name `app` | HTTP/1.1 inside TLS; no insecure verification or HTTP fallback |
| Application listener | Gunicorn TLS 1.2 minimum; no host-published app port | Actual socket scheme; forwarded headers cannot establish HTTPS |
| Docker networks | Gateway joins edge and protected; app joins protected only | Network segmentation supplements TLS; Docker admins remain trusted |
| Application Host | Fixed `evp.test:5443` forwarded by gateway | Validate original external Host before replacing upstream Host |
| Cookies/HSTS | Secure and HttpOnly cookies; HSTS 300 seconds | HSTS only on HTTPS; no preload or includeSubDomains |
| Keys and trust | Service-specific read-only leaf mounts plus public CA | CA signing key and other service's private key are never mounted |

Dockerfile EXPOSE metadata does not publish a port or prove isolation. Effective
Compose configuration and container port bindings are tested. On Linux the host
administrator may still reach container addresses; there is no claim of isolation
from a privileged host. An internal network alone would not encrypt traffic.

### UML sequence: accepted ballot and failed transport

```mermaid
sequenceDiagram
    participant V as Voter browser
    participant G as Caddy gateway
    participant A as Gunicorn and Flask
    participant S as Local SQLite stores
    V->>G: Establish TLS, verify gateway certificate
    G->>A: Establish TLS, verify app certificate and hostname
    alt Upstream certificate fails verification
        G-->>V: Generic HTTPS 502, no HTTP retry
    else Verified upstream connection
        V->>G: HTTPS login, MFA and ballot review requests
        G->>A: Forward requests over verified TLS
        A->>S: Check identity, policy, eligibility and review state
        A-->>G: Signed ballot review over TLS
        G-->>V: HTTPS signed ballot review
        V->>G: HTTPS confirmation envelope
        G->>A: Envelope over verified TLS
        A->>S: Recheck eligibility and integrity; atomically accept
        A-->>G: Confirmation over TLS
        G-->>V: HTTPS confirmation
    end
    V->>G: Plain HTTP POST (synthetic negative test)
    G-->>V: 403; no upstream request or session cookie
```

## Attack tree

Root goal: disclose or alter protected information through a transport weakness.
The root and its branches are OR alternatives; AND prerequisites are explicit.

```text
ROOT [OR]
+-- Obtain plaintext traffic [OR]
|   +-- Send credentials/ballots to a development HTTP origin
|   |   Control: separate explicit secured deployment; start at HTTPS
|   |   Residual: first HTTP transmission cannot be undone by rejection
|   +-- Bypass gateway through a published application port
|   |   Control: no app port publication; TLS-only app listener
|   +-- Make gateway use HTTP to app
|       Control: HTTPS-only upstream configuration and negative trust tests
+-- Impersonate a TLS server [AND]
|   +-- Intercept/reroute a connection
|   +-- Supply a certificate accepted by its client
|       Control: chain, hostname, validity verification on both network hops
|       Residual: compromised approved CA/private key or trusted host
+-- Bypass request admission [OR]
|   +-- Forge Forwarded/X-Forwarded-Proto/Host headers
|   |   Control: fixed Host/origin policy, no ProxyFix, real socket scheme
|   +-- Replay a plaintext POST through a body-preserving redirect
|   |   Control: writes get 403; only GET/HEAD receive a fixed-root 302
|   +-- Negotiate obsolete TLS
|       Control: TLS 1.2 minimum; real protocol rejection tests
+-- Steal authentication/trust material [OR]
    +-- Capture a session cookie on ordinary HTTP
    |   Control: Secure/HttpOnly cookies; plaintext admission rejection
    +-- Extract a key from Git, build context, container or request logs
        Control: exclusions, scoped mounts, restricted logs, offline CA handling
        Residual: compromised host/process and operator mistakes
```

## STRIDE assessment and issue boundaries

| STRIDE category | Concrete threat | Implemented treatment | Residual risk / owner |
| --- | --- | --- | --- |
| Spoofing | Fake gateway/app certificate; forged scheme or Host | Verify CA/name/validity; fixed authority; forwarding overrides disabled | Approved CA/host compromise; managed trust lifecycle |
| Tampering | Change traffic or downgrade a link | TLS on both hops, minimum TLS 1.2, no plaintext fallback | Endpoint compromise; SEC08 still verifies ballot evidence |
| Repudiation | Claim TLS proves an individual's ballot intent | Preserve existing authentication/audit controls; do not make that claim | SEC12 audit evidence; TLS is not a voter signature |
| Information disclosure | Plaintext payload, cookies or sensitive proxy logs | TLS, Secure cookies, no proxying HTTP, fixed redirects, restricted transport logs | Initial HTTP exposure, browser/process compromise, traffic timing; SEC06/07/11 address other privacy/storage concerns |
| Denial of service | Expiry or bad trust blocks service; handshake flood | Fail closed and document safe renewal/recovery | No automatic renewal, rate limiting or HA; SEC19/20 |
| Elevation of privilege | Treat HTTPS as authorization | Existing MFA/password/role/age/registry/approval gates retained and tested | SEC01/03/04/13 remain independent controls |

Gateway logs are restricted to fatal messages and access logs are disabled; this
reduces transport diagnostics. Application audit behavior is preserved. The app
sees the gateway as its network peer; forwarded client-IP reconstruction and new
monitoring/alerting are not implemented here (SEC12/14). No sensitive packet/body
capture is required for acceptance evidence.

## Acceptance evidence and completion limits

| Criterion | Evidence to review | What it establishes |
| --- | --- | --- |
| AC1 | [Transport policy tests](../../tests/test_transport.py), [effective Compose checks](../../tests/test_secure_compose.py), [live workflows](../../tests/test_transport_live_workflows.py) | Early plaintext denial, no published app ports, actual protected workflows through both encrypted connections |
| AC2 | [Gateway tests](../../tests/test_gateway_tls.py), authenticated-cookie plaintext negative case in live workflows | Fixed navigation redirects, write rejection, hostile Host/forwarding resistance, no accepted plaintext ballot |
| AC3 | [TLS listener tests](../../tests/test_tls_server.py), gateway trust/protocol tests, [smoke command](../../scripts/check_tls_deployment.py) | Verified real handshakes, TLS versions, bad trust/name/expiry handling; frontend smoke evidence |
| Existing controls | [Secured logical workflows](../../tests/test_transport_workflows.py), live workflows and full regression suite | MFA, password/CSRF, eligibility/age, signed ballot acceptance/replay, dual approval and verified result release remain effective |

The last implementation run recorded 797 passing Python tests with live Docker
checks enabled. This is historical local evidence, not an assertion about future
runs, an actual staging/production deployment, or the hosted CI result. The
`Pytest` job remains stable and `SEC10 TLS integration` runs the opt-in Docker cases.
Record the reviewed commit identifier, command, test summary, runtime versions and
deployment identity when collecting new evidence; keep keys, cookies, MFA secrets,
credentials, envelopes and ballot content out of evidence attachments.

```bash
SEC10_DOCKER_TESTS=1 python -m pytest -q
python scripts/check_tls_deployment.py
```

WSGI HTTPS flags alone do not prove encryption. The smoke command proves frontend
TLS/policy responses, not upstream verification in isolation. The live gateway
negative tests intentionally break upstream CA/name trust to verify that link.
Docker-only skips cannot satisfy AC3. Browser trust-store installation and the
complete chosen production hosting architecture require separate operator review.

## Preflight and local launch

1. Use a dedicated synthetic environment and the local origin `evp.test:5443`.
   Confirm Python dependencies, Docker/Compose and OpenSSL are available. Review
   [README launch instructions](../../README.md#sec10-increment-3-verified-https-gateway-and-secured-compose).
2. Stop the development Compose instance and standalone TLS listener before using
   the same data directory. Preserve a consistent backup of both SQLite stores;
   retain application/audit/ballot verification keys separately under access
   control. Existing SEC08 data still needs its original keys. Do not print them.
3. Check schema compatibility. `init-db` creates missing tables but does not add
   columns to existing tables. An error such as `no such column:
   election.results_released` requires a reviewed schema migration if preserving
   data. Do not turn a SEC10 rollout into an implicit `init-db --reset`; that
   deletes both managed stores. Database recovery/migration is separate work.
4. Validate certificate trust/name/validity and key permissions using the commands
   below. Generate local material only when needed; do not overwrite existing
   files. Keep the CA signing key offline after issuance. The generator creates
   it locally and does not itself move it offline or install system trust.
5. Validate Compose without displaying interpolated secrets, then build and launch
   explicitly with the secured file. Never combine it with `compose.yaml`.

```bash
docker compose -f compose.secure.yaml config --quiet
docker compose -f compose.secure.yaml build app
docker compose -f compose.secure.yaml up -d
docker compose -f compose.secure.yaml ps
python scripts/check_tls_deployment.py
```

On a fresh store initialize tables first using the README command. Do not seed
public demo accounts into staging/production. A nonzero command, failed smoke
check, incompatible schema, or failed certificate validation means rollout is
incomplete. Do not bypass verification or open an HTTP app port to make it pass.

## Certificate inspection and renewal

Local material: a 365-day test CA and separate 30-day leaf certificates for
`evp.test` and `app`. Leaf keys are unencrypted files with owner-only permissions;
the generator uses private directories and refuses existing output destinations.
Git/build exclusions cover `local-certs/`. Copying material to another directory
inside the repository can invalidate those guarantees; review paths explicitly.
No automatic renewal, revocation checking, trust installation or hot reload is
implemented. Clients validate new handshakes; existing TLS sessions are not forcibly
terminated when a certificate expires.

Check public certificate metadata and both server identities without exposing keys:

```bash
openssl x509 -in local-certs/gateway/tls.crt -noout -subject -issuer -dates
openssl x509 -in local-certs/app/tls.crt -noout -subject -issuer -dates
openssl verify -CAfile local-certs/ca/ca.crt -purpose sslserver -verify_hostname evp.test local-certs/gateway/tls.crt
openssl verify -CAfile local-certs/ca/ca.crt -purpose sslserver -verify_hostname app local-certs/app/tls.crt
openssl x509 -in local-certs/gateway/tls.crt -noout -checkend 604800
openssl x509 -in local-certs/app/tls.crt -noout -checkend 604800
openssl x509 -in local-certs/ca/ca.crt -noout -checkend 604800
```

A nonzero `-checkend` result means expiry is within seven days (or inspection
failed). Schedule an operator check before that window; no alert scheduler is
provided. The application launcher also checks that its private key matches its
certificate and denies group/other key permissions at startup. Do not display
private-key contents to troubleshoot it.

For a complete local rotation, use a new destination under the ignored directory:

```bash
python scripts/generate_tls_certs.py --output local-certs/next
```

This generates a **new CA as well as new leaf keys**. It is not same-CA renewal.
Choose another unused name if `next` exists. Validate both new leaves with
`local-certs/next/ca/ca.crt`, preserve the previous material securely, arrange
explicit client trust for the new public CA, and keep the new CA signing key
offline. Do not mount that signing key in any service.

During a planned interruption, stop the secured services, select the replacement
root and recreate both services together:

```bash
docker compose -f compose.secure.yaml down
SEC10_CERT_DIR=./local-certs/next docker compose -f compose.secure.yaml up -d --force-recreate
python scripts/check_tls_deployment.py --ca local-certs/next/ca/ca.crt
```

Persist the chosen `SEC10_CERT_DIR` in the local environment configuration so the
next launch uses the same root. Update any explicitly installed browser/client
trust as an operator action; the smoke command's `--ca` does not install trust.
Application, audit and ballot integrity keys are not TLS keys and must remain
unchanged during this operation. Both databases remain mounted and are not reset.

## Failure handling and rollback

| Symptom | Inspect | Safe action |
| --- | --- | --- |
| Connection refused | Service state, bind/port, startup validation | Correct launch configuration; never substitute the development HTTP service |
| CA/SAN/expired gateway certificate | Public certificate metadata and client trust | Correct the identity/chain or replace certificate; do not use `curl -k` as evidence |
| Generic HTTPS 502 | App state, upstream CA/name/expiry, app key permission/match | Restore valid upstream TLS material/configuration; no HTTP retry |
| 400 invalid Host | Dedicated hostname/port and fixed authorities | Use the documented authority or consistently review deployment-specific settings |
| HTTP 403 | Plaintext write attempt | Start the workflow at HTTPS; do not redirect/replay a protected POST body |
| Missing database column | Schema version, independent backup/migration history | Reviewed migration, or an explicitly authorized destructive reset for disposable data |
| Browser upgrades HTTP landing port to HTTPS | HSTS cached for this hostname | Use the correct HTTPS origin; HSTS applies across ports and may outlive a failed rollout |

To roll back a failed local TLS rotation, stop the services, restore the prior
certificate root/configuration and corresponding client trust, recreate services
and rerun smoke/live checks. Roll back only to valid, uncompromised certificates.
If a leaf or CA signing key is compromised, stop affected services, use new keys
and trusted issuance, replace affected trust and restart; do not restore the
compromised material. Broader incident recovery, data backups and availability
engineering remain SEC20/19. No automatic HTTP downgrade is an acceptable rollback.

## Staging/production review checklist

The supplied Compose deployment is loopback-only and fixed to local test names.
Do not publish it unchanged or expose `flask run`. A hosting provider may replace
Caddy/Gunicorn TLS if it supplies equivalent verified encrypted connections.

- [ ] Document every network hop, termination point and trust owner, including
  managed ingress-to-app and any future remote registry/database/API connection.
- [ ] Use separate environment-specific identities, keys, certificates and stores;
  do not reuse the local test CA, credentials or data.
- [ ] Match origin, allowed Host/port, DNS SANs, certificate chain and upstream SNI
  consistently. Change the deployment-specific gateway configuration as well as
  application settings; `.env` alone cannot retarget the fixed local Caddyfile.
- [ ] Confirm every protected network hop is TLS 1.2+ with server authentication;
  public HTTPS terminating before a plaintext backend is insufficient for this
  deployment's SEC10 interpretation. Verify provider guarantees with evidence.
- [ ] Confirm no direct plaintext app port, forwarded-header trust bypass, mixed
  content or HTTP form/redirect target; preserve all existing authorization gates.
- [ ] Use managed renewal and restricted key distribution with named operators;
  test expiry/replacement/failure behavior and retain a safe encrypted rollback.
- [ ] Start with reviewed HSTS settings. HSTS is hostname-wide across ports; do not
  enable subdomain coverage/preload without a separate domain-wide deployment plan.
- [ ] Review proxy diagnostics, audit peer-IP semantics and monitoring ownership;
  current restricted gateway logging has a documented troubleshooting cost.
- [ ] Confirm schema compatibility, preserve both stores and original SEC08 keys,
  and collect passing real-TLS, negative-trust and protected-workflow evidence.
- [ ] Record hosted CI/deployment results separately from the historical local test
  run. Have the maintainer review the concrete environment before rollout.

## Primary references

The implementation and issue boundaries above are project-specific. External
references explain the underlying transport, HSTS and network mechanisms:

- [OWASP TLS guidance](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
- [OWASP HSTS guidance](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html)
- [Caddy upstream TLS/Host settings](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
- [Gunicorn TLS and forwarded-header settings](https://gunicorn.org/reference/settings/)
- [Docker Compose networks](https://docs.docker.com/reference/compose-file/networks/)
- [OpenSSL verification](https://docs.openssl.org/3.6/man1/openssl-verification-options/)
