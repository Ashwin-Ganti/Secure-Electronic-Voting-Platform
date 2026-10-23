# SEC-20 critical-service and election-data recovery

Requirement: "The platform shall provide a tested mechanism for restoring
committed election data and critical voting functionality following simulated
application, database or service failure."

Selected solution: automated versioned backups with integrity-verified restore
and tested recovery procedures. This local SQLite prototype provides paired
recovery sets, configurable scheduling/retention, staged alternate-directory
restoration and isolated drills. It does not provide production disaster recovery.

For acceptance evidence and current results see [Traceability](#acceptance-criteria-and-traceability)
and [Final validation](#final-validation). For a safe video walkthrough see
[the disposable manual demonstration](DEMONSTRATION.md). All Git mutations and
the five checkpoint commits remain the maintainer's responsibility.

## Architecture

```text
Browser -> Nginx -> Gunicorn / Flask
                         |
                +--------+--------+
                |                 |
           evp.sqlite    citizen_registry.sqlite
                +--------+--------+
                         |
              single backup worker (read-only source mount)
                         |
              SQLite Connection.backup(), each store separately
                         |
              SQLite integrity + FK/schema checks + SHA-256
                         |
              complete manifest -> publish versioned recovery set
                         |
              separate backup_data Docker named volume

Restore: stop backup worker -> verify selected pair -> stage both copies
         -> verify hashes/integrity/audit -> publish NEW directory
         -> stop services -> select BOTH restored paths/mounts
         -> restart -> health/integrity/audit/authentication/voting checks
```

The worker schedules outside web processes; it introduces no public recovery API,
new queue, cloud service or production deployment layer. Backups are individually
consistent SQLite snapshots, not a distributed cross-store transaction. See the
limitations below before interpreting RPO/RTO or integrity claims.

## Manual backup and verification

With the existing local environment activated and `.env` prepared:

```bash
python -m flask --app evp backup create
python -m flask --app evp backup list
python -m flask --app evp backup verify <recovery-id>
```

`create` prints the recovery ID. `list` prints JSON with verified/invalid status;
verification errors exit nonzero. These operator commands expose no HTTP route.
Both source stores must already exist and contain the application's tables;
backup commands never initialize, seed, reset or migrate them.

Default storage is the project-root `backups/`, outside Flask's live `instance/`:

```text
backups/
  backup-<UTC timestamp including microseconds>-<random UUID>/
    evp.sqlite
    citizen_registry.sqlite
    manifest.json
```

Override `BACKUP_DIRECTORY` through the environment. Relative paths resolve
against the project root. Keep it separate from live data; an instance-directory
backup root is rejected. Custom local paths should be outside the repository or
covered by local ignore rules; do not commit recovery data.

The version-1 manifest records the UTC creation time, recovery ID, completion
status, application label and each fixed filename, byte count, SHA-256, SQLite
integrity status, schema fingerprint and SQLite user-version number. It contains
no row dumps, credentials, encryption/signing keys or host database paths.

The JSON structure is:

```text
format_version: 1
recovery_id: backup-<UTC microsecond timestamp>-<UUID>
created_at: <UTC ISO timestamp>
application: group24-evp
status: complete
databases:
  evp.sqlite:
    filename, size_bytes, sha256, integrity="ok", schema_sha256, user_version
  citizen_registry.sqlite:
    filename, size_bytes, sha256, integrity="ok", schema_sha256, user_version
```

Verification requires the supported version, matching ID, UTC metadata, complete
status, both fixed filenames and regular files, recorded sizes/digests and fresh
SQLite/schema checks. Missing, extra, linked or malformed files are refused.
Manifests are metadata, not a place to store signing keys or row exports.

SQLite's online backup API snapshots committed state, including WAL commits.
Both snapshots must pass full SQLite integrity checks, foreign-key checks and
required-table checks before a hidden staging directory is renamed into a
completed recovery set. Failures remove staging and do not publish a partial pair.
A bounded operation deadline prevents indefinite backup retries under contention
(`BACKUP_TIMEOUT_SECONDS`, default 30 seconds in Flask configuration).

Each snapshot is independently consistent. Sequential snapshots are **not** one
atomic transaction across both databases. Quiescing writers gives the strongest
paired application-level recovery point. SHA-256 detects changes relative to a
trusted manifest; an attacker who can replace both files and manifest can rewrite
the checksums. Recovery sets are not signed by this checkpoint.

Backups contain sensitive account, MFA, registry, audit and ballot state. New
recovery directories/files use restrictive POSIX permissions (700/600); filesystem
ACLs and host access still matter. Existing directory permissions are unchanged.
No backup encryption or new key-management scheme is introduced. Keep existing
audit and ballot verification keys separately available and unchanged for later
recovery verification; no secret keys are included in the manifest. Backup and
recovery-artifact directories are Git-ignored and excluded from Docker builds.

Existing audit records are included in the application snapshot. Manual CLI
operations now reuse the existing SEC12 audit service for backup-created,
verification-failed and restore-initiated/completed/failed events. See the audit
limitations below. Existing application behavior and session limits are unchanged.

Targeted tests use temporary databases and temporary backup directories:

```bash
python -m pytest -q tests/test_recovery_backups.py
python -m pytest -q tests/test_recovery_scheduler.py tests/test_recovery_compose.py
python -m pytest -q tests/test_recovery_restore.py
```

## Automatic backups and retention

Normal `docker compose up --build` now starts one `backup` service after `web`
becomes healthy. It builds the existing runtime image target and runs:

```bash
python -m flask --app evp backup watch
```

It creates the first backup immediately, then repeats at start-to-start intervals
without overlapping cycles or replaying missed intervals. Scheduling is separate
from Gunicorn, so changing the web worker count does not multiply backup jobs.
An OS file lock prevents a second scheduler using the same backup directory;
the OS releases ownership when the worker exits or crashes. The persistent
`.worker.lock` file itself is not a stale lock and should not be deleted.

| Setting | Default | Purpose |
| --- | --- | --- |
| `BACKUP_INTERVAL_SECONDS` | `300` | Target interval between backup starts |
| `BACKUP_RETENTION_COUNT` | `10` | Number of newest verified sets retained |
| `BACKUP_DIRECTORY` | `backups` locally; `/app/backups` in Compose | Recovery storage |

Set interval/retention overrides in your existing local `.env`; examples are in
`.env.example`. Recreate the service with `docker compose up -d --build` after
changes. Invalid interval/retention values make the worker process exit with an
operator error rather than changing the HTTP application or silently disabling
backups. Docker's restart policy may keep restarting that process until the
configuration is corrected; inspect the worker logs when backups are absent.

Only a successful new backup triggers retention. The newest configured count and
the current cycle's recovery set are preserved. If the protected current set is
older than that group, it is retained in addition. Manual `backup create` does
not prune immediately; the next successful automatic cycle applies retention.
Invalid sets, hidden staging, lock files, symlinks and unrelated artifacts are
never automatically deleted; an operator must inspect/remove them. The count is
therefore a limit on eligible verified sets, not a total disk-space guarantee.

Backup failures are reported as `backup_failed` and retried at the next interval;
they do not prune existing sets. Retention failures are separately reported as
`retention_failed`; a newly created recovery set remains usable. `--once` runs one
cycle and exits nonzero on either failure, useful for a manual check:

```bash
docker compose logs --tail=50 --timestamps backup
docker compose exec web python -m flask --app evp backup list
docker compose exec web python -m flask --app evp backup verify <recovery-id>
docker compose exec web python -m flask --app evp backup create
```

For an explicit one-cycle worker check, stop the scheduler first to avoid its
exclusive lock, then restart it afterwards:

```bash
docker compose stop backup
docker compose run --rm --no-deps backup python -m flask --app evp backup watch --once
docker compose up -d backup
```

Native Python development remains opt-in: run `backup watch` in another terminal
after initializing/seeding both stores. Ctrl+C/SIGTERM stops interval waiting;
an active bounded backup can finish first. No jobs start during Flask app
construction, tests, requests, or native Flask startup.

The prototype RPO is approximately five minutes at the default interval **while
backups succeed**, plus snapshot execution/scheduling delay. Failed backups or a
stopped worker increase the recovery gap. This is not a zero-data-loss guarantee.
Use logs and `backup list` to check that a recent verified point actually exists;
process uptime or application readiness alone does not prove backup freshness.

## Separate Docker persistence

- Live stores remain at `./instance/docker`, mounted as `/app/instance` in `web`.
- The backup worker mounts that same live directory read-only; it does not seed,
  initialize, migrate or write audit events into live databases.
- A separate project-scoped named volume, `backup_data`, is mounted at
  `/app/backups` in both `web` (manual commands) and `backup` (automation).
- `docker compose down` preserves both the host live data and backup volume.
- **`docker compose down -v` deletes the named backup volume/recovery sets.** It
  still preserves the host live databases. Export recovery sets outside that
  volume before deliberately removing it if they must be retained.
- The SEC-19 disposable test/load overrides redirect backup reads to their own
  isolated live-data volumes. Cleanup with `down -v` removes those test backups.
- `compose.secure.yaml` remains a separate SEC10 configuration; this checkpoint
  adds automation to default development Compose only.

The source directory's read-only mount is compatible with the current default
SQLite rollback journal. A future switch to WAL must ensure SQLite's WAL/SHM
files remain readable/available to read-only snapshot connections; SEC-20 does
not change journal mode. This local volume is independent of live-file loss but
shares the Docker host's failure domain: it is not an offsite/host-loss backup.

## Verified restore to a new directory

Restore never overwrites an existing directory or individual database, and it
does not change running application configuration. There is no in-place/hot
replacement mode. Choose a fresh directory for each attempt:

```bash
# Native Python: stop any backup watch process first.
python -m flask --app evp backup restore <recovery-id> --target-dir recovery-artifacts/restored-demo
```

For Docker, use the existing persistent host mount for a NEW subdirectory:

```bash
docker compose build web backup
docker compose stop backup
docker compose run --rm --no-deps web python -m flask --app evp backup restore <recovery-id> --target-dir /app/instance/recovered-demo
```

This writes both databases and a `recovery.json` receipt under
`instance/docker/recovered-demo/` on the host. The original two database files
remain unchanged apart from best-effort CLI audit events. `--no-deps` avoids
starting or seeding the broken application as a prerequisite to recovery. Keep
the existing local `.env` and original audit/ballot verification keys available;
restore does not initialize missing live stores or regenerate their keys.

The backup worker must be stopped: restore holds its OS lock through source
verification, staging and publication, so retention cannot prune its source.
If you only wanted an alternate test copy, restart scheduling afterwards:

```bash
docker compose up -d backup
```

The restore sequence is:

1. Verify the selected manifest, both SHA-256 digests and SQLite integrity.
2. Reject existing destinations, backup-storage paths and destinations that
   would contain configured live files. A new subdirectory inside the current
   instance mount is allowed; it does not replace the active parent files.
3. Copy only the verified, closed recovery files into a hidden staging directory
   under the destination's parent. Both databases always come from the same ID.
4. Recheck staged hashes, schema, SQLite integrity and foreign keys. Reuse SEC12
   audit-chain verification against staged application data and the current key.
5. Add a metadata-only receipt and rename the whole directory into place once.

An invalid source, incorrect audit signing key, copy failure, staging mismatch or
failed publication exits nonzero without publishing a completed target. Cleanup
removes staging on handled failures. A process killed during staging can leave a
hidden `.sec20-restore-*` folder for operator review; it is not a published restore.
No pair of individual database replacements can leave a half-restored target.
Operators must reserve the target for this command and avoid concurrent filesystem
changes there. The directory rename is process-failure protection, not a promise
of durability against host power loss or storage failure.

The receipt records source ID, UTC restore time, original database fingerprints,
audit verification and approximate staging/verification duration. That duration
is not the complete service-recovery RTO; readiness/cutover timings are recorded
separately by the recovery drills and final startup rehearsal.

### Activate the restored pair only while offline

Keep the original databases for rollback. Stop all application processes and
SQLite viewers before changing live database paths/mounts. Never copy two restored
files over active SQLite databases. No automatic service cutover is performed.

For native Python, stop Flask first, then set BOTH `DATABASE_URL` and
`CITIZEN_REGISTRY_DATABASE_URL` to the absolute restored SQLite files in your
local configuration and restart. Use the same secrets/verification keys. Verify
readiness, database integrity, audit integrity and ballots before use; log in
again rather than relying on prior browser-session continuity.

For Docker, after the restore succeeds, run `docker compose down` (without `-v`).
Create an ignored `recovery-artifacts/compose.recovered.yaml` with this override,
using the exact restored folder from your command:

```yaml
services:
  web:
    volumes: !override
      - ./instance/docker/recovered-demo:/app/instance
      - backup_data:/app/backups
  backup:
    volumes: !override
      - ./instance/docker/recovered-demo:/app/instance:ro
      - backup_data:/app/backups
```

Start the explicitly selected pair and check it (all commands from project root):

```bash
docker compose -f compose.yaml -f recovery-artifacts/compose.recovered.yaml up -d
docker compose -f compose.yaml -f recovery-artifacts/compose.recovered.yaml exec web python -m flask --app evp check-db-integrity
docker compose -f compose.yaml -f recovery-artifacts/compose.recovered.yaml exec web python -m flask --app evp audit-verify
docker compose -f compose.yaml -f recovery-artifacts/compose.recovered.yaml exec web python -m flask --app evp verify-ballots
```

Then open `/health/live`, `/health/ready` and the application at
`http://localhost:5056`. Keep using the override for later Compose commands;
omitting it selects the original live folder again. Both web and backup mounts
must select the restored folder together. Existing normal startup's init/seed
behavior remains unchanged; restoration itself does not seed or migrate data.

### Audit history and recovery events

The restored application database retains its historical chain exactly as it was
in the snapshot. Restore verifies that chain before publication; it refuses a
key mismatch or invalid chain. It does not manufacture missing history or append
new operation events to immutable backups/staged historical data.

Manual CLI lifecycle events are best-effort writes into the CURRENT application
database. Backup-created is appended after snapshot creation and therefore is not
part of its own backup. Restore-initiated/completed/failed events stay in the old
store if you later activate the restored folder. They are not guaranteed to
survive a recovery to an older point. If the current store is missing, corrupt,
read-only, busy or has an invalid chain, the CLI warns on stderr and continues
the recovery operation without pretending an event was saved. Warnings do not
invalidate a successful, verified alternate restore. Automatic worker activity
remains in worker logs because it mounts live data read-only. This reuses SEC12;
it is not an independent external/durable recovery-audit architecture.

## Reproducible isolated recovery drill

This command NEVER simulates failure against the development databases. It
accepts no source-database or working-directory override: all source databases,
backups, restores and signing keys are created inside a private temporary
directory and cleaned up on exit, including handled failures. Host database and
backup environment variables are explicitly overridden for the temporary app.
Only an explicitly requested aggregate report is written outside that directory.

Native Python (with the normal project environment activated):

```bash
python -m tools.recovery_drill --scenario all --output recovery-artifacts/sec20-drill-local.json
python -m pytest -q tests/test_recovery_drill.py
```

Docker (no application startup/dependencies required):

```bash
docker compose build web
docker compose run --rm --no-deps web python -m tools.recovery_drill --scenario all --output /app/instance/recovery-artifacts/sec20-drill-docker.json
```

The Docker report appears at
`instance/docker/recovery-artifacts/sec20-drill-docker.json` on the host. A report
path is optional; without `--output`, JSON is printed only. Existing output files
are refused, so choose a new filename for another run. Individual scenarios are
available with `--scenario loss`, `--scenario corruption` or `--scenario tamper`.
No real passwords, OTPs, keys, card references, ballot choices or row digests are
included in the reports.

Each loss/corruption scenario:

1. Initializes both temporary stores with synthetic demo data and fresh ephemeral
   credentials/keys, using existing seeding and eligibility-review services.
2. Logs in through the actual password/MFA forms and commits a preferential vote
   through signed review, confirmation and the existing acceptance transaction.
3. Records private row fingerprints for every managed table, creates/verifies a
   recovery set, closes all source database connections, and removes both source
   stores or corrupts the temporary application store.
4. Confirms liveness still succeeds while readiness and integrity detect failure.
5. Restores to a fresh directory, constructs the app against BOTH restored files,
   checks both SQLite stores and `/health/live` plus `/health/ready`, and records
   elapsed time from restore initiation through those checks.
6. Compares every committed row before any new authentication writes. This covers
   account/password/MFA state, citizen DOB/citizenship/status/card credentials,
   mappings, election-specific eligibility/approvals, elections, candidates,
   anonymous votes, participation, integrity evidence and audit state.
7. Verifies the restored audit chain and the accepted ballot/tally; logs in anew
   as admin/voter with real MFA without resetting replay protection; checks an
   unlinked voter is denied and repeat voting remains refused.
8. Accepts another eligible voter's vote, then simulates inactivity in disposable
   server session rows and checks the existing admin 180/voter 600 second gates.
   There are no real clock waits or timing-based pass thresholds.

The tamper scenario first creates a healthy alternate restore, changes a backup
file, then proves checksum verification and both restore attempts fail. The
healthy target remains byte-for-byte unchanged and no new target is published.
It does not report an RTO because restoration is deliberately refused.

The measured duration is a local **in-process prototype RTO observation**: SQLite
restore, integrity, Flask app construction and test-client readiness requests.
It excludes human response, Docker image/container/proxy startup, network checks
and the subsequent authentication/voting smoke steps. It is not a production RTO
commitment. Whole-service startup validation remains part of final validation.

Tracked checkpoint-4 evidence contains only aggregate checks, counts and measured
times: `checkpoint4-native-drill.json` and `checkpoint4-docker-drill.json` beside
this guide. Actual recovery databases, ephemeral secrets and row snapshots are
never committed. Full-suite results and timing observations are recorded after
the checkpoint validation below.

### Checkpoint 4 observed validation

| Validation | Result |
| --- | --- |
| Full native `python -m pytest -q` | 1,621 passed, 22 skipped; 386.37 seconds |
| New dedicated drill tests | 7 passed |
| Docker recovery/security regression selection | 345 passed, 3 skipped; 123.90 seconds |
| Native loss / corruption / tamper drill | All checks passed |
| Docker loss / corruption / tamper drill | All checks passed |

The native skips are existing opt-in real Docker TLS gateway/workflow and proxy
tests. Real local TLS listener tests ran in the ordinary full suite. Docker's
three skipped recovery-Compose configuration checks require a Docker CLI inside
the image; they passed natively. These skips are not presented as executed tests.
Both environments reported the pre-existing SQLAlchemy reserved-`metadata` warning.

| Local drill environment | Loss RTO (seconds) | Corruption RTO (seconds) |
| --- | --- | --- |
| Native Python 3.14.5 | 0.017144 | 0.015041 |
| Docker Python 3.14.8 | 0.014788 | 0.012728 |

These are single observations for four accounts, 25 synthetic electors, one
election, three candidates and one committed preferential ballot. Recovery
preserved one participation record, one integrity record, three preferences and
zero consumed review records. Another ballot was accepted afterwards. Neither
table claims production capacity or complete container/service restart RTO.
The tamper case correctly refused recovery, so no success RTO is reported.

Docker validation used only the `evp-sec20-checkpoint4` disposable project and
named volumes; the project/volumes were removed afterwards. No development
databases, secrets or existing containers were reset. Full Docker-suite and
complete recovery/startup validation were deferred to checkpoint 5 and are
recorded below.

## Acceptance criteria and traceability

The implementation reuses existing controls; these criteria do not claim those
controls were introduced by SEC-20. All rows below passed the validation recorded
in `final-validation.json` and its referenced aggregate reports.

| AC | Result | Implementation / evidence |
| --- | --- | --- |
| AC1 versioned recovery sets | PASS | `recovery.create_recovery_set`; backup tests check pair, manifest, unique IDs and immutable earlier sets |
| AC2 supported consistent backup | PASS | SQLite `Connection.backup`; online WAL/uncommitted-state regression in `test_recovery_backups.py` |
| AC3 backup integrity | PASS | `_inspect`: SQLite integrity, FK and required-table checks before publication; failure cleanup tests |
| AC4 cryptographic file verification | PASS | SHA-256/size verification; altered/corrupt-file and manifest tests |
| AC5 paired recovery | PASS | `restore_recovery_set` copies the same manifest's two fixed files and verifies staging before directory publication |
| AC6 database loss | PASS | `test_recovery_drill[loss]`; final CLI/startup rehearsal removed both disposable source stores |
| AC7 database corruption | PASS | `test_recovery_drill[corruption]`; broken-source readiness/integrity detected before verified restore |
| AC8 bad backup rejection | PASS | Tamper drill plus failed-copy/inspection/publication tests; existing healthy targets never overwritten |
| AC9 critical functionality | PASS | Whole-row comparison, fresh password/MFA, SEC01 gates, verified old/new votes and actual post-cutover HTTP workflows |
| AC10 audit integrity | PASS | Existing SEC12 verifier on staging and post-restore; wrong-key refusal and historical-chain tests |
| AC11 automated backup | PASS | Single Compose worker, immediate first cycle/configurable interval; worker-loop/lock/retry tests and repeated Docker startup checks |
| AC12 retention | PASS | Newest-count/protected-set retention; invalid/in-progress/symlink exclusions and error tests |
| AC13 RPO | PASS | Default 300-second interval; approximate five-minute recovery gap while successful, plus duration/scheduling delay |
| AC14 measured RTO | PASS | Final native/Docker in-process drills and separate full offline Docker cutover observation |
| AC15 security regression | PASS | Full native/Docker suites; opt-in TLS/workflow and real Nginx tests executed separately |

The acceptance evidence is local prototype evidence. It is not a certification,
zero-data-loss guarantee, externally authenticated backup manifest or distributed
transaction consistency guarantee.

## Scope and production limitations

SEC-20 implements paired SQLite backups, metadata/checksums/integrity validation,
single-worker scheduling, verified-set retention, staged alternate-directory
restore, operator commands and tested recovery procedures. It adds no public
recovery endpoint or new authentication/session/eligibility control.

It reuses SEC01 authority/card/demographic/approval enforcement; SEC05 180/600
second session policy; SEC19 runtime/readiness/SQLite resilience; existing MFA,
password policy, SEC12 audit integrity, ballot verification and voting workflows.
It does not implement or re-claim SEC02–SEC19, redesign RBAC, add TLS, anonymity,
cryptographic receipts, new tally/publication controls or a new audit system.

Limits:

- Both live stores and backups remain on one local Docker host. Separate storage
  protects against live-file loss, not host/disk destruction; there is no offsite
  copy, object-store replication, regional failover or cloud DR orchestration.
- SQLite snapshots are individually consistent and sequential. Concurrent
  cross-store updates can straddle the pair; quiesce writers for the strongest
  application-level recovery point. No distributed transactional snapshot claim.
- Backup checksums depend on a trusted manifest/filesystem. They are not a MAC
  or signature over the entire recovery set. Existing audit/ballot verifiers
  cover their own records and still require the original external keys.
- Recovery sets are **not encrypted by SEC-20**. No SEC11 backup encryption/key
  management implementation exists in these recovery modules. Filesystem/volume
  access controls and eventual SEC11/production storage controls remain necessary.
- No hot/in-place overwrite, automatic service failover or preservation of browser
  sessions is provided. Operators stop services and switch both paths/mounts;
  original signing keys must remain available outside the database backups.
- Startup keeps existing init/seed behavior. Never restart a missing-data source
  before selecting the restored pair if that would seed an unwanted empty system.
- Incomplete/invalid artifacts need operator review; retention is not a total
  storage quota. Docker `down -v` can delete all named-volume recovery points.
- Atomic directory publication protects normal process-failure paths. Storage
  failure, host power loss, hostile concurrent filesystem mutation, filesystem
  durability guarantees and emergency rollback orchestration are not solved here.
- RPO/RTO depend on successful recent backups, dataset size, scheduling/storage
  conditions and human cutover steps. Local measurements are not production SLAs.

## Final validation

| Check | Observed result |
| --- | --- |
| Full native suite | 1,621 passed, 22 skipped; 395.00 seconds |
| Full Docker suite | 1,616 passed, 27 skipped; 474.11 seconds |
| Separately executed real TLS/workflow tests | 21 passed; 13.43 seconds |
| Separately executed real Nginx rejection regression | 1 passed; 0.25 seconds |
| Manual CLI backup/list/verify and paired restore | Passed in disposable Compose project |
| Real post-cutover HTTP checks | Live, ready and login all HTTP 200; fresh password/MFA and new vote passed |
| SQLite / audit / stored ballot integrity | Both databases, restored audit chain and ballot verification passed |

The 22 default native skips were executed in the separate opt-in runs above.
Docker's 27 skips are those same 22 opt-in cases plus five effective-Compose
configuration tests requiring a Docker CLI; all five passed natively. No skipped
case is silently counted as a full-suite pass. Only the pre-existing SQLAlchemy
reserved-`metadata` warning occurred. The existing image remains Python 3.14-slim;
the observed native/container interpreters were 3.14.5 and 3.14.8 respectively.

| Final RTO observation | Loss (seconds) | Corruption (seconds) |
| --- | --- | --- |
| Native in-process drill | 0.017502 | 0.015125 |
| Docker in-process drill | 0.016409 | 0.013394 |

The separately measured scripted **offline Docker cutover took 12.563231 seconds**
from restore CLI initiation through mount selection, Compose/Gunicorn/Nginx startup,
host HTTP readiness and both database integrity checks. It excluded prior image
build, backup creation, human response and later authentication/voting smoke steps.
The original committed vote survived, another eligible voter cast a new vote,
an unlinked voter remained denied and duplicate voting remained refused.
All measurements are individual local observations, not performance thresholds.

Validation containers, networks and disposable volumes were removed. Developer
databases, secrets, normal containers and virtual environments were untouched.
Checkpoint 5 changed documentation and aggregate evidence only; no application
or security-control behavior was modified during final validation.

The final aggregate evidence is stored beside this guide:

- `final-validation.json`: full-suite results, independently run opt-in checks,
  configuration defaults, evidence references and cleanup scope.
- `final-native-drill.json` / `final-docker-drill.json`: fresh loss/corruption/
  tamper checks, representative recovered counts and in-process timings.
- `final-startup-validation.json`: real CLI backup/list/verify, loss of both
  private source files, paired restore, offline mount selection, Nginx/Gunicorn
  startup, host HTTP checks, both SQLite stores, audit/ballot verification, fresh
  MFA authentication, duplicate/eligibility denial and another accepted vote.

Reproduce standard test discovery with `python -m pytest -q` locally or
`docker compose run --rm --no-deps web python -m pytest -q`. The 99 SEC-20 cases
are in `tests/test_recovery_*.py` and are discovered by existing CI automatically;
inside Docker, three effective-Compose checks skip without Docker CLI and run
natively instead. Existing opt-in TLS/proxy checks use their documented isolated
stacks and are recorded separately rather than silently counted as full-suite
passes. See the report for exact counts and timing observations.
