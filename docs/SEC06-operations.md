# SEC-06 operations and verification

SEC-06 (issue #13, High priority/High complexity) separates participation from
stored choices. Read [the design and AC1–AC12 evidence](../SEC06_DESIGN.md) before
maintenance. This remains a local demonstration prototype.

## Supported states

| State | Voting/results behavior | Maintenance action |
| --- | --- | --- |
| Fresh schema, no historical Vote rows | HTTP submissions use separated ballots; verified results work | Normal `init-db` and `seed-demo` create both binds. An explicit empty cutover before first voting can retire the internal legacy writer globally. |
| Verified historical SEC08 v2 rankings; separated target tables empty or entirely absent | Historical participation/confirmation/results remain readable; new ballots in those elections are blocked | Rehearse the verified migration on a consistent isolated copy; obtain approval before a real cutover. |
| Cutover marker `ballot_storage_version(id=1, version=1)` | New voting uses the participation ledger; legacy SQL insert/update and legacy service acceptance are blocked globally | Keep compatible code and integrity keys; normal initialization preserves the marker, triggers and data. |
| Unsigned, incomplete, unsupported-version, tampered or inconsistent historical data | Unverified results/new protected ballots stay blocked | Investigate with independently known-good data/keys. No automatic repair, invented rankings, resigning or reset. |
| Nonempty target tables before migration, mixed formats, partial target schema or unsupported marker version | Migration refuses the state; affected verified reads/writes fail closed | Maintainer review. This migration is not a merge of independently populated stores. Do not delete accepted ballots to make preflight pass. |

The legacy ORM classes/empty table shells remain for historical verification and
framework compatibility. They do not contain accepted records after cutover.
Fresh installations use the new HTTP path even without a cutover marker; the
internal historical APIs remain available only in pre-cutover compatibility mode.
There is no client storage-mode flag. Existing identified history is not private
merely because the new code or empty tables have been installed.

`create_all()`/`init-db` are additive. Neither startup, seeding nor Docker startup
runs `migrate_verified_legacy_ballots`. There is no automatic downgrade, generic
migration framework, or CLI command that silently transforms history.

## Configuration and clean installation

Keep the README's existing `.env`, session/audit keys, SEC08 integrity-key setup,
MFA/password policy and two SQLite binds. Do not replace working keys during an
upgrade. Original SEC08 verification keys are required to authenticate history;
a new current key may sign the separated proofs only after original verification
succeeds. Retain old verification keys separately from database snapshots.

A clean local installation uses the existing commands:

```bash
python -m flask --app evp init-db
python -m flask --app evp seed-demo
python -m flask --app evp verify-ballots
```

A fresh database has empty `voter_participation`, `ballot`, `ballot_preference`
and `ballot_evidence` tables. Registry records are in the separate registry file.
No demo ballots are seeded. Voter/admin MFA, password updates and current
per-election registry/application approval still gate browser voting.

For a globally retired compatibility mode, the maintainer can explicitly run
an empty cutover on the freshly initialized store before accepting any ballots.
Use the same reviewed engine-bound operation described below; a nonempty target
store cannot be transformed by this migration. Initialization itself does not
make that maintenance decision.

Docker remains the documented development service on **localhost:5056**, with
`instance/docker` mounted at `/app/instance`. Local Python keeps Flask's default
port **5000** and its independent `instance` files. Rebuild after source changes.
Normal `docker compose down` preserves host databases; no reset is required or
performed by SEC-06.

## Isolated migration rehearsal

Stop writers before preparing a deployment snapshot. SQLite's backup API creates
a coherent application-store snapshot, including committed WAL content; copying
only a live main database file is unsafe. Quiesce both stores to preserve their
cross-store relationship. Preserve originals and keys under restricted access.

The following **rehearsal only** opens originals read-only, copies both binds to
a private temporary directory, transforms only the application copy, verifies
it, then removes the temporary copies on exit. It loads existing local `.env`
keys without printing them. Set the two source paths explicitly; the examples
refer to Docker's host files. No Docker container needs to be started.

```bash
export SEC06_SOURCE_APP="$PWD/instance/docker/evp.sqlite"
export SEC06_SOURCE_REGISTRY="$PWD/instance/docker/citizen_registry.sqlite"
python - <<'PY'
from dataclasses import asdict
from pathlib import Path
import os
import sqlite3
import tempfile
from dotenv import load_dotenv

# Load configuration before importing evp.config; explicit shell values win.
load_dotenv(Path.cwd() / '.env')
from evp import create_app
from evp.extensions import db
from evp.services.identity_separation import (
    inspect_legacy_separation, migrate_verified_legacy_ballots,
)

with tempfile.TemporaryDirectory(prefix='sec06-rehearsal-') as work:
    root = Path(work)
    for name, variable in [('app', 'SEC06_SOURCE_APP'), ('registry', 'SEC06_SOURCE_REGISTRY')]:
        source = Path(os.environ[variable]).resolve(strict=True)
        with sqlite3.connect(source.as_uri() + '?mode=ro', uri=True) as original:
            with sqlite3.connect(root / (name + '.sqlite')) as copy:
                original.backup(copy)
    app = create_app({
        'SQLALCHEMY_DATABASE_URI': f'sqlite:///{root / "app.sqlite"}',
        'SQLALCHEMY_BINDS': {'registry': f'sqlite:///{root / "registry.sqlite"}'},
    })
    try:
        with app.app_context():
            assert Path(db.engine.url.database).is_relative_to(root)
            before = inspect_legacy_separation(db.engine)
            if not before.verified_source:
                raise RuntimeError('Unverified history requires review; rehearsal stopped.')
            after = migrate_verified_legacy_ballots(db.engine)
            assert before == after
            print(asdict(after))  # Aggregate counts only; no identity-to-ballot map.
        result = app.test_cli_runner().invoke(args=['verify-ballots'])
        if result.exit_code != 0:
            raise RuntimeError('Copied ballot verification failed; inspect known-good data and keys.')
        print(result.output)
    finally:
        with app.app_context():
            db.session.remove()
            for engine in db.engines.values():
                engine.dispose()
PY
```

A schema-only old installation may need the existing non-reset initialization
upgrades **on its rehearsal copy** before this supported migration. Missing
legacy tables/columns are not guessed. Preflight counts unsigned/single-choice
history, but migration refuses to certify it. Reports contain aggregate election
and first-choice counts, not old/new IDs, voters, payloads, nonces or credentials.

The migration checks original MACs and complete rankings, exact target schema
constraints and empty targets. It acquires `BEGIN IMMEDIATE`, creates any absent
target tables, writes participation independently from shuffled content, and
allocates fresh random ballot IDs. It compares exact participation, ballot and
ranking multisets, reconstructed new MACs and preferential results with existing
saved draws. It then retires old Vote/Preference/Integrity and all reviews,
installs rejection triggers and records cutover version 1 before one commit.
Any pre-commit failure restores live records/schema. Retry only after resolving
the cause; repeat successful cutovers are rejected.

## Real cutover requires a separate approval

The task explicitly requires approval before irreversible changes to real
persistent data. No such cutover has been performed or authorized. The rehearsal
is not permission to replace `instance` files or run the service on their engine.

Before seeking approval, prepare the tested copy, aggregate comparison report,
key availability, compatible code version, backup retention/access decision and
an offline maintenance window. Explain that old identity-to-choice records and
reviews will be logically removed, pending reviews invalidated, and legacy
writers disabled. Keep accepted choices, participation, accounts, eligibility,
MFA/password/session policy, audit history, status approvals, release state and
saved tie draws intact.

Only after explicit approval and with all writers stopped may the maintainer
open a Flask application context configured for the approved destination and
invoke the reviewed operation:

```python
# Maintenance API; execute only against the explicitly approved offline engine.
from evp.extensions import db
from evp.services.identity_separation import (
    inspect_legacy_separation, migrate_verified_legacy_ballots,
)
preflight = inspect_legacy_separation(db.engine)
report = migrate_verified_legacy_ballots(db.engine)
assert report == preflight
```

The service repeats validation under the write lock; it does not trust a stale
preflight. Verify `verify-ballots`, participation/ballot counts, ranking/tally
comparisons, dashboard/confirmation, duplicate denial and controlled publication
before restarting compatible code. Do not echo exceptions containing SQL
parameters, dump ballot envelopes, or add voter/ballot IDs to maintenance logs.

## Recovery, backups and privacy limits

A transaction failure leaves original live rows intact and no committed partial
cutover. A connection failure at commit can leave acknowledgement uncertain;
inspect the version, triggers, counts and proofs before retrying. Never infer
that no response means no commit. A successful cutover cannot be reversed into
identified ballots from the separated records; no translation mapping is kept.

Restoring a pre-cutover snapshot restores identity links and can discard ballots
accepted since that snapshot. Stop writers, preserve compatible application and
registry snapshots, reconcile any later activity and use a version-compatible
deployment. Do not run an old application binary against the cutover database:
legacy SQL writers are deliberately blocked. No automatic downgrade is provided.

Logical deletion and transaction rollback do not guarantee physical erasure.
WAL/journals, free pages, exports, old copied databases and backups may retain
identified ballots. Retention, access and offline cleanup require an explicit
operational decision. Do not describe retained identified history as anonymous.

The same application/database operator can observe authenticated requests and
choices in flight. Audit/session/request times, insertion activity, small
elections and external knowledge can permit correlation. Target ballots and
participation have no precise timestamps or shared receipt/token identifiers,
but SEC-06 does not implement cryptographic anonymity, independent operators,
mixnets, encryption, election-wide completeness proofs or end-to-end verification.
SEC-07 metadata minimisation, broader SEC-09 credentials and SEC-18 receipts
remain separate requirements.

## Verification commands and evidence

```bash
python -m pytest -q
# Rebuild first: source/tests are copied into the image.
docker compose build web
docker compose run --rm web python -m pytest -q
```

The test command overrides the app startup command and uses isolated SQLite
fixtures for **both** binds. It does not initialize/reset/migrate the host mount.
Docker builds exclude `.env`, host data, environments and keys. The opt-in SEC10
gateway/live Compose suites remain separately controlled by `SEC10_DOCKER_TESTS`;
ordinary test runs report their skips, not a successful live deployment.

Host TLS tests require an OpenSSL CLI supporting hostname/time verification and
permission to bind a disposable local listener. macOS LibreSSL lacks required
flags. For this task, a checksum-verified temporary OpenSSL 3.5.4 build under
`/private/tmp/evp-sec06-openssl` was used with the existing test virtual environment:

```bash
PATH=/private/tmp/evp-sec06-openssl/bin:$PATH /private/tmp/evp-sec02-venv/bin/python -m pytest -q
```

Those temporary paths are task-local evidence, not project dependencies or
portable setup instructions. No system trust/software or project dependency was
changed. Docker's development image already supplies the required OpenSSL CLI.
Final local/Docker results and copy/clean-install evidence are recorded in
[the design verification record](../SEC06_DESIGN.md#final-verification-record).
