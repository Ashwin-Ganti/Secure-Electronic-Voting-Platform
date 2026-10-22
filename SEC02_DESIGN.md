# SEC-02 design and schema upgrade

Checkpoint 1 establishes the database safeguard. Atomic acceptance and workflow
hardening will be reviewed in subsequent checkpoints.

The existing SEC08 `BallotReview` has one row per voter/election and an atomic
`consumed=False` to `True` update. Acceptance already commits that update with
`Vote`, preferences and integrity evidence. Reuse this trusted server-side
single-use authorisation rather than adding another token or parallel state.
The accepted `Vote` row permanently records participation in this identifiable
baseline. A unique index, `uq_vote_user_election(user_id, election_id)`, rejects
duplicate accepted rows even without integrity evidence. Both columns are
non-null. The existing integrity-evidence uniqueness remains unchanged.

For SEC-06, move the permanent voter/election uniqueness into a separate
participation table and consume it in the same transaction as anonymous ballot
storage. Do not copy a vote ID, choice, ranking or ballot digest to that table.
This checkpoint deliberately retains the current identifiable votes and SEC08
evidence; it does not claim ballot anonymity. The review claim and permanent
participation uniqueness are separate from any future SEC-09 mechanisms.

## Existing SQLite databases

Stop application writers and back up **both** SQLite files before upgrading.
Run `python -m flask --app evp init-db` with the usual local configuration.
Do not use `--reset`. `seed-demo` also checks the safeguard before seeding;
Compose already runs `init-db` before `seed-demo` and serves on port 5056.
Rebuild the Docker image after source changes to use the updated commands.

The upgrade acquires `BEGIN IMMEDIATE` on a dedicated application-database
connection, checks historical voter/election pairs, and adds only the unique
index to an existing vote table. It neither recreates that table nor rewrites
votes, preferences, evidence, accounts, approvals or registry data. No backfill
is necessary: existing accepted Vote rows already contain both required IDs.
Fresh databases receive the same index from model metadata. Repeating the
upgrade is safe. `create_all()` alone cannot upgrade an existing vote table.

If duplicates exist, the command fails with the conflicting voter/election IDs
and row counts for maintainer review. It deletes nothing, creates no missing
tables and stops Compose startup. Preserve that CLI diagnostic and request a
decision; do not resolve conflicts by silently deleting votes. An incompatible
index definition also blocks the upgrade. Lock contention or another database
error stops initialization; stop writers and retry. Test upgrades use temporary
databases and do not modify saved local or Docker demonstration records.

SQLite serializes writers within one database file. This is a prototype
constraint strategy, not multi-node deployment or scalability evidence.
