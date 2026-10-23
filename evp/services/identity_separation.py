"""SEC-06 compatibility entry points for the shared SEC07 storage migration.

Foundations owns the canonical Vote/VotePreference/BallotIntegrity schema and
single VoterParticipation ledger. Do not resurrect the earlier parallel Ballot
store or its independent migration. Only explicit offline calls can apply data
changes; startup and these checks never authorize a real project cutover.
"""
from sqlalchemy import inspect

from ..extensions import db
from .ballot_migration import BallotMigrationError, migrate_ballot_storage


SeparationMigrationConflict = BallotMigrationError


def _require_configured_engine(engine):
    if engine is not db.engine:
        raise SeparationMigrationConflict(
            'Configure an isolated application context for the selected engine before migration.')
    # Old SEC06 snapshots use another content layout and MAC purpose. Never
    # ignore those records, reinterpret them as current, or invent a conversion.
    with engine.connect() as connection:
        connection.exec_driver_sql('BEGIN')
        if set(inspect(connection).get_table_names()) & {
                'ballot', 'ballot_preference', 'ballot_evidence', 'ballot_storage_version'}:
            raise SeparationMigrationConflict(
                'Earlier SEC06 parallel storage requires a separately reviewed conversion. No records changed.')


def inspect_legacy_separation(engine=None):
    """Verify only using foundations' supported v2-to-v3 migration service.

    Returns MigrationResult(ballots, elections, state). Checking a legacy store
    takes a bounded offline write lock and rolls back without changing records.
    Already-current stores report their schema state; this is not a tally check.
    """
    _require_configured_engine(db.engine if engine is None else engine)
    return migrate_ballot_storage(apply=False)


def migrate_verified_legacy_ballots(engine):
    """Explicit maintenance operation; obtain approval before real-data cutover.

    The configured engine must match the explicit argument so audit verification
    and all writes use one isolated application context and transaction. The
    canonical service verifies source MACs, rankings, audit and dependency state,
    compares outputs and rolls back on failure. Use only reviewed offline data.
    """
    _require_configured_engine(engine)
    return migrate_ballot_storage(apply=True)
