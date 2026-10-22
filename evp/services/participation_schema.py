"""SEC07 schema compatibility gate; never rewrite or re-sign legacy ballots."""
from sqlalchemy import inspect

from ..extensions import db


class ParticipationUpgradeConflict(ValueError):
    """A legacy or incompatible schema requires an explicit operator upgrade."""


def ensure_ballot_schema():
    """Guard the new schema before initialization, preserving the CLI integration.

    Fresh databases get participation uniqueness from create_all. Legacy ballots
    require the explicit offline migrate-sec07 command, never an automatic rewrite.
    """
    if db.engine.dialect.name != 'sqlite':
        raise ParticipationUpgradeConflict('SEC07 schema checks support SQLite only.')
    expected = {
        'vote': {'id', 'election_id', 'candidate_id'},
        'vote_preference': {'vote_id', 'candidate_id', 'rank'},
        'ballot_integrity': {'vote_id', 'election_id', 'candidate_set_digest',
                             'version', 'key_id', 'payload', 'tag'},
        'voter_participation': {'user_id', 'election_id'},
    }
    with db.engine.begin() as connection:
        connection.exec_driver_sql('BEGIN IMMEDIATE')
        schema = inspect(connection)
        primary_keys = {'vote': {'id'}, 'vote_preference': {'vote_id', 'rank'},
                        'ballot_integrity': {'vote_id'},
                        'voter_participation': {'user_id', 'election_id'}}
        for table, fields in expected.items():
            actual = {column['name'] for column in schema.get_columns(table)} if schema.has_table(table) else None
            # SEC18 can add a nullable receipt to the current anonymous schema.
            # Identity-bearing schemas must still stop before any additive DDL.
            allowed = (fields, fields | {'receipt_id'}) if table == 'vote' else (fields,)
            if actual is not None and actual not in allowed:
                raise ParticipationUpgradeConflict(
                    'SEC07 legacy or incompatible ballot schema detected. Stop writers and '
                    'back up both databases. An explicit verified storage upgrade is required; '
                    'run migrate-sec07 to check compatibility. No ballots were changed. '
                    'Use a reset only for disposable demo data.')
            if schema.has_table(table):
                columns = {column['name']: column for column in schema.get_columns(table)}
                definition = connection.exec_driver_sql(
                    'SELECT sql FROM sqlite_master WHERE type=? AND name=?', ('table', table)).scalar()
                if (set(schema.get_pk_constraint(table)['constrained_columns']) != primary_keys[table]
                        or 'WITHOUT ROWID' not in definition.upper()):
                    raise ParticipationUpgradeConflict(
                        'SEC07 ballot/participation schema is incompatible; no ballots changed.')
                ballot_key = 'id' if table == 'vote' else 'vote_id'
                if table != 'voter_participation' and getattr(
                        columns[ballot_key]['type'], 'length', None) != 64:
                    raise ParticipationUpgradeConflict(
                        'SEC07 ballot identifier schema is incompatible; no ballots changed.')
        if schema.has_table('vote') and not schema.has_table('voter_participation'):
            if connection.exec_driver_sql('SELECT 1 FROM vote LIMIT 1').first() is not None:
                raise ParticipationUpgradeConflict('SEC07 participation state is missing; no ballots changed.')
