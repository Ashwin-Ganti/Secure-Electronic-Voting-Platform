"""SEC07 explicit offline v2 -> v3 upgrade; never used by normal acceptance.

The whole application database conversion is one SQLite transaction. Only
verified v2 ballots are re-authenticated. No voter/old-ID/new-ID map is persisted
or emitted. Operators must stop writers and back up both stores beforehand.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import hmac
import logging
import re
from random import SystemRandom
from types import SimpleNamespace

from sqlalchemy import inspect, text

from ..extensions import db
from ..models import BallotIntegrity, BallotReview, Vote, VotePreference, VoterParticipation
from . import audit, ballot_integrity as integrity
from .ballot_verification import verify_stored_ballot
from .participation_schema import ensure_ballot_schema


class BallotMigrationError(ValueError):
    """Operator-safe diagnostic; never include row contents or identifiers."""


@dataclass(frozen=True)
class MigrationResult:
    ballots: int
    elections: int
    state: str


LEGACY_COLUMNS = {
    'vote': {'id', 'user_id', 'election_id', 'candidate_id', 'created_at'},
    'vote_preference': {'id', 'vote_id', 'candidate_id', 'rank'},
    'ballot_integrity': {'vote_id', 'user_id', 'election_id', 'nonce_digest',
                         'candidate_set_digest', 'accepted_at', 'version',
                         'key_id', 'payload', 'tag'},
}
REBUILT = {'vote', 'vote_preference', 'ballot_integrity', 'voter_participation'}


def _fail():
    raise BallotMigrationError('Legacy ballot verification failed. Nothing was migrated.')


def _rows(connection, table):
    # Table names are fixed internal identifiers, never user input.
    return list(connection.execute(text(f'SELECT * FROM {table}')).mappings())


def _verify_legacy(vote, evidence, ranking, candidates):
    """Read-only legacy verification with its original v2 purpose and context."""
    if (evidence['vote_id'] != vote['id'] or evidence['user_id'] != vote['user_id']
            or evidence['election_id'] != vote['election_id']
            or type(evidence['version']) is not int or evidence['version'] != 2):
        _fail()
    for value in (vote['id'], vote['user_id'], vote['election_id'], vote['candidate_id']):
        if not integrity._integer(value):
            _fail()
    if (not integrity._hex(evidence['nonce_digest'])
            or not integrity._integer(evidence['accepted_at'], 0)
            or not integrity._hex(evidence['tag'])):
        _fail()
    digest = integrity.candidate_set_digest(vote['election_id'], candidates)
    if digest != evidence['candidate_set_digest']:
        _fail()
    payload = evidence['payload']
    if (not isinstance(payload, str) or len(payload.encode('utf-8')) > integrity.MAX_PAYLOAD_BYTES):
        _fail()
    data = integrity._parse_json(payload)
    if not isinstance(data, dict):
        _fail()
    expected = dict(version=2, key_id=evidence['key_id'], vote_id=vote['id'],
        voter_id=vote['user_id'], election_id=vote['election_id'],
        first_choice_id=vote['candidate_id'], ranking=ranking,
        nonce_digest=evidence['nonce_digest'], accepted_at=evidence['accepted_at'],
        candidate_set_digest=digest)
    key_id = evidence['key_id']
    if not isinstance(key_id, str) or not integrity.KEY_ID.fullmatch(key_id):
        _fail()
    if integrity._canonical(data) != payload or integrity._canonical(expected) != payload:
        _fail()
    _, keys = integrity._keys()
    key = keys.get(key_id)
    if key is None:
        _fail()
    label = b'evp-sec08:storage:v2'
    subkey = hmac.digest(key, label + b':key', 'sha256')
    tag = hmac.new(subkey, label + b'\0' + payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(tag, evidence['tag']):
        _fail()
    return digest


def _check_dependencies(connection, schema):
    allowed_unique = {
        'vote': {('user_id', 'election_id')},
        'vote_preference': {('vote_id', 'candidate_id'), ('vote_id', 'rank')},
        'ballot_integrity': {('user_id', 'election_id'), ('nonce_digest',)},
        'voter_participation': set(),
    }
    for table in schema.get_table_names():
        if table in REBUILT:
            for index in schema.get_indexes(table):
                if index['name'] == 'uq_vote_user_election' and (
                        table != 'vote' or not index['unique']
                        or index['column_names'] != ['user_id', 'election_id']
                        or index.get('dialect_options')):
                    raise BallotMigrationError('Unsupported ballot index; nothing was migrated.')
                if index['name'] == 'uq_vote_receipt_id' and (
                        table != 'vote' or not index['unique']
                        or index['column_names'] != ['receipt_id'] or index.get('dialect_options')):
                    raise BallotMigrationError('Unsupported receipt index; nothing was migrated.')
            if any(tuple(item['column_names']) not in allowed_unique[table]
                   for item in schema.get_unique_constraints(table)):
                raise BallotMigrationError('Unsupported ballot constraint; nothing was migrated.')
            for check in schema.get_check_constraints(table):
                if table != 'vote_preference' or re.sub(r'\s+', '', check['sqltext']).lower() != 'rank>0':
                    raise BallotMigrationError('Unsupported ballot constraint; nothing was migrated.')
        if table not in REBUILT and any(key['referred_table'] in REBUILT
                                      for key in schema.get_foreign_keys(table)):
            raise BallotMigrationError('Unsupported dependent table; nothing was migrated.')
    # Dropping custom triggers/indexes/views could silently remove local rules.
    for row in connection.execute(text("SELECT type,name,tbl_name,sql FROM sqlite_master "
                                        "WHERE type IN ('trigger','index','view')")).mappings():
        if row['type'] == 'trigger' and row['sql'] and row['tbl_name'] not in REBUILT:
            protected = REBUILT | {'candidate', 'election', 'election_tie_draw'}
            if any(re.search(r'\b' + table + r'\b', row['sql'], re.I) for table in protected):
                raise BallotMigrationError('Unsupported dependent trigger; nothing was migrated.')
        if row['type'] == 'view' and row['sql']:
            if any(re.search(r'\b' + table + r'\b', row['sql'], re.I) for table in REBUILT):
                raise BallotMigrationError('Unsupported dependent view; nothing was migrated.')
        if row['tbl_name'] in REBUILT and row['sql'] is not None:
            if row['type'] == 'trigger' or row['name'] not in {'uq_vote_user_election', 'uq_vote_receipt_id'}:
                raise BallotMigrationError('Unsupported ballot trigger/index; nothing was migrated.')


def _source(connection, schema):
    for table, columns in LEGACY_COLUMNS.items():
        allowed = (columns, columns | {'receipt_id'}) if table == 'vote' else (columns,)
        if not schema.has_table(table) or {
                column['name'] for column in schema.get_columns(table)} not in allowed:
            raise BallotMigrationError('Unsupported legacy schema; signed SEC08 v2 storage is required.')
    for table in ('user', 'election', 'candidate', 'audit_log', 'audit_chain_head'):
        if not schema.has_table(table):
            raise BallotMigrationError('Required application/audit schema is missing; nothing was migrated.')
    _check_dependencies(connection, schema)
    if connection.exec_driver_sql('PRAGMA foreign_key_check').first() is not None:
        _fail()
    if not audit.verify_chain().ok:
        raise BallotMigrationError('Audit chain verification failed; nothing was migrated.')
    votes, evidence_rows = _rows(connection, 'vote'), _rows(connection, 'ballot_integrity')
    evidence = {row['vote_id']: row for row in evidence_rows}
    vote_ids = {row['id'] for row in votes}
    if (len(evidence) != len(evidence_rows) or len(vote_ids) != len(votes)
            or set(evidence) != vote_ids):
        _fail()
    preferences = defaultdict(list)
    for row in _rows(connection, 'vote_preference'):
        if row['vote_id'] not in vote_ids:
            _fail()
        preferences[row['vote_id']].append(row)
    candidates = defaultdict(list)
    for row in _rows(connection, 'candidate'):
        candidates[row['election_id']].append({key: row[key] for key in (
            'id', 'election_id', 'name', 'description', 'display_order')})
    users = set(connection.execute(text('SELECT id FROM user')).scalars())
    elections = set(connection.execute(text('SELECT id FROM election')).scalars())
    records, pairs, nonces, receipts = [], set(), set(), set()
    for vote in votes:
        pair = vote['user_id'], vote['election_id']
        if pair in pairs or pair[0] not in users or pair[1] not in elections:
            _fail()
        pairs.add(pair)
        rows = sorted(preferences[vote['id']], key=lambda row: row['rank'])
        ranking = [row['candidate_id'] for row in rows]
        snapshot = candidates[vote['election_id']]
        if ([row['rank'] for row in rows] != list(range(1, len(snapshot) + 1))
                or not ranking or len(ranking) != len(snapshot)
                or set(ranking) != {row['id'] for row in snapshot}
                or ranking[0] != vote['candidate_id']):
            _fail()
        entry = evidence[vote['id']]
        digest = _verify_legacy(vote, entry, ranking, snapshot)
        if entry['nonce_digest'] in nonces:
            _fail()
        nonces.add(entry['nonce_digest'])
        receipt = vote.get('receipt_id')
        if receipt is not None:
            if not isinstance(receipt, str) or re.fullmatch(r'[0-9a-f]{32}', receipt) is None or receipt in receipts:
                _fail()
            receipts.add(receipt)
        records.append(dict(election_id=vote['election_id'], candidate_id=vote['candidate_id'],
                            ranking=ranking, candidate_set_digest=digest, receipt_id=receipt))
    if schema.has_table('voter_participation'):
        if {column['name'] for column in schema.get_columns('voter_participation')} != {
                'user_id', 'election_id'}:
            raise BallotMigrationError('Unsupported participation schema; nothing was migrated.')
        old = _rows(connection, 'voter_participation')
        old_pairs = {(row['user_id'], row['election_id']) for row in old}
        if len(old_pairs) != len(old) or not old_pairs.issubset(pairs):
            _fail()
    if schema.has_table('ballot_review') and {
            column['name'] for column in schema.get_columns('ballot_review')} != set(BallotReview.__table__.columns.keys()):
        raise BallotMigrationError('Unsupported review schema; nothing was migrated.')
    # Validate the active signing configuration even for an empty source database.
    integrity._keys()
    return records, pairs, candidates


def _rewrite(connection, records, pairs, candidates):
    schema = inspect(connection)
    for name in ('ballot_integrity', 'vote_preference', 'vote', 'voter_participation'):
        if schema.has_table(name):
            connection.exec_driver_sql(f'DROP TABLE {name}')
    for model in (Vote, VotePreference, BallotIntegrity, VoterParticipation):
        model.__table__.create(connection)
    if schema.has_table('ballot_review'):
        connection.execute(BallotReview.__table__.delete())
    else:
        BallotReview.__table__.create(connection)
    if pairs:
        connection.execute(VoterParticipation.__table__.insert(), [
            dict(user_id=user, election_id=election) for user, election in sorted(pairs)])
    # Avoid retaining a migration-order association, including in insertion order.
    records = list(records)
    SystemRandom().shuffle(records)
    for record in records:
        vote_id = integrity.new_nonce()
        connection.execute(Vote.__table__.insert().values(id=vote_id,
            election_id=record['election_id'], candidate_id=record['candidate_id'],
            receipt_id=record['receipt_id']))
        connection.execute(VotePreference.__table__.insert(), [
            dict(vote_id=vote_id, candidate_id=candidate, rank=rank)
            for rank, candidate in enumerate(record['ranking'], 1)])
        fields = dict(vote_id=vote_id, election_id=record['election_id'],
                      first_choice_id=record['candidate_id'], ranking=record['ranking'],
                      candidate_set_digest=record['candidate_set_digest'])
        envelope = integrity.seal_storage(fields)
        # Signing metadata comes from current configuration; never copy legacy IDs.
        metadata = integrity._parse_json(envelope['payload'])
        connection.execute(BallotIntegrity.__table__.insert().values(vote_id=vote_id,
            election_id=record['election_id'], candidate_set_digest=record['candidate_set_digest'],
            version=metadata['version'], key_id=metadata['key_id'], **envelope))
    audit.record('integrity.storage_migrated', actor=None, include_source_ip=False,
                 details={'source_version': 2, 'storage_version': 3, 'source': 'cli'})
    db.session.flush()  # Include audit writes before final verification, not afterward.
    # Independently reconstruct the new rows, verify tags, and compare full ballot
    # multisets. Identical rankings preserve all count rounds and saved-draw use.
    preferences = defaultdict(list)
    for row in _rows(connection, 'vote_preference'):
        preferences[row['vote_id']].append(SimpleNamespace(**row))
    evidence = {row['vote_id']: SimpleNamespace(**row)
                for row in _rows(connection, 'ballot_integrity')}
    actual = Counter()
    for row in _rows(connection, 'vote'):
        vote = SimpleNamespace(**row, preferences=sorted(preferences[row['id']], key=lambda p: p.rank))
        ranking = verify_stored_ballot(vote, evidence[row['id']], candidates[row['election_id']])
        actual[row['election_id'], tuple(ranking), row['receipt_id']] += 1
    expected = Counter((record['election_id'], tuple(record['ranking']), record['receipt_id']) for record in records)
    if actual != expected or len(evidence) != len(records):
        _fail()
    if {(row['user_id'], row['election_id']) for row in _rows(connection, 'voter_participation')} != pairs:
        _fail()
    if connection.exec_driver_sql('PRAGMA foreign_key_check').first() is not None:
        _fail()


def migrate_ballot_storage(*, apply=False):
    """Default check only. --apply must be an explicit operator choice."""
    if db.engine.dialect.name != 'sqlite':
        raise BallotMigrationError('SEC07 migration supports SQLite only.')
    if db.engine.echo or logging.getLogger('sqlalchemy.engine.Engine').isEnabledFor(logging.INFO):
        raise BallotMigrationError('Disable SQL echo logging before running the offline migration.')
    if db.session().in_transaction():
        raise BallotMigrationError('Run the migration in a fresh offline CLI session.')
    try:
        db.session.execute(text('BEGIN IMMEDIATE'))
        connection = db.session.connection()
        schema = inspect(connection)
        if not schema.has_table('vote'):
            raise BallotMigrationError('No ballot schema found; initialize a fresh database normally.')
        if 'user_id' not in {column['name'] for column in schema.get_columns('vote')}:
            db.session.rollback()
            ensure_ballot_schema()
            return MigrationResult(0, 0, 'already-current')
        records, pairs, candidates = _source(connection, schema)
        result = MigrationResult(len(records), len({row['election_id'] for row in records}),
                                 'applied' if apply else 'checked')
        if not apply:
            db.session.rollback()
            return result
        _rewrite(connection, records, pairs, candidates)
        db.session.commit()
        return result
    except Exception:
        db.session.rollback()
        raise
