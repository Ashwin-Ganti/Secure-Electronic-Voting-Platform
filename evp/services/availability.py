"""SEC-19 — Read-only readiness checks for both managed SQLite stores.

Readiness establishes connectivity and required table availability, not complete
integrity, writability, spare capacity or electoral correctness. Full integrity
checks belong in explicit validation rather than frequent public health requests.
"""

import math
import sqlite3

from flask import current_app
from sqlalchemy.exc import SQLAlchemyError

from ..extensions import db
from ..security.storage import StorageConfigurationError
from .database_resilience import readonly_database


def _probe(execute, tables):
    execute("SELECT 1")
    for table in tables:
        # SEC-19 — Names come only from server model metadata. Zero-row queries
        # detect uninitialized/missing tables without reading voter/ballot data.
        name = table.name.replace('"', '""')
        execute(f'SELECT 1 FROM "{name}" LIMIT 0')


def _database_ready(bind, timeout):
    tables = db.metadatas[bind].tables.values()
    try:
        with readonly_database(bind, timeout) as execute:
            _probe(execute, tables)
    except (sqlite3.Error, db.engines[bind].dialect.dbapi.Error,
            StorageConfigurationError, SQLAlchemyError, OSError, ValueError):
        return False
    return True


def databases_ready():
    """Return only readiness; no paths, SQL errors or data leave this boundary."""
    timeout = current_app.config.get("AVAILABILITY_PROBE_TIMEOUT_SECONDS")
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout) or timeout <= 0):
        return False
    try:
        return all(_database_ready(bind, timeout) for bind in (None, "registry"))
    except (sqlite3.Error, SQLAlchemyError, OSError, ValueError, KeyError):
        return False
