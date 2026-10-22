"""SEC-19 — Read-only readiness checks for both managed SQLite stores.

Readiness establishes connectivity and required table availability, not complete
integrity, writability, spare capacity or electoral correctness. Full integrity
checks belong in explicit validation rather than frequent public health requests.
"""

import math
from pathlib import Path
import sqlite3

from flask import current_app
from sqlalchemy.exc import SQLAlchemyError

from ..extensions import db


def _probe(execute, tables):
    execute("SELECT 1")
    for table in tables:
        # SEC-19 — Names come only from server model metadata. Zero-row queries
        # detect uninitialized/missing tables without reading voter/ballot data.
        name = table.name.replace('"', '""')
        execute(f'SELECT 1 FROM "{name}" LIMIT 0')


def _database_ready(bind, timeout):
    engine = db.engines[bind]
    if engine.dialect.name != "sqlite":
        return False  # This prototype supports SQLite, not an untested backend.
    tables = db.metadatas[bind].tables.values()
    filename = engine.url.database
    if filename and filename != ":memory:":
        # SEC-19 — mode=ro fails for missing files instead of silently creating
        # an empty database. Separate connections cannot flush pending app work.
        uri = Path(filename).resolve().as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=timeout)
        try:
            _probe(connection.execute, tables)
        finally:
            connection.close()
    else:
        # An independent SQLite connection cannot see a private in-memory DB.
        # Reuse its engine for local/test compatibility; execute only SELECTs.
        with engine.connect() as connection:
            _probe(connection.exec_driver_sql, tables)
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
