"""SEC-19 — Bounded SQLite waits and controlled request-level lock pressure.

No journal-mode, isolation, ballot uniqueness or automatic retry changes. Busy
classification is shared with the existing SEC-02 acceptance error handling.
"""

from contextlib import contextmanager
from pathlib import Path
import sqlite3

from flask import current_app, g, has_app_context, jsonify
from sqlalchemy import event
from sqlalchemy.exc import OperationalError, SQLAlchemyError

from ..extensions import db
from ..security.storage import StorageConfigurationError, readonly_storage_connection


def is_sqlite_busy(error):
    # Preserve SEC-02's error-code classification, including extended BUSY codes.
    # A diagnostic merely containing "locked" is not evidence of lock pressure.
    operational_errors = (sqlite3.OperationalError,)
    if has_app_context():
        operational_errors += (db.engine.dialect.dbapi.OperationalError,)
    return (isinstance(error.orig, operational_errors)
            and getattr(error.orig, "sqlite_errorcode", 0) & 0xff
            in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED))


def install_database_resilience(app):
    timeout = app.config["SQLITE_BUSY_TIMEOUT_MS"]
    if type(timeout) is not int or not 0 <= timeout <= 2_147_483_647:
        raise ValueError("SQLITE_BUSY_TIMEOUT_MS must be a nonnegative SQLite integer")

    def set_busy_timeout(connection, _record):
        cursor = connection.cursor()
        try:
            cursor.execute(f"PRAGMA busy_timeout={timeout}")
        finally:
            cursor.close()

    # SEC-19 — Per-engine listeners cover both binds and newly pooled connections
    # without global event listeners leaking policy between Flask app instances.
    with app.app_context():
        for engine in db.engines.values():
            if engine.dialect.name == "sqlite":
                event.listen(engine, "connect", set_busy_timeout)
    app.register_error_handler(OperationalError, _busy_response)


def _busy_response(error):
    if not is_sqlite_busy(error):
        raise error  # Do not disguise programming/schema failures as overload.
    db.session.rollback()
    g.session_activity = None
    # SEC-19 — No rendering, audit attempt, retry or credential clearing while
    # the DB is busy. HTTP 503 must not count as SEC-05 authenticated activity.
    response = jsonify(status="unavailable")
    response.status_code = 503
    response.headers["Retry-After"] = "1"
    response.headers["Cache-Control"] = "no-store"
    return response


@contextmanager
def readonly_database(bind, timeout):
    """Yield an execute function without creating missing file databases."""
    engine = db.engines[bind]
    if engine.dialect.name != "sqlite":
        raise ValueError("This prototype supports SQLite only")
    filename = engine.url.database
    if filename and filename != ":memory:":
        if current_app.config.get("STORAGE_ENCRYPTION_MODE", "plaintext") == "sqlcipher":
            connection = readonly_storage_connection(current_app, bind, timeout)
        else:
            uri = Path(filename).resolve().as_uri() + "?mode=ro"
            connection = sqlite3.connect(uri, uri=True, timeout=timeout)
        try:
            yield connection.execute
        finally:
            connection.close()
    else:
        # Private in-memory databases are accessible only via their own engine.
        with engine.connect() as connection:
            yield connection.exec_driver_sql


def check_database_integrity():
    """SEC-19 — Explicit read-only validation, never a public health full scan.

    Return store labels and booleans only; diagnostics may contain record data.
    This checks SQLite structure/foreign keys, not MACs or electoral correctness.
    """
    results = {}
    for label, bind in (("application", None), ("registry", "registry")):
        try:
            with readonly_database(bind, timeout=1.0) as execute:
                structure = [row[0] for row in execute("PRAGMA integrity_check").fetchall()]
                foreign_keys = execute("PRAGMA foreign_key_check").fetchall()
                results[label] = structure == ["ok"] and not foreign_keys
        except (sqlite3.Error, db.engines[bind].dialect.dbapi.Error,
                StorageConfigurationError, SQLAlchemyError, OSError, ValueError, KeyError):
            results[label] = False
    return results
