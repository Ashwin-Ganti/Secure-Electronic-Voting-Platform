"""SEC11 SQLCipher integration for both file-backed SQLite stores."""

import hmac
import importlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import event
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError


class StorageConfigurationError(RuntimeError):
    """Operator-facing error that excludes paths, secret contents and OS errors."""


@dataclass(frozen=True)
class StorageKeys:
    application: bytes = field(repr=False)
    registry: bytes = field(repr=False)


def _read_key(config, setting):
    path = config.get(setting)
    if not isinstance(path, str) or not path or not Path(path).is_absolute():
        raise StorageConfigurationError(f"SEC11: {setting} requires an absolute key-file path.")
    try:
        with open(path, "rb") as source:
            raw = source.read(66)
    except (OSError, ValueError):
        raise StorageConfigurationError(f"SEC11: cannot read {setting}.") from None
    # Bounded reads also detect oversized files, without loading their contents.
    if not re.fullmatch(rb"[0-9a-f]{64}\n?", raw):
        raise StorageConfigurationError(f"SEC11: {setting} requires 64 lowercase hex characters.")
    return bytes.fromhex(raw.decode("ascii").strip())


def load_storage_keys(config):
    """Load separate keys; never derive them from existing application secrets."""
    application = _read_key(config, "STORAGE_APPLICATION_KEY_FILE")
    registry = _read_key(config, "STORAGE_REGISTRY_KEY_FILE")
    if hmac.compare_digest(application, registry):
        raise StorageConfigurationError("SEC11: application and registry keys must differ.")
    for setting in ("SECRET_KEY", "AUDIT_HMAC_KEY", "BALLOT_INTEGRITY_KEY"):
        existing = config.get(setting)
        if not isinstance(existing, (str, bytes)):
            continue
        encoded = existing.encode("utf-8") if isinstance(existing, str) else existing
        candidates = [encoded]
        if re.fullmatch(rb"[0-9a-fA-F]{64}", encoded):
            candidates.append(bytes.fromhex(encoded.decode("ascii")))
        if any(hmac.compare_digest(key, other)
               for key in (application, registry) for other in candidates):
            raise StorageConfigurationError("SEC11: storage keys must be independent of application keys.")
    return StorageKeys(application, registry)


def validate_storage_startup(config):
    """Validate the mode before database engines or files are created."""
    mode = config.get("STORAGE_ENCRYPTION_MODE", "plaintext")
    if mode not in ("plaintext", "sqlcipher"):
        raise StorageConfigurationError("SEC11: STORAGE_ENCRYPTION_MODE must be plaintext or sqlcipher.")
    creation = config.get("STORAGE_ALLOW_CREATE", False)
    if not (type(creation) is bool or (isinstance(creation, str) and creation in ("false", "true"))):
        raise StorageConfigurationError("SEC11: STORAGE_ALLOW_CREATE must be a boolean.")
    if mode == "sqlcipher":
        return load_storage_keys(config)
    return None


def _driver():
    try:
        return importlib.import_module("sqlcipher3.dbapi2")
    except (ImportError, OSError):
        raise StorageConfigurationError("SEC11: install the supported SQLCipher driver; no plaintext fallback.") from None


def _path(app, value):
    try:
        url = make_url(value)
        if (url.drivername not in ("sqlite", "sqlite+pysqlite") or not url.database
                or url.database == ":memory:" or url.database.startswith("file:")
                or url.query or url.username or url.password or url.host):
            raise ValueError
        path = Path(url.database)
        if not path.is_absolute():
            path = Path(app.instance_path) / path
        return path.resolve()
    except (ArgumentError, TypeError, ValueError, OSError):
        raise StorageConfigurationError("SEC11: encrypted stores require plain file-backed SQLite URLs without credentials or query options.") from None


def _options(value, driver):
    if not isinstance(value, dict):
        raise StorageConfigurationError("SEC11: invalid database engine options.")
    # Connection overrides could bypass the key hook or change the target file.
    if any(name in value for name in ("creator", "module", "connect_args", "plugins", "url")) or value.get("echo"):
        raise StorageConfigurationError("SEC11: custom database connections and SQL echo are unavailable in encrypted mode.")
    return {**value, "module": driver, "hide_parameters": True}


def configure_storage(app):
    """Prepare engines, without opening or converting existing databases."""
    keys = validate_storage_startup(app.config)
    if keys is None:
        return None
    if app.config.get("SQLALCHEMY_ECHO"):
        raise StorageConfigurationError("SEC11: disable SQL echo in encrypted mode.")
    driver = _driver()
    binds = app.config.get("SQLALCHEMY_BINDS")
    if not isinstance(binds, dict) or set(binds) != {"registry"}:
        raise StorageConfigurationError("SEC11: exactly the application and registry stores must be configured.")
    registry = binds["registry"]
    registry_options = dict(registry) if isinstance(registry, dict) else {"url": registry}
    paths = {None: _path(app, app.config.get("SQLALCHEMY_DATABASE_URI")),
             "registry": _path(app, registry_options.get("url"))}
    if paths[None] == paths["registry"] or (
            paths[None].exists() and paths["registry"].exists()
            and paths[None].samefile(paths["registry"])):
        raise StorageConfigurationError("SEC11: application and registry database files must differ.")
    allow_create = app.config.get("STORAGE_ALLOW_CREATE", False) in (True, "true")
    try:
        for path in paths.values():
            if path.exists():
                if not path.is_file() or path.stat().st_size == 0:
                    raise StorageConfigurationError("SEC11: existing storage is empty or is not a database file.")
            elif not allow_create:
                raise StorageConfigurationError("SEC11: database missing; explicit new-store creation or verified offline conversion is required.")
    except OSError:
        raise StorageConfigurationError("SEC11: database paths are inaccessible.") from None
    options = _options(dict(app.config.get("SQLALCHEMY_ENGINE_OPTIONS") or {}), driver)
    registry_url = registry_options.pop("url", None)
    registry_options = _options(registry_options, driver)
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = options
    app.config["SQLALCHEMY_BINDS"] = {
        "registry": {"url": registry_url, **registry_options},
    }
    return driver, keys, paths, allow_create


def _connection_hook(driver, path, key, allow_create, *, readonly=False, timeout=5.0):
    # Only the initial startup probe may create a missing file. Later pooled
    # connections always require the existing file, even if the flag stays set.
    first = True

    def connect(dialect, record, args, params):
        nonlocal first
        create = first and allow_create and not readonly
        first = False
        connection = None
        try:
            if not path.exists():
                if not create:
                    raise StorageConfigurationError("SEC11: encrypted database is missing; refusing to recreate it.")
                # Atomic exclusive creation; never truncate an existing store.
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(descriptor)
                created = True
            else:
                created = False
            mode = "ro" if readonly else "rw"
            connection = driver.connect(path.as_uri() + f"?mode={mode}", uri=True,
                                        check_same_thread=False, timeout=timeout)
            cursor = connection.cursor()
            try:
                # Validated hex only; executed directly before SQLAlchemy tracing.
                # A raw 256-bit key avoids treating random key bytes as a password.
                cursor.execute('PRAGMA key = "x\'' + key.hex() + '\'"')
                version = cursor.execute("PRAGMA cipher_version").fetchone()
                if not version or not str(version[0]).startswith("4."):
                    raise StorageConfigurationError("SEC11: a supported SQLCipher 4 engine is required.")
                cursor.execute("PRAGMA temp_store = MEMORY")
                cursor.execute("PRAGMA foreign_keys = ON")
                # Reading the schema validates key/HMAC before use; never rekey,
                # migrate or repair a file that cannot be authenticated.
                cursor.execute("SELECT count(*) FROM sqlite_master").fetchone()
                if created:
                    # Materialise an encrypted header without adding application tables.
                    cursor.execute("PRAGMA user_version = 0")
                if cursor.execute("PRAGMA cipher_status").fetchone() != ("1",):
                    raise StorageConfigurationError("SEC11: connection encryption could not be verified.")
                if cursor.execute("PRAGMA foreign_keys").fetchone() != (1,):
                    raise StorageConfigurationError("SEC11: foreign-key enforcement is unavailable.")
            finally:
                cursor.close()
            return connection
        except Exception:
            if connection is not None:
                connection.close()
            raise StorageConfigurationError(
                "SEC11: encrypted storage could not be opened; check keys, file integrity and offline conversion."
            ) from None

    return connect


def verify_storage_engines(app, db, policy):
    """Install key hooks on both engines and eagerly reject invalid storage."""
    if policy is None:
        return
    # SEC11 + SEC19 — Health/maintenance probes must use the same startup keys
    # through genuinely read-only connections, never a separate plaintext DBAPI.
    app.extensions["evp.encrypted_storage"] = policy
    driver, keys, paths, allow_create = policy
    with app.app_context():
        for bind, key in ((None, keys.application), ("registry", keys.registry)):
            event.listen(db.engines[bind], "do_connect",
                         _connection_hook(driver, paths[bind], key, allow_create))
        try:
            # Probe existing stores first so a wrong key cannot cause creation
            # of a missing companion store during initialisation.
            for bind in sorted(paths, key=lambda bind: not paths[bind].exists()):
                with db.engines[bind].connect() as connection:
                    connection.exec_driver_sql("SELECT count(*) FROM sqlite_master").scalar_one()
        except Exception:
            for engine in db.engines.values():
                engine.dispose()
            raise StorageConfigurationError(
                "SEC11: encrypted storage verification failed; no plaintext fallback."
            ) from None


def readonly_storage_connection(app, bind, timeout):
    """Open existing encrypted storage read-only using validated startup material.

    No caller receives key material. The returned connection must be closed by
    its caller; missing or unreadable files are rejected without creating them.
    """
    driver, keys, paths, _ = app.extensions["evp.encrypted_storage"]
    key = keys.application if bind is None else keys.registry
    return _connection_hook(driver, paths[bind], key, False,
                            readonly=True, timeout=timeout)(None, None, None, None)
