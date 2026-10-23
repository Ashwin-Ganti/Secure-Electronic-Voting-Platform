"""SEC11 offline plaintext -> SQLCipher copies; never rewrite source records.

Hold writer-reservation locks on BOTH source stores throughout verification,
export and publication. Operators must still stop all writers through cutover.
Neither a failed check nor a successful export re-signs ballots/audit evidence.
"""

from contextlib import ExitStack
from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path
import tempfile

from flask import current_app
from sqlalchemy import inspect
from sqlalchemy.orm import Session, selectinload

from ..extensions import db
from ..models import (
    BallotIntegrity, Candidate, Election, ElectionTieDraw,
    Vote, VoterElectionApproval, VoterParticipation,
    VoterRegistryLink, _CITIZEN_OVERVIEW,
)
from ..security.storage import _connection_hook, _driver, _path, load_storage_keys
from . import audit, ballot_integrity
from .ballot_verification import verify_stored_ballot
from .voting import count_preferences


class StorageMigrationError(ValueError):
    """Safe diagnostic: never include database values, keys or SQL exceptions."""


@dataclass(frozen=True)
class StorageMigrationResult:
    state: str


NAMES = {None: "application.sqlite", "registry": "registry.sqlite"}
MARKER = "VERIFIED.json"


def _quote(name):
    return '"' + name.replace('"', '""') + '"'


def _schema(connection):
    return list(connection.exec_driver_sql(
        "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name"))


def _check_schema(connection, bind):
    schema = inspect(connection)
    expected = db.metadatas[bind].tables
    actual = set(schema.get_table_names()) - {"sqlite_sequence"}
    if actual != set(expected):
        raise StorageMigrationError("SEC11: source schema is unsupported; initialise the current schema before conversion.")
    for name, table in expected.items():
        if {c["name"] for c in schema.get_columns(name)} != set(table.columns.keys()):
            raise StorageMigrationError("SEC11: legacy or incompatible columns; perform the explicit schema upgrade first.")
        if set(schema.get_pk_constraint(name)["constrained_columns"]) != {c.name for c in table.primary_key}:
            raise StorageMigrationError("SEC11: unsupported primary-key schema.")
        actual_keys = {(tuple(key['constrained_columns']), key['referred_table'], tuple(key['referred_columns']))
                       for key in schema.get_foreign_keys(name)}
        expected_keys = {(tuple(element.parent.name for element in key.elements),
                          next(iter(key.elements)).column.table.name,
                          tuple(element.column.name for element in key.elements))
                         for key in table.foreign_key_constraints}
        if actual_keys != expected_keys:
            raise StorageMigrationError("SEC11: unsupported foreign-key schema.")
    objects = _schema(connection)
    triggers = {row[1]: " ".join(row[3].split()) for row in objects if row[0] == "trigger"}
    expected_triggers = {} if bind == "registry" else {
        f"audit_log_no_{operation.lower()}":
        f"CREATE TRIGGER audit_log_no_{operation.lower()} BEFORE {operation} ON audit_log "
        "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END"
        for operation in ("UPDATE", "DELETE")}
    if triggers != expected_triggers:
        raise StorageMigrationError("SEC11: custom triggers are unsupported for offline conversion.")
    views = {row[1]: row[3] for row in objects if row[0] == "view"}
    wanted = {"citizen_registry_overview"} if bind == "registry" else set()
    if set(views) != wanted:
        raise StorageMigrationError("SEC11: unsupported inspection views.")
    if bind == "registry":
        expected_view = _CITIZEN_OVERVIEW.replace("%%", "%").replace("IF NOT EXISTS ", "")
        if " ".join(views["citizen_registry_overview"].split()) != " ".join(expected_view.split()):
            raise StorageMigrationError("SEC11: registry inspection view is incompatible.")
    if bind is None:
        for name in ("vote", "vote_preference", "ballot_integrity", "voter_participation"):
            definition = next(row[3] for row in objects if row[0] == "table" and row[1] == name)
            if "WITHOUT ROWID" not in definition.upper():
                raise StorageMigrationError("SEC11: SEC07 minimal ballot schema is required.")
    if connection.exec_driver_sql("PRAGMA integrity_check").all() != [("ok",)]:
        raise StorageMigrationError("SEC11: source database integrity check failed.")
    if connection.exec_driver_sql("PRAGMA foreign_key_check").first() is not None:
        raise StorageMigrationError("SEC11: source foreign-key check failed.")
    if connection.exec_driver_sql("PRAGMA encoding").scalar_one() != "UTF-8":
        raise StorageMigrationError("SEC11: only the current UTF-8 database format is supported.")


def _verify_application(application, registry):
    """Use existing MAC verifiers on read-only ORM reads; no tally writes/draws."""
    ballot_integrity._keys()  # Validate configuration even with no ballots.
    with Session(bind=application, autoflush=False) as session:
        if not audit.verify_chain(session=session).ok:
            raise StorageMigrationError("SEC11: existing audit evidence failed verification.")
        elections = session.scalars(db.select(Election).order_by(Election.id)).all()
        tallies = {}
        for election in elections:
            candidates = session.scalars(db.select(Candidate).where(
                Candidate.election_id == election.id).order_by(Candidate.display_order, Candidate.id)).all()
            snapshot = [candidate.integrity_data() for candidate in candidates]
            votes = session.scalars(db.select(Vote).where(Vote.election_id == election.id)
                .options(selectinload(Vote.preferences)).order_by(Vote.id)).all()
            evidence = session.scalars(db.select(BallotIntegrity).where(
                BallotIntegrity.election_id == election.id)).all()
            by_vote = {entry.vote_id: entry for entry in evidence}
            participation = session.scalar(db.select(db.func.count()).select_from(
                VoterParticipation).where(VoterParticipation.election_id == election.id))
            if set(by_vote) != {vote.id for vote in votes} or participation != len(votes):
                raise StorageMigrationError("SEC11: ballot evidence or participation is inconsistent.")
            ballots = [verify_stored_ballot(vote, by_vote.get(vote.id), snapshot) for vote in votes]
            draw = session.get(ElectionTieDraw, election.id)
            tallies[election.id] = count_preferences(
                [c.id for c in candidates], ballots, draw_order=draw.candidate_order if draw else None)
        # Registry cross-bind references cannot be checked by SQLite foreign keys.
        references = set(registry.exec_driver_sql("SELECT reference FROM synthetic_elector").scalars())
        for model in (VoterRegistryLink, VoterElectionApproval):
            if any(reference not in references for reference in session.scalars(db.select(model.elector_reference))):
                raise StorageMigrationError("SEC11: cross-store registry references are inconsistent.")
        election_ids = {e.id for e in elections}
        if any(identifier not in election_ids for identifier in registry.exec_driver_sql(
                "SELECT election_id FROM election_eligibility").scalars()):
            raise StorageMigrationError("SEC11: cross-store election references are inconsistent.")
        return tallies


def _compare(source, target, bind):
    if _schema(source) != _schema(target):
        raise StorageMigrationError("SEC11: copied schema differs from source.")
    tables = inspect(source).get_table_names()
    for name in tables:
        columns = inspect(source).get_columns(name)
        primary = inspect(source).get_pk_constraint(name)["constrained_columns"]
        ordering = ",".join(_quote(name) for name in (primary or [c["name"] for c in columns]))
        query = f"SELECT * FROM {_quote(name)} ORDER BY {ordering}"
        left = source.exec_driver_sql(query)
        right = target.exec_driver_sql(query)
        while True:
            a, b = left.fetchmany(256), right.fetchmany(256)
            if a != b:
                raise StorageMigrationError("SEC11: copied data differs from source.")
            if not a:
                break
    for pragma in ("user_version", "application_id", "auto_vacuum"):
        if source.exec_driver_sql(f"PRAGMA {pragma}").scalar_one() != target.exec_driver_sql(f"PRAGMA {pragma}").scalar_one():
            raise StorageMigrationError("SEC11: copied database metadata differs from source.")
    _check_schema(target, bind)


def _export(driver, source, destination, key):
    """SQLCipher-native export from read-only plaintext attachment to ciphertext."""
    raw = _connection_hook(driver, destination, key, True)(None, None, None, None)
    try:
        raw.execute("ATTACH DATABASE ? AS plaintext KEY ?", (source.as_uri() + "?mode=ro", ""))
        metadata = {name: raw.execute(f"PRAGMA plaintext.{name}").fetchone()[0]
                    for name in ("user_version", "application_id", "auto_vacuum")}
        raw.execute(f"PRAGMA auto_vacuum = {int(metadata['auto_vacuum'])}")
        # Export executes stored schema SQL. Prevent a modified schema from
        # attaching extra files or enabling plaintext profiling/extension I/O.
        def authorize(action, arg1, arg2, database, trigger):
            if action in (driver.SQLITE_ATTACH, driver.SQLITE_DETACH, driver.SQLITE_PRAGMA):
                return driver.SQLITE_DENY
            if action == driver.SQLITE_FUNCTION and str(arg2).lower() not in {
                    "sqlcipher_export", "quote", "count", "coalesce", "date", "strftime", "trim", "raise", "like",
                    # SEC-09 CHECK constraints execute while permission rows
                    # are copied; permit only the required pure built-ins.
                    "typeof", "length", "glob"}:
                return driver.SQLITE_DENY
            if action in (driver.SQLITE_INSERT, driver.SQLITE_UPDATE, driver.SQLITE_DELETE) and database != "main":
                return driver.SQLITE_DENY
            return driver.SQLITE_OK
        raw.set_authorizer(authorize)
        try:
            raw.execute("SELECT sqlcipher_export('main', 'plaintext')").fetchall()
        finally:
            raw.set_authorizer(None)
        raw.execute(f"PRAGMA user_version = {int(metadata['user_version'])}")
        raw.execute(f"PRAGMA application_id = {int(metadata['application_id'])}")
        raw.commit()
        raw.execute("DETACH DATABASE plaintext")
        if raw.execute("PRAGMA cipher_integrity_check").fetchall():
            raise StorageMigrationError("SEC11: encrypted page verification failed.")
    finally:
        raw.close()


def _publish(stage, destination):
    """Reserve a new directory; completion marker is the last durable publication."""
    destination.mkdir(mode=0o700)  # Exclusive: never replace an existing directory.
    identity = destination.stat()
    created = []
    try:
        # Publish a fully written marker by a final exclusive hard link; readers
        # can never observe an empty/partially written VERIFIED.json.
        staged_marker = stage / MARKER
        with staged_marker.open("x", encoding="utf-8") as stream:
            json.dump({"format": "evp-sec11-encrypted-pair-v1", "state": "verified",
                       "stores": list(NAMES.values())}, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        for name in NAMES.values():
            path = destination / name
            os.link(stage / name, path)  # Same-filesystem staging, no overwrite.
            created.append(path)
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
        marker = destination / MARKER
        os.link(staged_marker, marker)
        created.append(marker)
        for directory in (destination, destination.parent):
            descriptor = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
    except BaseException:
        # Remove only files this publication created, never pre-existing data.
        if destination.exists() and destination.stat().st_ino == identity.st_ino:
            for path in reversed(created):
                path.unlink(missing_ok=True)
            destination.rmdir()
        raise


def _release_source(connection, temp_store):
    connection.rollback()
    connection.exec_driver_sql("PRAGMA query_only=OFF")
    connection.exec_driver_sql(f"PRAGMA temp_store={int(temp_store)}")
    connection.rollback()


def migrate_encrypted_storage(destination, *, apply=False, writers_stopped=False):
    """Default checks only. Apply creates verified copies, never cuts over."""
    app = current_app._get_current_object()
    if app.config.get("STORAGE_ENCRYPTION_MODE", "plaintext") != "plaintext":
        raise StorageMigrationError("SEC11: run conversion from the plaintext source configuration.")
    if apply and not writers_stopped:
        raise StorageMigrationError("SEC11: stop all writers and confirm --writers-stopped before --apply.")
    if (app.config.get("SQLALCHEMY_ECHO") or any(e.echo for e in db.engines.values())
            or logging.getLogger("sqlalchemy.engine").isEnabledFor(logging.INFO)):
        raise StorageMigrationError("SEC11: disable SQL echo and statement logging before verification.")
    if set(db.engines) != {None, "registry"}:
        raise StorageMigrationError("SEC11: exactly two managed source stores are required.")
    options = [app.config.get("SQLALCHEMY_ENGINE_OPTIONS") or {}]
    options.extend(value for value in (app.config.get("SQLALCHEMY_BINDS") or {}).values()
                   if isinstance(value, dict))
    if any(any(name in value for name in ("creator", "module", "connect_args", "plugins")) for value in options):
        raise StorageMigrationError("SEC11: custom source connections are unsupported for offline conversion.")
    try:
        destination = Path(destination)
        if destination.is_symlink():
            raise StorageMigrationError("SEC11: destination must be a new directory, not a symbolic link.")
        destination = destination.resolve()
        if destination.exists() or not destination.parent.is_dir():
            raise StorageMigrationError("SEC11: choose a new destination directory with an existing parent.")
        paths = {bind: _path(app, engine.url) for bind, engine in db.engines.items()}
        if paths[None] == paths["registry"] or paths[None].samefile(paths["registry"]):
            raise StorageMigrationError("SEC11: source stores must be separate files.")
        for path in paths.values():
            with path.open("rb") as stream:
                if stream.read(16) != b"SQLite format 3\x00":
                    raise StorageMigrationError("SEC11: only existing plaintext SQLite source stores are supported.")
        keys = load_storage_keys(app.config)
        driver = _driver()
        probe = driver.connect(":memory:")
        try:
            version = probe.execute("PRAGMA cipher_version").fetchone()
            if not version or not str(version[0]).startswith("4."):
                raise StorageMigrationError("SEC11: SQLCipher 4 is required.")
        finally:
            probe.close()
        db.session.remove()
        with ExitStack() as stack:
            connections = {}
            for bind in NAMES:
                connection = stack.enter_context(db.engines[bind].connect())
                previous_temp = connection.exec_driver_sql("PRAGMA temp_store").scalar_one()
                connection.exec_driver_sql("PRAGMA temp_store=MEMORY")
                stack.callback(_release_source, connection, previous_temp)
                connection.exec_driver_sql("BEGIN IMMEDIATE")
                # No source DDL/DML is permitted, including accidental ORM flushes.
                connection.exec_driver_sql("PRAGMA query_only=ON")
                connections[bind] = connection
                _check_schema(connection, bind)
            tallies = _verify_application(connections[None], connections["registry"])
            if not apply:
                return StorageMigrationResult("checked")
            with tempfile.TemporaryDirectory(prefix=".sec11-stage-", dir=destination.parent) as folder:
                stage = Path(folder)
                for bind, key in ((None, keys.application), ("registry", keys.registry)):
                    _export(driver, paths[bind], stage / NAMES[bind], key)
                # A fresh app proves the actual runtime can open both copies.
                from .. import create_app
                config = dict(app.config)
                config.update(STORAGE_ENCRYPTION_MODE="sqlcipher", STORAGE_ALLOW_CREATE=False,
                    SQLALCHEMY_DATABASE_URI=f"sqlite:///{stage / NAMES[None]}",
                    SQLALCHEMY_BINDS={"registry": f"sqlite:///{stage / NAMES['registry']}"},
                    SQLALCHEMY_ENGINE_OPTIONS={})
                copied_app = create_app(config)
                with copied_app.app_context():
                    try:
                        with db.engine.connect() as application, db.engines["registry"].connect() as registry:
                            copies = {None: application, "registry": registry}
                            for bind in NAMES:
                                _compare(connections[bind], copies[bind], bind)
                            if _verify_application(application, registry) != tallies:
                                raise StorageMigrationError("SEC11: copied tally verification differs from source.")
                    finally:
                        db.session.remove()
                        for engine in db.engines.values():
                            engine.dispose()
                _publish(stage, destination)
        return StorageMigrationResult("encrypted")
    except StorageMigrationError:
        raise
    except Exception:
        raise StorageMigrationError(
            "SEC11: verification or encrypted conversion failed; sources were not rewritten. "
            "Do not cut over without both verified copies and the completion marker."
        ) from None
