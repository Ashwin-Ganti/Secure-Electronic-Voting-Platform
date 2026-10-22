"""SEC-18 — Add receipt storage without rewriting historical ballots."""

from sqlalchemy import inspect

from ..extensions import db
from ..models import Vote


class ReceiptUpgradeConflict(ValueError):
    """An incompatible receipt index requires maintainer review."""


def ensure_receipt_schema():
    # SEC-18 — Serialize inspection and DDL before startup seeds any rows.
    # SQLite transactional DDL preserves old data if index creation fails.
    if db.engine.dialect.name != "sqlite":
        raise ReceiptUpgradeConflict("SEC-18 receipt upgrade supports SQLite only.")
    with db.engine.begin() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        inspector = inspect(connection)
        if not inspector.has_table("vote"):
            return  # Fresh tables receive the column/index through create_all.
        if "receipt_id" not in {column["name"] for column in inspector.get_columns("vote")}:
            connection.exec_driver_sql("ALTER TABLE vote ADD COLUMN receipt_id VARCHAR(64)")
        index = next(item for item in Vote.__table__.indexes if item.name == "uq_vote_receipt_id")
        existing = next((item for item in inspector.get_indexes("vote")
                         if item["name"] == index.name), None)
        if existing is not None:
            if (not existing["unique"] or existing["column_names"] != ["receipt_id"]
                    or existing.get("dialect_options")):
                raise ReceiptUpgradeConflict(
                    "SEC-18 receipt index has an unexpected definition; request maintainer review."
                )
            return
        # Multiple NULL historical receipts are allowed; non-NULL codes are unique.
        index.create(connection)
