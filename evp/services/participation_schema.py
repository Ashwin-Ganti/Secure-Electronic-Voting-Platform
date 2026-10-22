"""SEC-02 additive SQLite upgrade; never rewrite historical ballot rows."""

from sqlalchemy import inspect, text

from ..extensions import db
from ..models import Vote


class ParticipationUpgradeConflict(ValueError):
    """Historical duplicates or an incompatible index need maintainer review."""


def ensure_vote_uniqueness():
    """Install the model's unique index on an existing SQLite vote table.

    create_all only adds indexes when creating a table. Acquire a database write
    lock before inspecting old rows and hold it through index creation, so no
    writer can insert between the conflict check and enforcement. Fresh tables
    get the same index through create_all. This uses an independent connection
    and must run before seeding, with no pending ORM work.
    """
    if db.engine.dialect.name != "sqlite":
        raise ParticipationUpgradeConflict("SEC-02 schema upgrade supports SQLite only.")
    with db.engine.begin() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        inspector = inspect(connection)
        if not inspector.has_table("vote"):
            return
        duplicates = connection.execute(text(
            "SELECT user_id, election_id, COUNT(*) AS ballots FROM vote "
            "GROUP BY user_id, election_id HAVING COUNT(*) > 1 "
            "ORDER BY user_id, election_id"
        )).all()
        if duplicates:
            # Administrative CLI diagnostics only: no choices, credentials or
            # automatic deletion. Keep the conflict visible for manual review.
            pairs = "; ".join(
                f"voter_id={user_id}, election_id={election_id}, rows={count}"
                for user_id, election_id, count in duplicates
            )
            raise ParticipationUpgradeConflict(
                f"SEC-02 upgrade blocked by historical duplicate votes: {pairs}. "
                "No votes changed. Stop voting and request a maintainer decision."
            )
        index = next(index for index in Vote.__table__.indexes
                     if index.name == "uq_vote_user_election")
        existing = next((item for item in inspector.get_indexes("vote")
                         if item["name"] == index.name), None)
        if existing is not None:
            if (not existing["unique"]
                    or existing["column_names"] != ["user_id", "election_id"]
                    or existing.get("dialect_options")):
                raise ParticipationUpgradeConflict(
                    "SEC-02 index uq_vote_user_election has an unexpected definition; "
                    "request a maintainer decision."
                )
            return
        index.create(connection)
