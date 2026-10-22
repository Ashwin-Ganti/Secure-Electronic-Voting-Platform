from datetime import datetime, timezone

from sqlalchemy import DDL, event
from werkzeug.security import check_password_hash, generate_password_hash

from .extensions import db


def utc_now():
    return datetime.now(timezone.utc)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(10), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)
    __table_args__ = (db.CheckConstraint("role IN ('voter', 'admin')"),)

    elections = db.relationship("Election", foreign_keys="Election.created_by", back_populates="creator")
    votes = db.relationship("Vote", back_populates="user")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Election(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    status = db.Column(db.String(10), nullable=False, default="draft")
    created_by = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)

    #SEC17: track explicit authorised release separately from election closure.
    results_released = db.Column(db.Boolean, nullable=False, default=False)
    results_released_at = db.Column(db.DateTime(timezone=True), nullable=True)
    results_released_by = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    __table_args__ = (db.CheckConstraint("status IN ('draft', 'open', 'closed')"),)

    creator = db.relationship("User", foreign_keys=[created_by], back_populates="elections")
    released_by_user = db.relationship("User", foreign_keys=[results_released_by])
    candidates = db.relationship("Candidate", back_populates="election", order_by="Candidate.display_order, Candidate.id")
    votes = db.relationship("Vote", back_populates="election")


class Candidate(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    election_id = db.Column(db.Integer, db.ForeignKey("election.id"), nullable=False)
    name = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    display_order = db.Column(db.Integer, nullable=False, default=0)

    election = db.relationship("Election", back_populates="candidates")
    votes = db.relationship("Vote", back_populates="candidate")


class Vote(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    election_id = db.Column(db.Integer, db.ForeignKey("election.id"), nullable=False)
    candidate_id = db.Column(db.Integer, db.ForeignKey("candidate.id"), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)

    user = db.relationship("User", back_populates="votes")
    election = db.relationship("Election", back_populates="votes")
    candidate = db.relationship("Candidate", back_populates="votes")
    # candidate_id retains the first choice for compatibility with existing SQLite
    # databases. A full ballot is represented by the ordered preferences below.
    preferences = db.relationship("VotePreference", back_populates="vote",
                                  order_by="VotePreference.rank", cascade="all, delete-orphan")


class ElectionTieDraw(db.Model):
    """Saved random elimination priority, used only after second-preference ties."""
    election_id = db.Column(db.Integer, db.ForeignKey("election.id"), primary_key=True)
    candidate_order = db.Column(db.JSON, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)


class VotePreference(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    vote_id = db.Column(db.Integer, db.ForeignKey("vote.id"), nullable=False)
    candidate_id = db.Column(db.Integer, db.ForeignKey("candidate.id"), nullable=False)
    rank = db.Column(db.Integer, nullable=False)
    vote = db.relationship("Vote", back_populates="preferences")
    candidate = db.relationship("Candidate")
    __table_args__ = (
        db.UniqueConstraint("vote_id", "candidate_id"),
        db.UniqueConstraint("vote_id", "rank"),
        db.CheckConstraint("rank > 0"),
    )



# SEC03: authenticator app (TOTP) secret for an admin. Kept in its own table so the
# existing user table does not need a migration.
class MfaCredential(db.Model):
    __tablename__ = "mfa_credential"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), unique=True, nullable=False)
    secret = db.Column(db.String(32), nullable=False)
    # False until the admin proves the app is set up by entering a correct code.
    confirmed = db.Column(db.Boolean, nullable=False, default=False)
    # Time step of the last accepted code, so the same code cannot be used twice.
    last_used_step = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)

    user = db.relationship("User")


# SEC13: a status change that waits for a second administrator. The check constraint
# means the database itself refuses a request decided by the person who made it.
class ApprovalRequest(db.Model):
    __tablename__ = "approval_request"
    id = db.Column(db.Integer, primary_key=True)
    election_id = db.Column(db.Integer, db.ForeignKey("election.id"), nullable=False)
    from_status = db.Column(db.String(10), nullable=False)
    to_status = db.Column(db.String(10), nullable=False)
    state = db.Column(db.String(10), nullable=False, default="pending")
    requested_by = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    requested_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)
    decided_by = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    decided_at = db.Column(db.DateTime(timezone=True), nullable=True)
    __table_args__ = (
        db.CheckConstraint("state IN ('pending', 'approved', 'rejected', 'cancelled')"),
        db.CheckConstraint("decided_by IS NULL OR decided_by != requested_by"),
    )

    election = db.relationship("Election")
    requester = db.relationship("User", foreign_keys=[requested_by])
    decider = db.relationship("User", foreign_keys=[decided_by])


# SEC12: audit log. Each entry stores an HMAC of its own data plus the previous entry's
# hash, so editing or deleting any entry breaks the chain (see services/audit.py).
class AuditLog(db.Model):
    __tablename__ = "audit_log"
    id = db.Column(db.Integer, primary_key=True)
    sequence = db.Column(db.Integer, nullable=False, unique=True)
    # Kept as text so the exact value used in the hash is stored.
    created_at = db.Column(db.String(32), nullable=False)
    # Actor details are copied (not a foreign key) so entries stay valid if a user is removed.
    actor_id = db.Column(db.Integer, nullable=True)
    actor_username = db.Column(db.String(80), nullable=True)
    actor_role = db.Column(db.String(10), nullable=True)
    action = db.Column(db.String(64), nullable=False)
    outcome = db.Column(db.String(10), nullable=False)
    target_type = db.Column(db.String(32), nullable=True)
    target_id = db.Column(db.Integer, nullable=True)
    details = db.Column(db.Text, nullable=False, default="{}")
    source_ip = db.Column(db.String(45), nullable=True)
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False, unique=True)
    __table_args__ = (db.CheckConstraint("outcome IN ('success', 'failure', 'denied')"),)


# SEC12: single row (id=1) that remembers the latest entry. Without it, deleting the
# newest entries would not be noticed because the remaining chain would still be valid.
class AuditChainHead(db.Model):
    __tablename__ = "audit_chain_head"
    id = db.Column(db.Integer, primary_key=True)
    sequence = db.Column(db.Integer, nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False)
    head_mac = db.Column(db.String(64), nullable=False)


# SEC12: the database itself refuses UPDATE and DELETE on audit_log rows.
for trigger_name, operation in (("audit_log_no_update", "UPDATE"), ("audit_log_no_delete", "DELETE")):
    event.listen(AuditLog.__table__, "after_create", DDL(
        f"CREATE TRIGGER IF NOT EXISTS {trigger_name} BEFORE {operation} ON audit_log "
        "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END"
    ).execute_if(dialect="sqlite"))
