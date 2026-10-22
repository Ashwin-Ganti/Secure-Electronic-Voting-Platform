from datetime import datetime, timezone
import secrets
from unicodedata import normalize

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
    # SEC-01 — A stored account link identifies which synthetic elector to query;
    # it is not an eligibility decision or proof of real-world identity.
    registry_link = db.relationship("VoterRegistryLink", back_populates="user", uselist=False)

    def set_password(self, password):
        # Password policy — Canonically equivalent Unicode passphrases should
        # authenticate consistently. Werkzeug still supplies salted scrypt.
        self.password_hash = generate_password_hash(normalize("NFC", password))

    def check_password(self, password):
        normalized = normalize("NFC", password)
        if check_password_hash(self.password_hash, normalized):
            return True
        # Password policy — Preserve access to pre-policy Unicode credentials
        # until their owner can authenticate and replace them through the form.
        return normalized != password and check_password_hash(self.password_hash, password)


# SEC-05 — Authoritative activity belongs to one authenticated browser session.
# The cookie will carry an opaque token; only its digest is stored here. Neither
# a client timestamp nor a client role determines when this session expires.
class AuthenticatedSession(db.Model):
    __tablename__ = "authenticated_session"

    token_digest = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    credential_digest = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False)
    last_activity_at = db.Column(db.DateTime(timezone=True), nullable=False)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)


# Password policy — Hashes do not reveal password length or weakness. Record an
# assessment only after checking the entered password, bound to that credential
# and policy version. A separate table preserves existing User rows on upgrade.
class PasswordPolicyAssessment(db.Model):
    __tablename__ = "password_policy_assessment"

    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), primary_key=True)
    credential_digest = db.Column(db.String(64), nullable=False)
    policy_version = db.Column(db.Integer, nullable=False)
    compliant = db.Column(db.Boolean, nullable=False, default=False)


# SEC-01 — Account-to-authority mapping: keep this in the application database
# without adding columns to existing User rows. A reference alone grants no vote.
class VoterRegistryLink(db.Model):
    __tablename__ = "voter_registry_link"

    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), primary_key=True)
    # Cross-database foreign keys are unavailable; the eligibility service must
    # independently confirm this reference exists in citizen_registry.sqlite.
    elector_reference = db.Column(db.String(80), unique=True, nullable=False)

    user = db.relationship("User", back_populates="registry_link")


# SEC-01 — Explicit administrator approval belongs to an account, its current
# card, and one election. A verified card alone must never grant ballot access.
# Separate tables let init-db extend existing databases without changing User.
class VoterElectionApproval(db.Model):
    __tablename__ = "voter_election_approval"

    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), primary_key=True)
    election_id = db.Column(db.Integer, db.ForeignKey("election.id"), primary_key=True)
    elector_reference = db.Column(db.String(80), nullable=False)
    approved = db.Column(db.Boolean, nullable=False, default=False)
    reviewed_by = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    reviewed_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)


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

    def integrity_data(self):
        """SEC08 semantic candidate snapshot; retain exact displayed text/order."""
        return {"id": self.id, "election_id": self.election_id, "name": self.name,
                "description": self.description, "display_order": self.display_order}


class Vote(db.Model):
    # SEC-02 — The accepted row is permanent participation state in this
    # identifiable baseline. BallotReview.consumed is the atomic single-use
    # claim; the database also rejects a second accepted row for this pair.
    __table_args__ = (
        db.Index("uq_vote_user_election", "user_id", "election_id", unique=True),
    )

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


class BallotReview(db.Model):
    """One current server-side review per voter/election; no ballot choices."""
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), primary_key=True)
    election_id = db.Column(db.Integer, db.ForeignKey("election.id"), primary_key=True)
    nonce_digest = db.Column(db.String(64), nullable=False, unique=True)
    session_binding = db.Column(db.String(64), nullable=False)
    payload_digest = db.Column(db.String(64), nullable=False)
    expires_at = db.Column(db.BigInteger, nullable=False)
    consumed = db.Column(db.Boolean, nullable=False, default=False)


class BallotIntegrity(db.Model):
    """SEC08 evidence written atomically with each accepted ballot."""
    vote_id = db.Column(db.Integer, db.ForeignKey("vote.id"), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    election_id = db.Column(db.Integer, db.ForeignKey("election.id"), nullable=False)
    nonce_digest = db.Column(db.String(64), nullable=False, unique=True)
    candidate_set_digest = db.Column(db.String(64), nullable=False)
    accepted_at = db.Column(db.BigInteger, nullable=False)
    version = db.Column(db.Integer, nullable=False)
    key_id = db.Column(db.String(32), nullable=False)
    payload = db.Column(db.Text, nullable=False)
    tag = db.Column(db.String(64), nullable=False)
    __table_args__ = (db.UniqueConstraint("user_id", "election_id"),)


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


class BallotStorageVersion(db.Model):
    """Global SEC-06 cutover marker; contains no identity or ballot references."""
    __tablename__ = "ballot_storage_version"

    id = db.Column(db.Integer, primary_key=True)
    version = db.Column(db.Integer, nullable=False)
    __table_args__ = (db.CheckConstraint("id = 1 AND version = 1"),)


class VoterParticipation(db.Model):
    """SEC-06 target identity domain: row presence means accepted participation.

    Composite uniqueness replaces Vote's combined participation/choice role at
    cutover. No ballot ID, choice, timestamp or authorization digest is stored.
    Historical Vote rows are retired by the explicit, reviewed migration.
    """
    __tablename__ = "voter_participation"

    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), primary_key=True)
    election_id = db.Column(db.Integer, db.ForeignKey("election.id"), primary_key=True)


class Ballot(db.Model):
    """SEC-06 target ballot domain; random ID has no identity-domain counterpart."""
    __tablename__ = "ballot"

    id = db.Column(db.String(64), primary_key=True, default=lambda: secrets.token_hex(32))
    election_id = db.Column(db.Integer, db.ForeignKey("election.id"), nullable=False)
    candidate_id = db.Column(db.Integer, db.ForeignKey("candidate.id"), nullable=False)
    __table_args__ = (
        db.CheckConstraint("length(id) = 64 AND id NOT GLOB '*[^0-9a-f]*'"),
    )

    preferences = db.relationship("BallotPreference", back_populates="ballot",
                                  order_by="BallotPreference.rank", cascade="all, delete-orphan")


class BallotPreference(db.Model):
    """Ranked choices refer only to an independent ballot and its candidates."""
    __tablename__ = "ballot_preference"

    ballot_id = db.Column(db.String(64), db.ForeignKey("ballot.id"), primary_key=True)
    rank = db.Column(db.Integer, primary_key=True)
    candidate_id = db.Column(db.Integer, db.ForeignKey("candidate.id"), nullable=False)
    __table_args__ = (
        db.UniqueConstraint("ballot_id", "candidate_id"),
        db.CheckConstraint("rank > 0"),
    )
    ballot = db.relationship("Ballot", back_populates="preferences")


class BallotEvidence(db.Model):
    """Identity-free target evidence; verification will reconstruct signed fields.

    Do not copy the SEC08 legacy JSON payload: it contains voter_id and nonce.
    No review nonce, session binding, legacy vote ID or acceptance time belongs
    here. A purpose-separated MAC authenticates the actual ballot rows.
    """
    __tablename__ = "ballot_evidence"

    ballot_id = db.Column(db.String(64), db.ForeignKey("ballot.id"), primary_key=True)
    election_id = db.Column(db.Integer, db.ForeignKey("election.id"), nullable=False)
    candidate_set_digest = db.Column(db.String(64), nullable=False)
    version = db.Column(db.Integer, nullable=False)
    key_id = db.Column(db.String(32), nullable=False)
    tag = db.Column(db.String(64), nullable=False)
    __table_args__ = (
        db.CheckConstraint("version > 0"),
        db.CheckConstraint("length(key_id) BETWEEN 1 AND 32"),
        db.CheckConstraint("length(tag) = 64 AND tag NOT GLOB '*[^0-9a-f]*'"),
        db.CheckConstraint("length(candidate_set_digest) = 64 AND candidate_set_digest NOT GLOB '*[^0-9a-f]*'"),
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


# SEC14: an alert raised by a monitoring rule. It stays open until an admin acknowledges it.
class SecurityAlert(db.Model):
    __tablename__ = "security_alert"
    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)
    rule = db.Column(db.String(32), nullable=False)
    severity = db.Column(db.String(10), nullable=False)
    message = db.Column(db.String(255), nullable=False)
    username = db.Column(db.String(80), nullable=True)
    source_ip = db.Column(db.String(45), nullable=True)
    acknowledged_by = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    acknowledged_at = db.Column(db.DateTime(timezone=True), nullable=True)
    __table_args__ = (db.CheckConstraint("severity IN ('medium', 'high')"),)

    acknowledger = db.relationship("User", foreign_keys=[acknowledged_by])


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


# SEC-01 — Synthetic authoritative elector registry (coursework data only).
# These models use a separate SQLite bind; they are not application User records
# and do not assert real-world identity or connect to an electoral-roll service.
class SyntheticElector(db.Model):
    __bind_key__ = "registry"
    __tablename__ = "synthetic_elector"

    reference = db.Column(db.String(80), primary_key=True)
    active = db.Column(db.Boolean, nullable=False, default=True)
    enrolled = db.Column(db.Boolean, nullable=False, default=True)

    citizen_profile = db.relationship("SyntheticCitizenProfile", back_populates="elector", uselist=False)

    election_eligibilities = db.relationship(
        "ElectionEligibility", back_populates="elector"
    )


# SEC-01 — Synthetic demographic authority: use an additive profile table so
# existing registry rows, card hashes and eligibility decisions need no reset or
# ALTER TABLE. Unknown profiles grant no citizenship/age permission.
class SyntheticCitizenProfile(db.Model):
    __bind_key__ = "registry"
    __tablename__ = "synthetic_citizen_profile"

    elector_reference = db.Column(db.String(80), db.ForeignKey("synthetic_elector.reference"), primary_key=True)
    full_name = db.Column(db.String(160), nullable=False)
    date_of_birth = db.Column(db.Date, nullable=False)
    is_citizen = db.Column(db.Boolean, nullable=False, default=False)

    elector = db.relationship("SyntheticElector", back_populates="citizen_profile")

    def age_on(self, on_date=None):
        # SEC-01 — Derive completed years from DOB; use the UTC calendar date in
        # Python and SQLite alike for consistent local/Docker behavior. In this
        # demo a leap-day birthday advances on March 1 in a non-leap year.
        today = on_date or utc_now().date()
        born = self.date_of_birth
        if born is None or born > today:
            return None
        return today.year - born.year - ((today.month, today.day) < (born.month, born.day))

    @property
    def age(self):
        return self.age_on()


# SEC-01 — Election-specific authority: each decision belongs to one elector
# and one application election, rather than a global User.is_eligible flag.
class ElectionEligibility(db.Model):
    __bind_key__ = "registry"
    __tablename__ = "election_eligibility"

    id = db.Column(db.Integer, primary_key=True)
    elector_reference = db.Column(
        db.String(80), db.ForeignKey("synthetic_elector.reference"), nullable=False
    )
    # SQLite cannot enforce foreign keys across these database files. This ID
    # refers to Election.id in evp.sqlite; server-side code supplies it at seeding.
    election_id = db.Column(db.Integer, nullable=False)
    eligible = db.Column(db.Boolean, nullable=False, default=False)
    reason = db.Column(db.String(200), nullable=False, default="")
    __table_args__ = (
        db.UniqueConstraint("elector_reference", "election_id"),
    )

    elector = db.relationship("SyntheticElector", back_populates="election_eligibilities")


# SEC-01 — Card verification credential: store a salted Werkzeug hash, never
# the submitted code. Knowledge of this synthetic credential demonstrates only
# the coursework card-linking workflow, not a person's real-world identity.
class ElectorVerificationCredential(db.Model):
    __bind_key__ = "registry"
    __tablename__ = "elector_verification_credential"

    elector_reference = db.Column(
        db.String(80), db.ForeignKey("synthetic_elector.reference"), primary_key=True
    )
    verification_code_hash = db.Column(db.String(255), nullable=False)

    def set_code(self, code):
        self.verification_code_hash = generate_password_hash(code)

    def check_code(self, code):
        return check_password_hash(self.verification_code_hash, code)


# SEC-01 — Read-only SQLite inspection view. Age is calculated on every query,
# rather than persisted as a number that becomes wrong after a birthday. This
# is registry eligibility only; admin approval lives in the application DB.
_CITIZEN_OVERVIEW = """
CREATE VIEW IF NOT EXISTS citizen_registry_overview AS
WITH details AS (
    SELECT s.reference AS elector_reference, p.full_name, p.date_of_birth,
           CASE WHEN p.date_of_birth <= date('now') THEN
               CAST(strftime('%%Y', 'now') AS INTEGER) - CAST(strftime('%%Y', p.date_of_birth) AS INTEGER)
               - (strftime('%%m-%%d', 'now') < strftime('%%m-%%d', p.date_of_birth))
           ELSE NULL END AS age,
           p.is_citizen, s.active, s.enrolled
    FROM synthetic_elector s
    LEFT JOIN synthetic_citizen_profile p ON p.elector_reference = s.reference
)
SELECT d.*,
       CASE WHEN d.age IS NULL THEN 'Unknown'
            WHEN d.age < 13 THEN '0-12' WHEN d.age < 18 THEN '13-17'
            WHEN d.age < 25 THEN '18-24' WHEN d.age < 40 THEN '25-39'
            WHEN d.age < 60 THEN '40-59' ELSE '60+' END AS age_group,
       e.election_id, COALESCE(e.eligible, 0) AS registry_eligible,
       CASE WHEN trim(d.full_name) <> '' AND d.age >= 18 AND d.is_citizen = 1 AND d.active = 1 AND d.enrolled = 1
            THEN 1 ELSE 0 END AS citizen_eligible,
       CASE WHEN trim(d.full_name) <> '' AND d.age >= 18 AND d.is_citizen = 1 AND d.active = 1 AND d.enrolled = 1 AND e.eligible = 1
            THEN 1 ELSE 0 END AS eligible
FROM details d
LEFT JOIN election_eligibility e ON e.elector_reference = d.elector_reference
"""
event.listen(db.metadatas["registry"], "after_create", DDL(_CITIZEN_OVERVIEW).execute_if(dialect="sqlite"))
event.listen(db.metadatas["registry"], "before_drop", DDL(
    "DROP VIEW IF EXISTS citizen_registry_overview"
).execute_if(dialect="sqlite"))
