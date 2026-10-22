"""SEC-01 — Trusted server-side, election-specific eligibility decisions.

Call with the server's authenticated User and selected Election. This service
neither authenticates credentials nor accepts client-supplied eligibility flags.
Voter routes use this decision before showing a ballot or accepting a vote.
"""

from dataclasses import dataclass
from enum import Enum

from sqlalchemy.exc import SQLAlchemyError

from ..extensions import db
from ..models import (
    Election, ElectionEligibility, SyntheticElector, User,
    VoterElectionApproval, VoterRegistryLink,
)
from .citizens import citizen_voting_denial


class EligibilityStatus(str, Enum):
    ELIGIBLE = "ELIGIBLE"
    NOT_ELIGIBLE = "NOT_ELIGIBLE"
    NO_REGISTRY_RECORD = "NO_REGISTRY_RECORD"
    INACTIVE_OR_INVALID = "INACTIVE_OR_INVALID"
    NOT_AUTHENTICATED = "NOT_AUTHENTICATED"
    REGISTRY_UNAVAILABLE = "REGISTRY_UNAVAILABLE"


@dataclass(frozen=True)
class EligibilityDecision:
    status: EligibilityStatus
    message: str

    @property
    def allowed(self):
        return self.status is EligibilityStatus.ELIGIBLE


class EligibilityDenied(ValueError):
    """SEC-01 — Carry the denial decision without falling back to a ballot page."""

    def __init__(self, decision: EligibilityDecision):
        super().__init__(decision.message)
        self.decision = decision


def check_eligibility(user: User | None, election: Election | None) -> EligibilityDecision:
    """Return a decision from persisted mappings and authoritative synthetic data."""
    if user is None or user.id is None:
        return EligibilityDecision(EligibilityStatus.NOT_AUTHENTICATED, "Please log in to vote.")
    if user.role != "voter":
        return EligibilityDecision(EligibilityStatus.NOT_ELIGIBLE, "Only voter accounts can access a ballot.")
    if election is None or election.id is None:
        return EligibilityDecision(EligibilityStatus.INACTIVE_OR_INVALID, "The selected election is not valid.")

    try:
        if db.session.get(User, user.id) is None:
            return EligibilityDecision(EligibilityStatus.NOT_AUTHENTICATED, "Please log in to vote.")
        if db.session.get(Election, election.id) is None:
            return EligibilityDecision(EligibilityStatus.INACTIVE_OR_INVALID, "The selected election is not valid.")

        # SEC-01 — Resolve the account's stored mapping, not a reference or
        # is_eligible value supplied by a form, query string, or client cookie.
        link = db.session.scalar(db.select(VoterRegistryLink).where(
            VoterRegistryLink.user_id == user.id
        ).execution_options(populate_existing=True))
        if link is None:
            return EligibilityDecision(EligibilityStatus.NO_REGISTRY_RECORD, "Your account has no linked elector record.")

        # SEC-01 — Read current authority data on each check. A previously valid
        # mapping or eligibility decision must not substitute for this lookup.
        elector = db.session.scalar(db.select(SyntheticElector).where(
            SyntheticElector.reference == link.elector_reference
        ).execution_options(populate_existing=True))
        if elector is None:
            return EligibilityDecision(EligibilityStatus.NO_REGISTRY_RECORD, "Your linked elector record could not be found.")
        if not elector.active or not elector.enrolled:
            return EligibilityDecision(EligibilityStatus.INACTIVE_OR_INVALID, "Your elector record is inactive or not enrolled.")

        # SEC-01 — Citizenship and DOB are independent authority checks. Even
        # a positive election flag and old admin approval cannot override them.
        demographic_denial = citizen_voting_denial(elector.reference)
        if demographic_denial:
            return EligibilityDecision(EligibilityStatus.NOT_ELIGIBLE, demographic_denial)

        # SEC-01 — An explicit grant for THIS election is required. Missing or
        # negative records deny access, even if another election permits voting.
        eligibility = db.session.scalar(db.select(ElectionEligibility).where(
            ElectionEligibility.elector_reference == elector.reference,
            ElectionEligibility.election_id == election.id,
        ).execution_options(populate_existing=True))
        if eligibility is None or not eligibility.eligible:
            return EligibilityDecision(EligibilityStatus.NOT_ELIGIBLE, "You are not eligible for this election.")

        # SEC-01 — A valid linked card or positive registry flag cannot bypass
        # administrator approval. Bind that approval to the current card too,
        # so a changed mapping cannot inherit a previous card's permission.
        approval = db.session.get(VoterElectionApproval, (user.id, election.id), populate_existing=True)
        if approval is None or not approval.approved or approval.elector_reference != elector.reference:
            return EligibilityDecision(EligibilityStatus.NOT_ELIGIBLE, "Administrator approval is required for this election.")
    except SQLAlchemyError:
        # SEC-01 — Fail closed if stored authority data cannot be read; an outage
        # is never interpreted as permission to access an election ballot.
        return EligibilityDecision(EligibilityStatus.REGISTRY_UNAVAILABLE, "Eligibility could not be verified. Please try again later.")

    return EligibilityDecision(EligibilityStatus.ELIGIBLE, "You are eligible for this election.")
