"""SEC-01 — Verified synthetic card linking and administrator review.

Callers pass the authenticated actor and server-selected records, then commit
once or roll back on failure. HTTP callers must additionally enforce the existing
admin MFA and protect these state-changing forms against CSRF. No code or hash
is included in audit details. These functions do not create citizens or change
their active/enrolled status.
"""

from unicodedata import normalize

from ..extensions import db
from ..models import (
    Election, ElectionEligibility, ElectorVerificationCredential,
    SyntheticCitizenProfile, SyntheticElector,
    User, VoterElectionApproval, VoterRegistryLink, utc_now,
)
from ..security.permissions import Permission, role_has_permission
from . import audit
from .citizens import citizen_voting_denial


class RegistryValidationError(ValueError):
    """A card or approval request failed the server's validation."""


def _stored_user(user):
    if user is None or user.id is None:
        return None
    return db.session.get(User, user.id, populate_existing=True)


def _normalized_name(value):
    return " ".join(normalize("NFC", value).split()).casefold()


def link_voter_card(actor, voter, reference, verification_code, *, require_name_match=False):
    """Verify a synthetic credential and create an initial link, without a grant."""
    actor, voter = _stored_user(actor), _stored_user(voter)
    # SEC-01 — Use persisted roles and authenticated ownership. A voter cannot
    # target another account; an admin can assist but must also verify the card.
    if actor is None or voter is None or voter.role != "voter":
        raise RegistryValidationError("A valid voter account is required.")
    if actor.id != voter.id and not role_has_permission(actor.role, Permission.ADMIN_VOTER_CARD_LINK):
        raise RegistryValidationError("You cannot link a card for another voter.")
    if actor.id == voter.id and not role_has_permission(actor.role, Permission.VOTER_CARD_LINK):
        raise RegistryValidationError("Card linking is not permitted.")
    if db.session.get(VoterRegistryLink, voter.id) is not None:
        raise RegistryValidationError("This account already has a linked card.")

    reference = reference.strip()
    # SEC-01 — Bound inputs and give a common error for unknown cards, incorrect
    # codes, and already-claimed cards. An identifier alone is never sufficient.
    if not reference or len(reference) > 80 or not verification_code or len(verification_code) > 256:
        raise RegistryValidationError("Card details could not be verified or the card is already linked.")
    elector = db.session.get(SyntheticElector, reference, populate_existing=True)
    credential = db.session.get(ElectorVerificationCredential, reference, populate_existing=True)
    claimed = db.session.scalar(db.select(VoterRegistryLink).where(
        VoterRegistryLink.elector_reference == reference
    ))
    if elector is None or credential is None or not credential.check_code(verification_code) or claimed is not None:
        raise RegistryValidationError("Card details could not be verified or the card is already linked.")

    if require_name_match:
        # SEC-01 — New registration must use the linked citizen's full name as
        # its username. Compare trusted registry data after card verification;
        # never accept a separate claimed name, bypass flag or client age value.
        # Unicode NFC, case and whitespace normalization permit cosmetic name
        # differences, but do not remove accents, punctuation or reorder names.
        profile = db.session.get(SyntheticCitizenProfile, reference, populate_existing=True)
        if (profile is None or not profile.full_name.strip()
                or _normalized_name(voter.username) != _normalized_name(profile.full_name)):
            raise RegistryValidationError("Username must match the full name on your citizen registry record.")

    link = VoterRegistryLink(user_id=voter.id, elector_reference=reference)
    db.session.add(link)
    # SEC-01 — The existing unique reference constraint also rejects concurrent
    # attempts to claim one card. Callers must roll back any IntegrityError.
    db.session.flush()
    audit.record("registry.link", actor=actor, target_type="user", target_id=voter.id,
                 details={"elector_reference": reference})
    return link


def review_voter_eligibility(actor, voter, election, *, approved):
    """Approve/revoke one linked voter's eligibility for one stored election."""
    actor, voter = _stored_user(actor), _stored_user(voter)
    # SEC-01 — Check privilege again in the service so bypassing the admin UI
    # cannot grant eligibility. Never use a submitted role or truthy text flag.
    if actor is None or not role_has_permission(actor.role, Permission.ADMIN_ELIGIBILITY_REVIEW):
        raise RegistryValidationError("Only an administrator can review eligibility.")
    if voter is None or voter.role != "voter":
        raise RegistryValidationError("A valid voter account is required.")
    if type(approved) is not bool:
        raise RegistryValidationError("Choose approve or revoke.")
    election_id = election.id if election is not None else None
    if election_id is None or db.session.get(Election, election_id) is None:
        raise RegistryValidationError("A valid election is required.")
    link = db.session.get(VoterRegistryLink, voter.id, populate_existing=True)
    if link is None:
        raise RegistryValidationError("Link and verify the voter's card first.")
    elector = db.session.get(SyntheticElector, link.elector_reference, populate_existing=True)
    if approved and (elector is None or not elector.active or not elector.enrolled):
        raise RegistryValidationError("An inactive, missing, or unenrolled elector cannot be approved.")
    if approved:
        # SEC-01 — Admin approval cannot bypass the registry's age/citizenship
        # conditions. Revocation remains possible after demographic eligibility changes.
        demographic_denial = citizen_voting_denial(link.elector_reference)
        if demographic_denial:
            raise RegistryValidationError(demographic_denial)

    # SEC-01 — Update the simulated authority and retain who reviewed the
    # account/card/election combination. Revocation remains possible if inactive.
    if elector is not None:
        decision = db.session.scalar(db.select(ElectionEligibility).where(
            ElectionEligibility.elector_reference == link.elector_reference,
            ElectionEligibility.election_id == election_id,
        ).execution_options(populate_existing=True))
        if decision is None:
            decision = ElectionEligibility(elector_reference=link.elector_reference,
                                           election_id=election_id)
            db.session.add(decision)
        decision.eligible = approved
        decision.reason = "Administrator approved" if approved else "Administrator revoked"

    approval = db.session.get(VoterElectionApproval, (voter.id, election_id), populate_existing=True)
    if approval is None:
        approval = VoterElectionApproval(user_id=voter.id, election_id=election_id)
        db.session.add(approval)
    approval.elector_reference = link.elector_reference
    approval.approved = approved
    approval.reviewed_by = actor.id
    approval.reviewed_at = utc_now()
    audit.record("registry.approve" if approved else "registry.revoke", actor=actor,
                 target_type="user", target_id=voter.id,
                 details={"election_id": election_id, "elector_reference": link.elector_reference})
    return approval
