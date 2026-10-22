"""SEC-01 — Coursework demographic rule: only citizens aged 18+ may vote.

This is the agreed synthetic-demo rule, not a claim about legal eligibility or
real identity. An eligible demographic profile does not replace registry grants
or the existing election-specific administrator approval.
"""

from ..extensions import db
from ..models import SyntheticCitizenProfile


def citizen_voting_denial(elector_reference):
    # SEC-01 — Re-read trusted DOB/citizenship for every decision, never accept
    # age or citizenship flags supplied by a registration form or ballot POST.
    profile = db.session.get(SyntheticCitizenProfile, elector_reference, populate_existing=True)
    age = profile.age if profile is not None else None
    if profile is None or not profile.full_name.strip() or age is None:
        return "Your citizen details could not be verified."
    if not profile.is_citizen:
        return "Only citizens may vote in this synthetic demonstration."
    if age < 18:
        return "You must be at least 18 years old to vote in this synthetic demonstration."
    return None
