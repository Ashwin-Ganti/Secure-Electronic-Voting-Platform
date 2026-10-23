from tests.ballot_helpers import review_fields
from tests.ballot_helpers import post_ballot
"""SEC-01 — Acceptance and bypass tests against server-side registry authority.

All database changes below affect pytest's temporary application/registry files.
These tests do not implement or claim duplicate-vote concurrency protection.
"""

import pytest

from evp.extensions import db
from evp.models import (
    Candidate, Election, ElectionEligibility, SyntheticElector, User, Vote,
    VoterRegistryLink,
)
from evp.voter import routes as voter_routes


def _assert_denied_without_ballot(app, response, status=403):
    assert response.status_code == status
    assert b"Ballot access unavailable" in response.data
    assert b'name="rank_1"' not in response.data
    assert b"Alex Example" not in response.data
    assert b"Vote recorded" not in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 0


# SEC-01 AC5–AC7 — Client hints cannot replace the account mapping or registry.
@pytest.mark.parametrize("username", ["demo-voter2", "demo-voter3"])
@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("channel", ["query", "form", "cookie"])
def test_client_eligibility_claims_cannot_grant_ballot_access(app, client, login, username, method, channel):
    login(username, "TEST-ONLY-long-" + username.removeprefix("demo-") + "-pass")
    with app.app_context():
        eligible_user_id = db.session.scalar(db.select(User.id).where(User.username == "demo-voter1"))
    claims = {
        "is_eligible": "true", "eligible": "true",
        "elector_reference": "DEMO-ELECTOR-001", "user_id": str(eligible_user_id),
    }
    data = {"rank_1": "1", "rank_2": "2", "rank_3": "3"}
    query = {}
    if channel == "query":
        query = claims
    elif channel == "form":
        data.update(claims)
    else:
        for name, value in claims.items():
            client.set_cookie(name, value)
    response = client.open("/voter/elections/1", method=method, data=data, query_string=query)
    _assert_denied_without_ballot(app, response)
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == username))
        if username == "demo-voter3":
            assert user.registry_link is None
        else:
            assert user.registry_link.elector_reference == "DEMO-ELECTOR-002"
        decision = db.session.scalar(db.select(ElectionEligibility).where(
            ElectionEligibility.elector_reference == "DEMO-ELECTOR-002",
            ElectionEligibility.election_id == 1,
        ))
        assert decision.eligible is False


# SEC-01 AC3, AC6, AC7 — Valid login cannot bypass invalid authority data.
@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("condition", ["missing_record", "inactive", "unenrolled"])
def test_invalid_registry_state_blocks_direct_ballot_requests(app, client, login, method, condition):
    login()
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        if condition == "missing_record":
            user.registry_link.elector_reference = "DEMO-ELECTOR-MISSING"
        else:
            elector = db.session.get(SyntheticElector, "DEMO-ELECTOR-001")
            if condition == "inactive":
                elector.active = False
            else:
                elector.enrolled = False
        db.session.commit()
    response = client.open("/voter/elections/1", method=method, data={"rank_1": "1", "rank_2": "2", "rank_3": "3"})
    _assert_denied_without_ballot(app, response)
    expected = b"could not be found" if condition == "missing_record" else b"inactive or not enrolled"
    assert expected in response.data


# SEC-01 AC4, AC7 — Authority for one election must not authorise another ballot.
@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("grant", ["missing", "negative"])
def test_other_election_requires_its_own_authoritative_grant(app, client, login, method, grant):
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.username == "demo-admin"))
        other = Election(title="Different synthetic electorate", status="open", creator=admin)
        option = Candidate(name="Other synthetic option", election=other)
        db.session.add_all([other, option])
        db.session.flush()
        if grant == "negative":
            db.session.add(ElectionEligibility(
                elector_reference="DEMO-ELECTOR-001", election_id=other.id, eligible=False,
            ))
        db.session.commit()
        other_id, option_id = other.id, option.id
    login()
    assert client.get("/voter/elections/1").status_code == 200
    response = client.open(
        f"/voter/elections/{other_id}", method=method,
        data={f"rank_{option_id}": "1", "election_id": "1", "is_eligible": "true"},
    )
    _assert_denied_without_ballot(app, response)
    assert b"Other synthetic option" not in response.data


def test_voter_can_be_ineligible_for_sample_but_eligible_for_another_election(app, client, login, grant_eligibility):
    """SEC-01 AC1, AC4 — An explicit different-election grant permits only that election."""
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.username == "demo-admin"))
        other = Election(title="Eligible other election", status="open", creator=admin)
        option = Candidate(name="Eligible other option", election=other)
        db.session.add_all([other, option])
        db.session.commit()
        other_id, option_id = other.id, option.id
    grant_eligibility("demo-voter2", other_id)
    login("demo-voter2", "TEST-ONLY-long-voter2-pass")
    _assert_denied_without_ballot(app, client.get("/voter/elections/1"))
    assert client.get(f"/voter/elections/{other_id}").status_code == 200
    response = post_ballot(client, f"/voter/elections/{other_id}", data={f"rank_{option_id}": "1"}, follow_redirects=True)
    assert b"Vote recorded" in response.data
    with app.app_context():
        [vote] = db.session.scalars(db.select(Vote)).all()
        assert vote.election_id == other_id
        assert not hasattr(vote, "user_id")


def test_registration_cannot_self_assign_registry_authority(app, client, login, submit_registration):
    """SEC-01 AC5 — Verified linking cannot accept a claimed eligibility grant."""
    response = submit_registration(data={
        "username": "Amelia Patel", "password": "test-only-password",
        "confirm_password": "test-only-password", "is_eligible": "true",
        "eligible": "true", "approved": "true", "approved_by": "1",
    })
    assert response.status_code == 302
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == "Amelia Patel"))
        assert user.registry_link.elector_reference == "DEMO-ELECTOR-004"
        assert db.session.scalar(db.select(db.func.count(VoterRegistryLink.user_id))) == 3
    assert b"Voter dashboard" in login("Amelia Patel", "test-only-password").data
    for method in ("GET", "POST"):
        _assert_denied_without_ballot(app, client.open(
            "/voter/elections/1", method=method, data={"rank_1": "1", "rank_2": "2", "rank_3": "3"}
        ))


@pytest.mark.parametrize("username", ["demo-voter1", "no-such-synthetic-account"])
def test_invalid_credentials_cannot_reach_eligibility_protected_ballot(app, client, username):
    """SEC-01 AC2, AC7 — Eligibility controls do not replace password authentication."""
    response = client.post("/login", data={"username": username, "password": "invalid-password"})
    assert b"Invalid username or password" in response.data
    with client.session_transaction() as session:
        assert "user_id" not in session
    for method in ("GET", "POST"):
        response = client.open("/voter/elections/1", method=method, data={"rank_1": "1", "rank_2": "2", "rank_3": "3"})
        assert response.status_code == 302
        assert response.headers["Location"] == "/login"
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 0


@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("missing_table", ["synthetic_elector", "election_eligibility"])
def test_registry_outage_denies_ballot_instead_of_reusing_previous_grant(app, client, login, method, missing_table):
    """SEC-01 AC4, AC7 — An unreadable temporary registry is never a grant."""
    login()
    assert client.get("/voter/elections/1").status_code == 200
    with app.app_context():
        with db.engines["registry"].begin() as connection:
            connection.exec_driver_sql(f"DROP TABLE {missing_table}")
    response = client.open("/voter/elections/1", method=method, data={"rank_1": "1", "rank_2": "2", "rank_3": "3"})
    _assert_denied_without_ballot(app, response, status=503)
    assert b"Eligibility could not be verified" in response.data


def test_submission_rechecks_authority_after_route_check(app, client, login, monkeypatch):
    """SEC-01 AC3, AC4 — Revocation before saving cannot fall back to rendering a ballot."""
    login()
    fields = review_fields(client.get("/voter/elections/1"))
    original = voter_routes.check_eligibility

    def check_then_revoke(user, election):
        decision = original(user, election)
        assert decision.allowed
        record = db.session.scalar(db.select(ElectionEligibility).where(
            ElectionEligibility.elector_reference == "DEMO-ELECTOR-001",
            ElectionEligibility.election_id == election.id,
        ))
        record.eligible = False
        db.session.commit()
        return decision

    monkeypatch.setattr(voter_routes, "check_eligibility", check_then_revoke)
    response = client.post("/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"} | fields)
    _assert_denied_without_ballot(app, response)
    assert b"not eligible for this election" in response.data


def test_removed_account_mapping_is_rechecked_on_submission(app, client, login):
    """SEC-01 AC6, AC7 — A previously displayed ballot does not retain authority."""
    login()
    assert client.get("/voter/elections/1").status_code == 200
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        db.session.delete(user.registry_link)
        db.session.commit()
    response = post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"})
    _assert_denied_without_ballot(app, response)
    assert b"no linked elector record" in response.data


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_authoritative_grant_is_used_instead_of_conflicting_client_claim(app, client, login, method):
    """SEC-01 AC1, AC5 — Server authority also wins when the client claims ineligibility."""
    login()
    fields = review_fields(client.get("/voter/elections/1")) if method == "POST" else {}
    response = client.open("/voter/elections/1", method=method, data={
        "rank_1": "1", "rank_2": "2", "rank_3": "3", "is_eligible": "false", "eligible": "false",
        "elector_reference": "DEMO-ELECTOR-002",
    } | fields, follow_redirects=True)
    assert response.status_code == 200
    if method == "POST":
        assert b"Rank every candidate exactly once" in response.data
        # SEC08 rejects extra fields; an ordinary full ranking still uses server authority.
        response = post_ballot(client, "/voter/elections/1", data={
            "rank_1": "1", "rank_2": "2", "rank_3": "3",
        }, follow_redirects=True)
        assert b"Vote recorded" in response.data
    else:
        assert b'name="rank_1"' in response.data
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        assert user.registry_link.elector_reference == "DEMO-ELECTOR-001"
