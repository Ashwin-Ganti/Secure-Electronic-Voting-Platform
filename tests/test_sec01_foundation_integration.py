from tests.ballot_helpers import post_ballot
"""SEC-01 integration with preferential ballots, MFA, SEC13 and SEC17."""

from evp.extensions import db
from evp.models import Election, User, Ballot, BallotPreference, VoterParticipation
from evp.services import audit


ADMIN = ("demo-admin", "TEST-ONLY-long-admin-pass")
PASSWORD = "TEST-ONLY-integrated-voter-pass"
RANKING = {"rank_1": "3", "rank_2": "1", "rank_3": "2"}


def test_verified_registration_approval_ranked_vote_and_controlled_publication(
    app, client, login, submit_registration, form_post, change_status,
):
    """Both branches' access checks must survive the complete user workflow."""
    response = submit_registration(data={
        "username": "Amelia Patel", "password": PASSWORD,
        "confirm_password": PASSWORD,
    })
    assert response.status_code == 302
    # The shared helper completes real MFA; the account still needs SEC-01 approval.
    assert login("Amelia Patel", PASSWORD).request.path == "/voter/"
    assert client.get("/voter/elections/1").status_code == 403
    assert post_ballot(client, "/voter/elections/1", data=RANKING).status_code == 403
    with app.app_context():
        user_id = db.session.scalar(db.select(User.id).where(User.username == "Amelia Patel"))

    login(*ADMIN)
    response = form_post(
        f"/admin/voters/{user_id}",
        action=f"/admin/voters/{user_id}/eligibility",
        data={"election_id": "1", "action": "approve"}, follow_redirects=True,
    )
    assert b"Eligibility approved." in response.data
    login("Amelia Patel", PASSWORD)
    response = post_ballot(client, "/voter/elections/1", data=RANKING, follow_redirects=True)
    assert response.request.path == "/voter/elections/1/confirmation"
    with app.app_context():
        ballot = db.session.scalar(db.select(Ballot))
        assert db.session.get(VoterParticipation, (user_id, 1)) is not None
        assert not hasattr(ballot, "user_id")
        assert ballot.candidate_id == 2
        assert [p.candidate_id for p in ballot.preferences] == [2, 3, 1]
        assert db.session.scalar(db.select(db.func.count()).select_from(BallotPreference)) == 3

    # Closing requires SEC13; closure alone must not publish SEC17 results.
    change_status(1, "closed")
    results = client.get("/admin/elections/1/results")
    assert b"Blair Example" in results.data and b"Publish Results" in results.data
    login("Amelia Patel", PASSWORD)
    response = client.get("/voter/elections/1/results")
    assert response.headers["Location"] == "/voter/"
    assert client.post("/admin/elections/1/release").status_code == 403

    login(*ADMIN)
    response = client.post("/admin/elections/1/release", follow_redirects=True)
    assert b"successfully released" in response.data
    login("Amelia Patel", PASSWORD)
    assert b"Official Election Results" in client.get("/voter/elections/1/results").data

    # An approved reopening revokes publication without deleting ballots.
    change_status(1, "open")
    with app.app_context():
        assert db.session.get(Election, 1).results_released is False
        assert db.session.scalar(db.select(db.func.count(Ballot.id))) == 1
        assert audit.verify_chain().ok
    login("Amelia Patel", PASSWORD)
    assert client.get("/voter/elections/1/results").headers["Location"] == "/voter/"


def test_revocation_after_ranked_ballot_display_blocks_submission(
    app, client, login, form_post,
):
    """A ballot opened before admin revocation cannot be submitted afterward."""
    login()
    assert b'name="rank_1"' in client.get("/voter/elections/1").data
    with app.app_context():
        user_id = db.session.scalar(db.select(User.id).where(User.username == "demo-voter1"))
    # A separate administrator session preserves the voter's already-open session.
    admin_client = app.test_client()
    from tests.conftest import complete_mfa
    admin_client.post("/login", data={"username": ADMIN[0], "password": ADMIN[1]})
    complete_mfa(app, admin_client, ADMIN[0])
    import re
    page = admin_client.get(f"/admin/voters/{user_id}")
    token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
    response = admin_client.post(f"/admin/voters/{user_id}/eligibility", data={
        "csrf_token": token, "election_id": "1", "action": "revoke",
    }, follow_redirects=True)
    assert b"Eligibility revoked." in response.data
    response = post_ballot(client, "/voter/elections/1", data=RANKING)
    assert response.status_code == 403 and b'name="rank_1"' not in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Ballot.id))) == 0
        assert db.session.scalar(db.select(db.func.count()).select_from(BallotPreference)) == 0
