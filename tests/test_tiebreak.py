"""Second-preference elimination tiebreaking and persistent closed-election draws."""
import re

import pytest

from evp.extensions import db
from evp.models import Election, ElectionTieDraw, User
from evp.services.voting import count_preferences, election_result
from tests.ballot_helpers import cast_vote


SCREENSHOT_BALLOTS = [
    [1, 2, 3, 4],
    [2, 3, 1, 4],
    [2, 3, 4, 1],
    [2, 4, 3, 1],
    [3, 4, 2, 1],
    [4, 3, 2, 1],
]


@pytest.mark.parametrize("ballots", [SCREENSHOT_BALLOTS, SCREENSHOT_BALLOTS[:2] + SCREENSHOT_BALLOTS[3:]])
def test_screenshot_distribution_proceeds_to_round_two(ballots):
    result = count_preferences([1, 2, 3, 4], ballots)
    assert result["winner"] == 2
    assert len(result["rounds"]) == 2
    first = result["rounds"][0]
    assert first["counts"][1] == first["counts"][3] == first["counts"][4] == 1
    assert first["eliminated"] == 1
    assert first["tie_break"]["method"] == "second_preferences"
    assert first["tie_break"]["second_preferences"][1] == 0
    assert result["rounds"][1]["counts"][2] * 2 > len(ballots)


def test_draw_only_applies_to_remaining_second_preference_tie():
    ballots = [[1, 2, 3]] * 2 + [[2, 3, 1], [3, 2, 1]]
    result = count_preferences([1, 2, 3], ballots, draw_order=[2, 1, 3])
    first = result["rounds"][0]
    assert first["tie_break"]["second_preferences"] == {2: 3, 3: 1}
    assert first["eliminated"] == 3
    assert first["tie_break"]["method"] == "second_preferences"


def test_saved_draw_resolves_tie_and_is_independent_of_candidate_display_order():
    ballots = [[1, 2, 3], [2, 3, 1], [3, 1, 2]]
    assert count_preferences([1, 2, 3], ballots)["tied"] == [1, 2, 3]
    result = count_preferences([1, 2, 3], ballots, draw_order=[3, 2, 1])
    assert result["winner"] == 1
    assert result["rounds"][0]["eliminated"] == 3
    assert result["rounds"][0]["tie_break"]["method"] == "saved_draw"
    assert count_preferences([3, 1, 2], ballots, draw_order=[3, 2, 1])["winner"] == 1


@pytest.mark.parametrize("order", [[1], [1, 1, 3], [1, 2, 9]])
def test_invalid_saved_draw_rejected(order):
    with pytest.raises(ValueError, match="Saved tie draw"):
        count_preferences([1, 2, 3], [[1, 2, 3]], draw_order=order)


def seed_symmetric_ballots(app, grant_eligibility):
    with app.app_context():
        election = db.session.get(Election, 1)
        for index, ranking in enumerate([[1, 2, 3], [2, 3, 1], [3, 1, 2]]):
            voter = User(username=f"tie-voter-{index}", role="voter", password_hash="unused")
            db.session.add(voter)
            db.session.flush()
            grant_eligibility(voter.username, election.id)
            cast_vote(voter, election, ranking)


def test_closed_results_save_draw_and_reuse_after_session_reload(app, client, login, monkeypatch, change_status, grant_eligibility):
    seed_symmetric_ballots(app, grant_eligibility)
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    provisional = client.get("/admin/elections/1/results")
    assert b"Second-preference totals are also tied" in provisional.data
    with app.app_context():
        assert db.session.get(ElectionTieDraw, 1) is None
    change_status(1, "closed")  # SEC13: requested by one admin, approved by another
    response = client.get("/admin/elections/1/results")
    assert response.status_code == 200
    assert b"Round 2" in response.data
    assert b"saved draw selects" in response.data
    winner = re.search(rb"Winner:\s*<strong>(.*?)</strong>", response.data).group(1)
    with app.app_context():
        db.session.remove()
        saved = db.session.get(ElectionTieDraw, 1)
        assert sorted(saved.candidate_order) == [1, 2, 3]
        order = list(saved.candidate_order)

    def fail_if_redrawn(*args):
        raise AssertionError("An existing draw must never be repeated")

    monkeypatch.setattr("evp.services.voting.SystemRandom.shuffle", fail_if_redrawn)
    for _ in range(2):
        response = client.get("/admin/elections/1/results")
        assert re.search(rb"Winner:\s*<strong>(.*?)</strong>", response.data).group(1) == winner
    with app.app_context():
        assert db.session.get(ElectionTieDraw, 1).candidate_order == order
        assert election_result(db.session.get(Election, 1))["winner"] is not None


def test_second_preferences_render_without_creating_draw(app, client, login, grant_eligibility):
    with app.app_context():
        election = db.session.get(Election, 1)
        for index, ranking in enumerate([[1, 2, 3]] * 2 + [[2, 3, 1], [3, 2, 1]]):
            voter = User(username=f"second-voter-{index}", role="voter", password_hash="unused")
            db.session.add(voter)
            db.session.flush()
            grant_eligibility(voter.username, election.id)
            cast_vote(voter, election, ranking)
        election.status = "closed"
        db.session.commit()
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    response = client.get("/admin/elections/1/results")
    assert b"fewest second preferences is eliminated" in response.data
    assert b"Round 2" in response.data
    assert b"saved draw selects" not in response.data
    with app.app_context():
        assert db.session.get(ElectionTieDraw, 1) is None


def test_additive_initialization_creates_draw_table_without_reset(app, grant_eligibility):
    seed_symmetric_ballots(app, grant_eligibility)
    with app.app_context():
        ElectionTieDraw.__table__.drop(db.engine)
    assert app.test_cli_runner().invoke(args=["init-db"]).exit_code == 0
    with app.app_context():
        election = db.session.get(Election, 1)
        assert len(election.votes) == 3
        assert db.session.get(ElectionTieDraw, 1) is None
        election.status = "closed"
        result = election_result(election)
        db.session.commit()
        assert result["winner"] is not None
        assert db.session.get(ElectionTieDraw, 1) is not None
