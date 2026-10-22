from tests.ballot_helpers import post_ballot
"""Full preferential requirements: validation, transfers, ties and compatibility."""
import re
import sqlite3

import pytest
from werkzeug.datastructures import MultiDict

from evp import create_app
from evp.extensions import db
from evp.models import Candidate, Election, User, Vote, VotePreference
from evp.services.voting import count_preferences, election_result
from tests.ballot_helpers import cast_vote


@pytest.mark.parametrize("form", [
    {}, {"rank_1": "1", "rank_2": "2"},
    {"rank_1": "1", "rank_2": "1", "rank_3": "3"},
    {"rank_1": "1", "rank_2": "2", "rank_3": "4"},
    {"rank_1": "0", "rank_2": "2", "rank_3": "3"},
    {"rank_1": "-1", "rank_2": "2", "rank_3": "3"},
    {"rank_1": "1.5", "rank_2": "2", "rank_3": "3"},
    {"rank_1": "abc", "rank_2": "2", "rank_3": "3"},
    {"rank_1": "", "rank_2": "2", "rank_3": "3"},
    {"rank_1": "1", "rank_2": "2", "rank_3": "3", "rank_999": "4"},
    MultiDict([("rank_1", "1"), ("rank_1", "2"), ("rank_2", "2"), ("rank_3", "3")]),
])
def test_invalid_form_saves_nothing(app, client, login, form):
    login()
    response = post_ballot(client, "/voter/elections/1", data=form)
    assert response.status_code == 200
    assert b"confirmation" not in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 0
        assert db.session.scalar(db.select(db.func.count(VotePreference.vote_id))) == 0


def test_ranking_persists_in_preference_order(app, client, login):
    login()
    response = post_ballot(client, "/voter/elections/1", data={"rank_1": "3", "rank_2": "1", "rank_3": "2"})
    assert response.status_code == 302
    with app.app_context():
        db.session.remove()
        vote = db.session.scalar(db.select(Vote))
        assert vote.candidate_id == 2
        assert [(p.candidate_id, p.rank) for p in vote.preferences] == [(2, 1), (3, 2), (1, 3)]
        assert election_result(vote.election)["winner"] == 2


@pytest.mark.parametrize("ranking", [[1], [1, 1, 3], [1, 2, 999], [], 1, [True, 2, 3]])
def test_service_rejects_invalid_ranking(app, ranking):
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.role == "voter"))
        with pytest.raises(ValueError, match="Rank every candidate"):
            cast_vote(voter, db.session.get(Election, 1), ranking)
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 0


def test_service_role_status_and_empty_election(app, grant_eligibility):
    with app.app_context():
        admin = db.session.scalar(db.select(User).where(User.role == "admin"))
        voter = db.session.scalar(db.select(User).where(User.role == "voter"))
        election = db.session.get(Election, 1)
        with pytest.raises(ValueError, match="Only voters"):
            cast_vote(admin, election, [1, 2, 3])
        election.status = "closed"
        with pytest.raises(ValueError, match="not open"):
            cast_vote(voter, election, [1, 2, 3])
        empty = Election(title="Empty", creator=admin, status="open")
        db.session.add(empty)
        db.session.flush()
        grant_eligibility(voter.username, empty.id)
        with pytest.raises(ValueError, match="Rank every candidate"):
            cast_vote(voter, empty, [])


def test_first_round_majority():
    result = count_preferences([1, 2, 3], [[1, 2, 3], [1, 3, 2], [2, 3, 1]])
    assert result["winner"] == 1
    assert len(result["rounds"]) == 1
    assert result["rounds"][0]["counts"] == {1: 2, 2: 1, 3: 0}


def test_transfers_can_change_first_choice_leader():
    ballots = [[1, 2, 3]] * 4 + [[2, 1, 3]] * 3 + [[3, 2, 1]] * 2
    result = count_preferences([1, 2, 3], ballots)
    assert result["winner"] == 2
    assert result["rounds"] == [
        {"counts": {1: 4, 2: 3, 3: 2}, "eliminated": 3},
        {"counts": {1: 4, 2: 5}, "eliminated": None},
    ]


def test_multiple_transfers():
    ballots = ([[1, 2, 3, 4]] * 5 + [[2, 1, 3, 4]] * 4
               + [[3, 2, 1, 4]] * 3 + [[4, 3, 2, 1]] * 2)
    result = count_preferences([1, 2, 3, 4], ballots)
    assert result["winner"] == 1
    assert [r["eliminated"] for r in result["rounds"]] == [4, 2, None]
    assert all(sum(r["counts"].values()) == 14 for r in result["rounds"])


@pytest.mark.parametrize("candidates,ballots,tied", [
    ([1, 2], [[1, 2], [2, 1]], [1, 2]),
    ([1, 2, 3], [[1, 2, 3], [2, 3, 1], [3, 1, 2]], [1, 2, 3]),
    ([1, 2, 3, 4], [[1, 3, 2, 4]] * 2 + [[2, 4, 1, 3]] * 2, [3, 4]),
])
def test_elimination_ties_are_unresolved(candidates, ballots, tied):
    result = count_preferences(candidates, ballots)
    assert result["winner"] is None
    assert result["tied"] == tied
    assert result["rounds"][-1]["eliminated"] is None


def test_no_votes_and_one_candidate():
    assert count_preferences([1], [])["winner"] is None
    assert count_preferences([], [])["rounds"] == []
    assert count_preferences([1], [[1]])["winner"] == 1
    with pytest.raises(ValueError):
        count_preferences([1, 2], [[1]])


def test_candidates_frozen_after_first_ballot(app, client, login, change_status):
    login()
    post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"})
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    for status in ("open", "closed", "draft"):
        change_status(1, status)  # SEC13: requested by one admin, approved by another
        response = client.post("/admin/elections/1/candidates/new", data={"name": "Late"}, follow_redirects=True)
        assert b"Candidates cannot be added" in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Candidate.id))) == 3


def test_legacy_election_preserved_but_not_mixed(app, client, login, grant_eligibility):
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        db.session.add(Vote(election_id=1, candidate_id=1))
        db.session.commit()
    grant_eligibility("demo-voter2")
    login("demo-voter2", "TEST-ONLY-long-voter2-pass")
    assert b"legacy single-choice" in client.get("/voter/elections/1").data
    response = post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"})
    assert b"legacy single-choice" in response.data
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    response = client.get("/admin/elections/1/results")
    assert response.status_code == 409
    assert b"ballot verification failed" in response.data
    assert b"Total votes recorded" not in response.data
    assert b"Provisional winner" not in response.data
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1


def test_results_render_transfers_and_final_winner(app, client, login, change_status, grant_eligibility):
    with app.app_context():
        election = db.session.get(Election, 1)
        for index, ranking in enumerate([[1, 2, 3]] * 4 + [[2, 1, 3]] * 3 + [[3, 2, 1]] * 2):
            voter = User(username=f"count-voter-{index}", role="voter", password_hash="unused")
            db.session.add(voter)
            db.session.flush()
            grant_eligibility(voter.username, election.id)
            cast_vote(voter, election, ranking)
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    response = client.get("/admin/elections/1/results")
    assert b"Round 2" in response.data
    assert b"Eliminated: Casey Example" in response.data
    assert re.search(rb"Provisional winner:\s*<strong>Blair Example", response.data)
    change_status(1, "closed")  # SEC13: requested by one admin, approved by another
    assert re.search(rb"Winner:\s*<strong>Blair Example", client.get("/admin/elections/1/results").data)


def test_additive_initialization_preserves_old_schema(tmp_path):
    path = tmp_path / "legacy.sqlite"
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE vote (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, "
                           "election_id INTEGER NOT NULL, candidate_id INTEGER NOT NULL, created_at DATETIME NOT NULL)")
        connection.execute("INSERT INTO vote VALUES (1, 1, 1, 1, '2026-01-01 00:00:00')")
    app = create_app({"TESTING": True, "SECRET_KEY": "test-only-secret",
                      "SQLALCHEMY_DATABASE_URI": f"sqlite:///{path}",
                      "SQLALCHEMY_BINDS": {"registry": f"sqlite:///{tmp_path / 'registry.sqlite'}"}})
    result = app.test_cli_runner().invoke(args=["init-db"])
    assert result.exit_code != 0
    assert "explicit verified storage upgrade" in result.output
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT * FROM vote").fetchall() == [
            (1, 1, 1, 1, '2026-01-01 00:00:00')]
    with app.app_context():
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()


def test_failed_ballot_write_rolls_back_all_rows(app, monkeypatch):
    from sqlalchemy.exc import SQLAlchemyError

    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.role == "voter"))
        election = db.session.get(Election, 1)

        def fail_after_flush():
            db.session.flush()
            raise SQLAlchemyError("simulated write failure")

        monkeypatch.setattr(db.session, "commit", fail_after_flush)
        with pytest.raises(SQLAlchemyError):
            cast_vote(voter, election, [1, 2, 3])
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 0
        assert db.session.scalar(db.select(db.func.count(VotePreference.vote_id))) == 0


@pytest.mark.parametrize("damage", ["missing", "wrong_first", "foreign"])
def test_invalid_stored_preferences_stop_counting(app, client, login, damage):
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.role == "voter"))
        vote = cast_vote(voter, db.session.get(Election, 1), [1, 2, 3])
        if damage == "missing":
            db.session.delete(vote.preferences[-1])
        elif damage == "wrong_first":
            vote.candidate_id = 2
        else:
            admin = db.session.scalar(db.select(User).where(User.role == "admin"))
            other = Election(title="Other", creator=admin)
            candidate = Candidate(name="Foreign candidate", election=other)
            db.session.add(candidate)
            db.session.flush()
            vote.preferences[-1].candidate_id = candidate.id
        db.session.commit()
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    response = client.get("/admin/elections/1/results")
    assert response.status_code == 409
    assert b"ballot verification failed" in response.data
    assert b"Provisional winner:" not in response.data


def test_tie_results_and_preserved_invalid_input(app, client, login, grant_eligibility):
    login()
    response = post_ballot(client, "/voter/elections/1", data={"rank_1": "3", "rank_2": "3", "rank_3": "1"})
    assert b'value="3" selected' in response.data
    post_ballot(client, "/voter/elections/1", data={"rank_1": "1", "rank_2": "2", "rank_3": "3"})
    grant_eligibility("demo-voter2")
    login("demo-voter2", "TEST-ONLY-long-voter2-pass")
    post_ballot(client, "/voter/elections/1", data={"rank_1": "2", "rank_2": "1", "rank_3": "3"})
    login("demo-admin", "TEST-ONLY-long-admin-pass")
    response = client.get("/admin/elections/1/results")
    assert b"Round 2" in response.data
    assert b"Unresolved tie for elimination" in response.data
    assert b"No winner declared" in response.data
    assert b"Provisional winner:" not in response.data


def test_partial_submission_preserves_entered_rank(client, login):
    login()
    response = post_ballot(client, "/voter/elections/1", data={"rank_1": "3"})
    assert b"Rank every candidate exactly once" in response.data
    assert b'value="3" selected' in response.data


@pytest.mark.parametrize("candidate_count", [1, 2, 4, 7])
def test_dynamic_candidate_count_full_workflow(app, client, login, change_status, candidate_count, grant_eligibility):
    """Exercise real admin/voter routes with IDs beyond the three demo candidates."""
    from html.parser import HTMLParser

    class RankFields(HTMLParser):
        def __init__(self):
            super().__init__()
            self.fields = {}
            self.current = None

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "select":
                self.current = attrs["name"]
                self.fields[self.current] = []
            elif tag == "option" and self.current is not None:
                self.fields[self.current].append(attrs["value"])

        def handle_endtag(self, tag):
            if tag == "select":
                self.current = None

    login("demo-admin", "TEST-ONLY-long-admin-pass")
    title = f"Dynamic {candidate_count} candidates"
    client.post("/admin/elections/new", data={"title": title})
    with app.app_context():
        election_id = db.session.scalar(db.select(Election.id).where(Election.title == title))
    base = f"/admin/elections/{election_id}"
    for index in range(candidate_count):
        response = client.post(base + "/candidates/new", data={"name": f"Option {index}"})
        assert response.status_code == 302
    change_status(election_id, "open")  # SEC13: requested by one admin, approved by another
    empty_results = client.get(base + "/results")
    assert b"No ballots recorded. No winner declared." in empty_results.data
    with app.app_context():
        candidates = db.session.get(Election, election_id).candidates
        candidate_ids = [candidate.id for candidate in candidates]
        winner_name = candidates[-1].name
    assert len(candidate_ids) == candidate_count
    assert min(candidate_ids) > 3

    grant_eligibility("demo-voter1", election_id)
    login()
    voter_url = f"/voter/elections/{election_id}"
    response = client.get(voter_url)
    parser = RankFields()
    parser.feed(response.data.decode())
    assert parser.fields == {
        f"rank_{candidate_id}": [""] + [str(rank) for rank in range(1, candidate_count + 1)]
        for candidate_id in candidate_ids
    }
    if candidate_count == 1:
        assert b"there is one candidate" in response.data
    # Reverse the display order to prove ranks, rather than IDs/order, choose the winner.
    ranking = candidate_ids[::-1]
    form = {f"rank_{candidate_id}": str(rank) for rank, candidate_id in enumerate(ranking, 1)}
    invalid = dict(form)
    invalid[f"rank_{ranking[0]}"] = str(candidate_count + 1)
    assert post_ballot(client, voter_url, data=invalid).status_code == 200
    with app.app_context():
        assert db.session.scalar(db.select(Vote).where(Vote.election_id == election_id)) is None
    response = post_ballot(client, voter_url, data=form, follow_redirects=True)
    assert response.request.path == voter_url + "/confirmation"
    with app.app_context():
        db.session.remove()
        election = db.session.get(Election, election_id)
        [ballot] = election.votes
        assert [preference.candidate_id for preference in ballot.preferences] == ranking
        assert [preference.rank for preference in ballot.preferences] == list(range(1, candidate_count + 1))
        assert election_result(election)["winner"] == ranking[0]

    login("demo-admin", "TEST-ONLY-long-admin-pass")
    change_status(election_id, "closed")  # SEC13: requested by one admin, approved by another
    results = client.get(base + "/results")
    assert re.search(rb"Winner:\s*<strong>" + re.escape(winner_name.encode()) + rb"</strong>", results.data)
    assert b"Total votes recorded: <strong>1</strong>" in results.data


@pytest.mark.parametrize("candidate_count", [2, 5, 8])
def test_dynamic_count_with_nonconsecutive_ids(candidate_count):
    candidates = [10 + index * 11 for index in range(candidate_count)]
    ranking = candidates[::-1]
    # Two opposing ballots tie; a third gives the last displayed candidate a majority.
    result = count_preferences(candidates, [ranking, candidates, ranking])
    assert result["winner"] == ranking[0]
    assert result["rounds"][0]["counts"][ranking[0]] == 2
    assert len(result["rounds"][0]["counts"]) == candidate_count
