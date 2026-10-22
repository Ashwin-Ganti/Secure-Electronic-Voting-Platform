"""SEC07 participation-driven UI, legacy compatibility and authority boundaries."""
from contextlib import contextmanager

import pytest
from sqlalchemy import event

from evp.extensions import db
from evp.models import Election, User, Vote, VoterParticipation
from evp.services.participation import has_participated, participated_election_ids
from tests.ballot_helpers import cast_vote

URL = '/voter/elections/1'


def account(username='demo-voter1'):
    return db.session.scalar(db.select(User).where(User.username == username))


@contextmanager
def statements():
    recorded = []

    def capture(connection, cursor, statement, parameters, context, executemany):
        recorded.append(statement)

    event.listen(db.engine, 'before_cursor_execute', capture)
    try:
        yield recorded
    finally:
        event.remove(db.engine, 'before_cursor_execute', capture)


def test_current_participation_check_does_not_read_ballot(app):
    with app.app_context():
        voter_id = account().id
        db.session.add(VoterParticipation(user_id=voter_id, election_id=1))
        db.session.commit()
        with statements() as queries:
            assert has_participated(voter_id, 1) is True
        assert len(queries) == 1
        assert 'voter_participation' in queries[0]
        assert 'FROM vote ' not in queries[0] and 'FROM vote\n' not in queries[0]


def test_legacy_participation_reads_existence_without_loading_choices(app):
    with app.app_context():
        voter = account()
        voter_id = voter.id
        election = db.session.get(Election, 1)
        cast_vote(voter, election, [candidate.id for candidate in election.candidates])
        db.session.execute(db.delete(VoterParticipation))
        db.session.commit()
        db.session.remove()
        with statements() as queries:
            assert has_participated(voter_id, 1) is True
        assert len(queries) == 2
        assert 'EXISTS' in queries[1]
        assert 'candidate_id' not in queries[1] and 'created_at' not in queries[1]
        assert not any(isinstance(row, Vote) for row in db.session.identity_map.values())
        assert participated_election_ids(voter_id) == {1}


def test_participation_is_scoped_to_voter_and_election(app):
    with app.app_context():
        voter_id, other_id = account().id, account('demo-voter2').id
        other = Election(title='Another election', creator=account('demo-admin'))
        db.session.add(other)
        db.session.flush()
        other_election_id = other.id
        db.session.add(VoterParticipation(user_id=voter_id, election_id=1))
        db.session.commit()
        assert has_participated(other_id, 1) is False
        assert has_participated(voter_id, other_election_id) is False
        assert participated_election_ids(other_id) == set()
        assert participated_election_ids(voter_id) == {1}


def test_dashboard_projection_combines_old_and_new_history_without_duplicates(app):
    with app.app_context():
        voter, election = account(), db.session.get(Election, 1)
        voter_id = voter.id
        cast_vote(voter, election, [candidate.id for candidate in election.candidates])
        other = Election(title='Participation-only election', creator=account('demo-admin'))
        db.session.add(other)
        db.session.flush()
        other_id = other.id
        db.session.add(VoterParticipation(user_id=voter_id, election_id=other_id))
        db.session.commit()
        # Election 1 is present in both stores; the other is participation only.
        assert participated_election_ids(voter_id) == {1, other_id}
        db.session.execute(db.delete(VoterParticipation).where(
            VoterParticipation.election_id == 1))
        db.session.commit()
        # A mixed pre/post-checkpoint history gives the same election projection.
        assert participated_election_ids(voter_id) == {1, other_id}


@pytest.mark.parametrize('historical', [False, True])
def test_current_and_legacy_ui_keep_confirmation_and_reject_duplicates(app, client, login, historical):
    with app.app_context():
        voter, election = account(), db.session.get(Election, 1)
        cast_vote(voter, election, [candidate.id for candidate in election.candidates])
        if historical:
            db.session.execute(db.delete(VoterParticipation))
            db.session.commit()
    login()
    assert b'You have voted.' in client.get('/voter/').data
    page = client.get(URL)
    assert page.status_code == 200 and b'already voted' in page.data
    assert b'name="rank_' not in page.data
    confirmation = client.get(URL + '/confirmation')
    assert confirmation.status_code == 200 and b'Vote recorded' in confirmation.data
    assert b'Alex Example' not in confirmation.data
    assert b'name="rank_' not in confirmation.data
    assert client.post(URL, data={'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}).status_code == 409
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 1
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == (
            0 if historical else 1)  # Reading old state never backfills it silently.


def test_participation_state_drives_ui_without_a_voter_ballot_lookup(app, client, login):
    # Exercise the future boundary: participation alone answers "has voted";
    # election-wide verification still runs independently for the confirmation.
    with app.app_context():
        db.session.add(VoterParticipation(user_id=account().id, election_id=1))
        db.session.commit()
    login()
    assert b'You have voted.' in client.get('/voter/').data
    assert b'name="rank_' not in client.get(URL).data
    assert client.get(URL + '/confirmation').status_code == 200
    assert client.post(URL, data={}).status_code == 409


def test_other_voter_cannot_read_confirmation_from_someone_elses_participation(app, client, login):
    with app.app_context():
        db.session.add(VoterParticipation(user_id=account().id, election_id=1))
        db.session.commit()
    login('demo-voter2', 'TEST-ONLY-long-voter2-pass')
    assert b'You have voted.' not in client.get('/voter/').data
    assert client.get(URL + '/confirmation').status_code == 404


def test_participation_does_not_override_current_eligibility(app, client, login):
    with app.app_context():
        db.session.add(VoterParticipation(user_id=account('demo-voter2').id, election_id=1))
        db.session.commit()
    login('demo-voter2', 'TEST-ONLY-long-voter2-pass')
    assert client.get(URL).status_code == 403
    assert client.post(URL, data={}).status_code == 403
