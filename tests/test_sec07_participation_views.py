from tests.ballot_helpers import ballot_post
"""SEC07 participation-driven UI and authority boundaries without ballot joins."""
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


def test_ballots_cannot_reconstruct_missing_participation(app):
    with app.app_context():
        voter, election = account(), db.session.get(Election, 1)
        voter_id = voter.id
        cast_vote(voter, election, [candidate.id for candidate in election.candidates])
        db.session.execute(db.delete(VoterParticipation))
        db.session.commit()
        with statements() as queries:
            assert has_participated(voter_id, 1) is False
        assert len(queries) == 1
        assert not any('FROM vote ' in query for query in queries)
        assert participated_election_ids(voter_id) == set()
        from evp.services.ballot_verification import StoredBallotIntegrityError, load_verified_election_ballots
        with pytest.raises(StoredBallotIntegrityError):
            load_verified_election_ballots(1)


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


def test_dashboard_projection_uses_only_identity_side_state(app):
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
        # Only identity-side participation determines dashboard status.
        assert participated_election_ids(voter_id) == {1, other_id}
        db.session.execute(db.delete(VoterParticipation).where(
            VoterParticipation.election_id == 1))
        db.session.commit()
        # The anonymous ballot cannot restore an identity association.
        assert participated_election_ids(voter_id) == {other_id}


def test_current_ui_keeps_confirmation_and_rejects_duplicates(app, client, login):
    with app.app_context():
        voter, election = account(), db.session.get(Election, 1)
        cast_vote(voter, election, [candidate.id for candidate in election.candidates])
    login()
    assert b'You have voted.' in client.get('/voter/').data
    page = client.get(URL)
    assert page.status_code == 200 and b'already voted' in page.data
    assert b'name="rank_' not in page.data
    confirmation = client.get(URL + '/confirmation')
    assert confirmation.status_code == 200 and b'Vote recorded' in confirmation.data
    assert b'Alex Example' not in confirmation.data
    assert b'name="rank_' not in confirmation.data
    assert ballot_post(client, URL, data={'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}).status_code == 409
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 1
        assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation)) == 1


def test_participation_state_drives_ui_without_a_voter_ballot_lookup(app, client, login):
    # Exercise the future boundary: participation alone answers "has voted";
    # election-wide verification still runs independently for the confirmation.
    with app.app_context():
        db.session.add(VoterParticipation(user_id=account().id, election_id=1))
        db.session.commit()
    login()
    assert b'You have voted.' in client.get('/voter/').data
    assert b'name="rank_' not in client.get(URL).data
    assert client.get(URL + '/confirmation').status_code == 409
    assert ballot_post(client, URL, data={}).status_code == 409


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
    assert ballot_post(client, URL, data={}).status_code == 403
