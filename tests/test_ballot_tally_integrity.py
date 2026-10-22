"""SEC08: no unverified stored ballot or aggregate may reach election results."""
import json

import pytest

from evp.extensions import db
from evp.models import AuditLog, BallotIntegrity, Candidate, Election, ElectionTieDraw, User, Vote
from evp.services import audit
from evp.services.ballot_verification import StoredBallotIntegrityError
from evp.services.voting import election_result
from tests.ballot_helpers import cast_vote

RESULTS = '/admin/elections/1/results'


@pytest.fixture
def accepted(app, login):
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.username == 'demo-voter1'))
        vote = cast_vote(voter, db.session.get(Election, 1), [1, 2, 3])
        vote_id = vote.id
    login('demo-admin', 'TEST-ONLY-long-admin-pass')
    return vote_id


def assert_blocked(response, status=409):
    assert response.status_code == status
    assert response.headers['Cache-Control'] == 'no-store'
    for text in (b'Total votes recorded', b'First-choice counts', b'Round 1',
                 b'Winner:', b'Provisional winner:', b'saved draw selects'):
        assert text not in response.data


def mutate(kind, vote_id):
    params = {'id': vote_id}
    if kind == 'valid_ranking_swap':
        db.session.execute(db.text('DELETE FROM vote_preference WHERE vote_id=:id'), params)
        for rank, candidate in enumerate([2, 1, 3], 1):
            db.session.execute(db.text('INSERT INTO vote_preference (vote_id,candidate_id,rank) '
                'VALUES (:id,:candidate,:rank)'), {**params, 'candidate': candidate, 'rank': rank})
        db.session.execute(db.text('UPDATE vote SET candidate_id=2 WHERE id=:id'), params)
    else:
        statement = {
            'first_choice': 'UPDATE vote SET candidate_id=2 WHERE id=:id',
            'voter': 'UPDATE vote SET user_id=999 WHERE id=:id',
            'evidence_voter': 'UPDATE ballot_integrity SET user_id=999 WHERE vote_id=:id',
            'evidence_election': 'UPDATE ballot_integrity SET election_id=999 WHERE vote_id=:id',
            'tag': "UPDATE ballot_integrity SET tag='bad' WHERE vote_id=:id",
            'payload': "UPDATE ballot_integrity SET payload='{}' WHERE vote_id=:id",
            'version': 'UPDATE ballot_integrity SET version=3 WHERE vote_id=:id',
            'key_id': "UPDATE ballot_integrity SET key_id='fake' WHERE vote_id=:id",
            'nonce': "UPDATE ballot_integrity SET nonce_digest='bad' WHERE vote_id=:id",
            'digest': "UPDATE ballot_integrity SET candidate_set_digest='bad' WHERE vote_id=:id",
            'timestamp': 'UPDATE ballot_integrity SET accepted_at=accepted_at+1 WHERE vote_id=:id',
            'rank': 'UPDATE vote_preference SET rank=9 WHERE vote_id=:id AND rank=3',
            'missing_preference': 'DELETE FROM vote_preference WHERE vote_id=:id AND rank=3',
            'missing_evidence': 'DELETE FROM ballot_integrity WHERE vote_id=:id',
            'missing_vote': 'DELETE FROM vote WHERE id=:id',
        }[kind]
        db.session.execute(db.text(statement), params)
    db.session.commit()


@pytest.mark.parametrize('status', ['open', 'closed'])
@pytest.mark.parametrize('kind', ['valid_ranking_swap', 'first_choice', 'voter', 'evidence_voter',
    'evidence_election', 'tag', 'payload', 'version', 'key_id', 'nonce', 'digest', 'timestamp',
    'rank', 'missing_preference', 'missing_evidence', 'missing_vote'])
def test_sql_tampering_blocks_all_results(app, client, accepted, kind, status):
    with app.app_context():
        db.session.get(Election, 1).status = status
        db.session.commit()
        mutate(kind, accepted)
    response = client.get(RESULTS)
    assert_blocked(response)
    assert b'ballot verification failed' in response.data
    with app.app_context():
        assert db.session.get(ElectionTieDraw, 1) is None
        [event] = db.session.scalars(db.select(AuditLog).where(AuditLog.action == 'integrity.tally_blocked')).all()
        assert event.actor_id is None and event.actor_username is None and event.source_ip is None
        assert event.target_type == 'election' and event.target_id == 1
        assert json.loads(event.details) == {'reason': 'verification_failed'}
        assert audit.verify_chain().ok


def test_valid_tally_uses_verified_first_choices_and_no_store(client, accepted):
    response = client.get(RESULTS)
    assert response.status_code == 200
    assert b'Total votes recorded: <strong>1</strong>' in response.data
    assert b'Alex Example' in response.data and b'Round 1' in response.data
    assert response.headers['Cache-Control'] == 'no-store'


def test_direct_service_cannot_bypass_or_reuse_cached_verification(app, accepted):
    with app.app_context():
        election = db.session.get(Election, 1)
        assert election_result(election)['winner'] == 1
        db.session.commit()
        # Load old relationship values into the identity map, then alter via SQL.
        vote = election.votes[0]
        assert vote.preferences[0].candidate_id == 1
        mutate('valid_ranking_swap', accepted)
        with pytest.raises(StoredBallotIntegrityError):
            election_result(election)
        db.session.rollback()


def test_added_unsigned_ballot_blocks_entire_tally(app, client, accepted):
    with app.app_context():
        other = db.session.scalar(db.select(User).where(User.username == 'demo-voter2'))
        db.session.add(Vote(user_id=other.id, election_id=1, candidate_id=2))
        db.session.commit()
    assert_blocked(client.get(RESULTS))


def test_moved_vote_blocks_original_and_destination_elections(app, client, accepted):
    with app.app_context():
        other = Election(title='Destination', created_by=1, status='open')
        db.session.add(other)
        db.session.commit()
        other_id = other.id
        db.session.execute(db.text('UPDATE vote SET election_id=:destination WHERE id=:id'),
                           {'destination': other_id, 'id': accepted})
        db.session.commit()
    assert_blocked(client.get(RESULTS))
    assert_blocked(client.get(f'/admin/elections/{other_id}/results'))


def test_candidate_membership_change_blocks_tally(app, client, accepted):
    with app.app_context():
        db.session.add(Candidate(name='Injected candidate', election_id=1))
        db.session.commit()
    assert_blocked(client.get(RESULTS))


def test_evidence_copy_cannot_authenticate_another_ballot(app, client, accepted, grant_eligibility):
    with app.app_context():
        voter = db.session.scalar(db.select(User).where(User.username == 'demo-voter2'))
        grant_eligibility(voter.username)
        other = cast_vote(voter, db.session.get(Election, 1), [2, 1, 3])
        source = db.session.get(BallotIntegrity, accepted)
        destination = db.session.get(BallotIntegrity, other.id)
        destination.payload, destination.tag = source.payload, source.tag
        db.session.commit()
    assert_blocked(client.get(RESULTS))


def test_missing_key_is_operational_failure_and_rotation_retains_verification(app, client, accepted):
    app.config['BALLOT_INTEGRITY_KEY'] = None
    assert_blocked(client.get(RESULTS), 503)
    app.config.update(BALLOT_INTEGRITY_KEY='22' * 32, BALLOT_INTEGRITY_KEY_ID='v2',
                      BALLOT_INTEGRITY_VERIFICATION_KEYS={'v1': '11' * 32})
    assert client.get(RESULTS).status_code == 200
    app.config['BALLOT_INTEGRITY_VERIFICATION_KEYS'] = None
    assert_blocked(client.get(RESULTS))


def test_failure_event_write_failure_never_publishes_results(app, client, accepted, monkeypatch):
    with app.app_context():
        mutate('tag', accepted)
    def broken_event(*args, **kwargs):
        raise audit.AuditLogError('should not appear in response')
    monkeypatch.setattr(audit, 'record', broken_event)
    response = client.get(RESULTS)
    assert_blocked(response, 503)
    assert b'should not appear' not in response.data


def test_tamper_blocks_draw_even_when_clean_ballots_would_require_one(app, client, login, grant_eligibility):
    with app.app_context():
        election = db.session.get(Election, 1)
        for index, ranking in enumerate([[1, 2, 3], [2, 3, 1], [3, 1, 2]]):
            voter = User(username=f'closed-tie-{index}', role='voter', password_hash='unused')
            db.session.add(voter)
            db.session.flush()
            grant_eligibility(voter.username, election.id)
            vote = cast_vote(voter, election, ranking)
        election.status = 'closed'
        db.session.commit()
        mutate('tag', vote.id)
    login('demo-admin', 'TEST-ONLY-long-admin-pass')
    assert_blocked(client.get(RESULTS))
    with app.app_context():
        assert db.session.get(ElectionTieDraw, 1) is None


def test_operational_failure_response_does_not_query_database_again(app, client, accepted, monkeypatch):
    from sqlalchemy.exc import SQLAlchemyError

    def failing_tally(election):
        def unavailable(*args, **kwargs):
            raise AssertionError('Error response must not reread expired ORM state')
        monkeypatch.setattr(db.session, 'execute', unavailable)
        raise SQLAlchemyError('sensitive driver error')

    monkeypatch.setattr('evp.admin.routes.election_result', failing_tally)
    response = client.get(RESULTS)
    assert_blocked(response, 503)
    assert b'sensitive driver error' not in response.data
