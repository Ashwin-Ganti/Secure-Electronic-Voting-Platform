"""SEC-02 concurrency and bypass evidence, using isolated file-based SQLite.

Race coordination holds each worker at its first acceptance UPDATE until every
worker holds a distinct DBAPI connection. This barrier is before SQLite's write
lock: never wait for a second writer after the first has acquired that lock.
Each service worker has its own Flask context/scoped session; HTTP workers use
separate clients/requests. No application acceptance function is replaced, and
no sleeps or shared SQLite connection are used. Timeouts only bound test hangs.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Barrier, Lock, get_ident

import pytest
from sqlalchemy import event
from sqlalchemy.exc import IntegrityError

from evp.extensions import db
from evp.models import (
    AuditLog, Ballot, BallotEvidence, BallotIntegrity, BallotPreference, BallotReview,
    Candidate, Election, User, Vote, VotePreference, VoterParticipation,
)
from evp.services import audit, ballot_integrity as integrity
from evp.services.ballot_submission import AlreadyVoted, accept_ballot, prepare_ballot
from evp.services.voting import election_result, get_election_tally
from tests.ballot_helpers import post_ballot, review_fields
from tests.conftest import complete_mfa


URL = '/voter/elections/1'
RANKS = {'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}


@contextmanager
def coordinated_acceptance(app, workers):
    barrier = Barrier(workers, timeout=10)
    guard = Lock()  # Protect test instrumentation only; never serialize voting.
    seen_threads = set()
    connections = set()
    with app.app_context():
        engine = db.engine

    def before_write(connection, cursor, statement, parameters, context, executemany):
        if not statement.startswith('UPDATE election SET status=election.status'):
            return
        with guard:
            worker = get_ident()
            if worker in seen_threads:
                return  # Stored-ballot verification also obtains this lock.
            seen_threads.add(worker)
            connections.add(id(connection.connection.driver_connection))
        barrier.wait()

    event.listen(engine, 'before_cursor_execute', before_write)
    try:
        yield
        assert len(seen_threads) == workers
        assert len(connections) == workers
    finally:
        event.remove(engine, 'before_cursor_execute', before_write)


def run_workers(function, count):
    with ThreadPoolExecutor(max_workers=count) as executor:
        futures = [executor.submit(function, index) for index in range(count)]
        return [future.result(timeout=20) for future in futures]


def assert_consistent_tally(app, expected, election_id=1, *, legacy=False):
    with app.app_context():
        model = Vote if legacy else Ballot
        evidence_model = BallotIntegrity if legacy else BallotEvidence
        votes = db.session.scalars(db.select(model).where(model.election_id == election_id)).all()
        assert len(votes) == expected
        if legacy:
            assert len({vote.user_id for vote in votes}) == expected
        else:
            assert db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation).where(
                VoterParticipation.election_id == election_id)) == expected
            assert all(not hasattr(vote, 'user_id') for vote in votes)
        assert db.session.scalar(db.select(db.func.count()).select_from(evidence_model).where(
            evidence_model.election_id == election_id)) == expected
        assert db.session.scalar(db.select(db.func.count()).select_from(BallotReview).where(
            BallotReview.election_id == election_id, BallotReview.consumed.is_(True))) == (expected if legacy else 0)
        for vote in votes:
            assert [preference.rank for preference in vote.preferences] == [1, 2, 3]
            assert vote.candidate_id == vote.preferences[0].candidate_id
            evidence = db.session.get(evidence_model, vote.id)
            assert evidence.election_id == election_id
            if legacy:
                assert evidence.user_id == vote.user_id
            else:
                assert evidence.ballot_id == vote.id and not hasattr(evidence, 'user_id')
        election = db.session.get(Election, election_id)
        result = election_result(election)  # Mandatory SEC08 storage verification.
        assert result['total'] == expected
        assert sum(result['first_choices'].values()) == expected
        rows, total = get_election_tally(election)
        assert total == expected
        assert sum(count for _, count in rows) == expected
        assert db.session.execute(db.text('PRAGMA integrity_check')).scalar_one() == 'ok'
        assert db.session.execute(db.text('PRAGMA foreign_key_check')).all() == []
        assert audit.verify_chain().ok
        db.session.rollback()


@pytest.mark.parametrize('workers', [2, 4])
def test_sec02_independent_service_connections_race_accepts_exactly_once(app, workers):
    with app.app_context():
        voter_id = db.session.scalar(db.select(User.id).where(User.username == 'demo-voter1'))
        binding = integrity.new_nonce()
        envelope, _ = prepare_ballot(voter_id, 1, [1, 2, 3], binding)

    def submit(_):
        with app.app_context():
            try:
                accept_ballot(voter_id, 1, **envelope, session_binding=binding)
                return 'accepted'
            except AlreadyVoted:
                return 'already_voted'
            finally:
                db.session.remove()

    with coordinated_acceptance(app, workers):
        results = run_workers(submit, workers)
    assert results.count('accepted') == 1
    assert results.count('already_voted') == workers - 1
    assert_consistent_tally(app, 1, legacy=True)


@pytest.mark.parametrize('workers', [2, 4])
def test_sec02_independent_http_requests_race_accepts_exactly_once(app, client, login, workers):
    login()
    envelope = review_fields(client.post(URL, data=RANKS))
    assert set(envelope) == {'payload', 'tag'}
    cookie = client.get_cookie('session').value

    def submit(_):
        # Copy one legitimate session to model concurrent tabs/retries. Each
        # client still has its own request context, session and DB connection.
        browser = app.test_client()
        browser.set_cookie('session', cookie)
        response = browser.post(URL + '/confirm', data=envelope)
        return response.status_code, response.headers.get('Location'), response.data

    with coordinated_acceptance(app, workers):
        results = run_workers(submit, workers)
    assert [status for status, _, _ in results].count(302) == 1
    assert [status for status, _, _ in results].count(409) == workers - 1
    for status, location, body in results:
        if status == 302:
            assert location == URL + '/confirmation'
        else:
            assert b'already voted' in body
            assert envelope['payload'].encode() not in body
            assert envelope['tag'].encode() not in body
    assert_consistent_tally(app, 1)
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(AuditLog.id)).where(
            AuditLog.action == 'voting.duplicate_rejected')) == workers - 1


def test_sec02_raw_sql_race_cannot_bypass_unique_constraint(app):
    with app.app_context():
        engine = db.engine
        voter_id = db.session.scalar(db.select(User.id).where(User.username == 'demo-voter1'))
    barrier = Barrier(4, timeout=10)

    def insert(_):
        with engine.connect() as connection:
            identity = id(connection.connection.driver_connection)
            barrier.wait()
            try:
                connection.execute(db.insert(Vote).values(
                    user_id=voter_id, election_id=1, candidate_id=1))
                connection.commit()
                return identity, 'inserted'
            except IntegrityError:
                connection.rollback()
                return identity, 'duplicate'

    results = run_workers(insert, 4)
    assert len({connection for connection, _ in results}) == 4
    assert [outcome for _, outcome in results].count('inserted') == 1
    assert [outcome for _, outcome in results].count('duplicate') == 3
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1
    # These deliberately unsigned SQL rows test only the uniqueness boundary;
    # SEC08 must continue to refuse to count them as verified ballots.


def test_sec02_rapid_double_submit_and_retries_do_not_increase_results(app, client, login):
    login()
    envelope = review_fields(client.post(URL, data=RANKS))
    responses = [client.post(URL + '/confirm', data=envelope) for _ in range(5)]
    assert [response.status_code for response in responses] == [302, 409, 409, 409, 409]
    assert_consistent_tally(app, 1)
    login('demo-admin', 'TEST-ONLY-long-admin-pass')
    results = client.get('/admin/elections/1/results')
    assert results.status_code == 200
    assert b'Total votes recorded: <strong>1</strong>' in results.data


def test_sec02_different_eligible_voters_can_race_in_same_election(app, grant_eligibility):
    grant_eligibility('demo-voter2')
    submissions = []
    for name in ('voter1', 'voter2'):
        # SEC-05 retires a browser's previous session on its next login. Keep
        # each voter's real login/MFA in a separate browser, so neither request
        # is rejected before it can reach the acceptance coordination barrier.
        browser = app.test_client()
        username = f'demo-{name}'
        response = browser.post('/login', data={
            'username': username, 'password': f'TEST-ONLY-long-{name}-pass',
        }, follow_redirects=True)
        if response.request.path in ('/mfa', '/mfa/setup'):
            response = complete_mfa(app, browser, username)
        assert response.status_code == 200
        assert response.request.path == '/voter/'
        envelope = review_fields(browser.post(URL, data=RANKS))
        assert set(envelope) == {'payload', 'tag'}
        submissions.append((browser, envelope))

    def submit(index):
        browser, envelope = submissions[index]
        return browser.post(URL + '/confirm', data=envelope).status_code

    with coordinated_acceptance(app, 2):
        assert run_workers(submit, 2) == [302, 302]
    assert_consistent_tally(app, 2)


def test_sec02_same_voter_can_vote_once_in_each_eligible_election(app, client, login, grant_eligibility):
    with app.app_context():
        original = db.session.get(Election, 1)
        other = Election(title='Separate eligible election', status='open', creator=original.creator)
        other.candidates = [Candidate(name=f'Other fictional candidate {index}') for index in range(3)]
        db.session.add(other)
        db.session.commit()
        other_id = other.id
        ranks = {f'rank_{candidate.id}': str(rank)
                 for rank, candidate in enumerate(other.candidates, 1)}
    grant_eligibility('demo-voter1', other_id)
    login()
    other_url = f'/voter/elections/{other_id}'
    for url, data in ((URL, RANKS), (other_url, ranks)):
        response = post_ballot(client, url, data=data, follow_redirects=True)
        assert response.status_code == 200
        assert b'Vote recorded' in response.data
        assert client.post(url, data=data).status_code == 409
    assert_consistent_tally(app, 1)
    assert_consistent_tally(app, 1, other_id)
    with app.app_context():
        assert len(set(db.session.scalars(db.select(VoterParticipation.user_id)))) == 1
        assert db.session.scalar(db.select(db.func.count(Ballot.id))) == 2


@pytest.mark.parametrize('channel', ['form', 'query', 'cookie', 'payload'])
def test_sec02_direct_post_fields_cannot_change_participation_owner(app, client, login, grant_eligibility, channel):
    grant_eligibility('demo-voter2')
    login()
    envelope = review_fields(client.post(URL, data=RANKS))
    assert client.post(URL + '/confirm', data=envelope).status_code == 302
    with app.app_context():
        other_id = db.session.scalar(db.select(User.id).where(User.username == 'demo-voter2'))
    claims = {'user_id': str(other_id), 'voter_id': str(other_id),
              'election_id': '999', 'consumed': 'false', 'already_voted': 'false'}
    submitted = envelope.copy()
    query = {}
    if channel == 'form':
        submitted.update(claims)
    elif channel == 'query':
        query = claims
    elif channel == 'cookie':
        for key, value in claims.items():
            client.set_cookie(key, value)
    else:
        import json
        submitted['payload'] = json.dumps(json.loads(envelope['payload']) | {'voter_id': other_id})
    response = client.post(URL + '/confirm', data=submitted, query_string=query)
    assert response.status_code in (400, 409)
    assert_consistent_tally(app, 1)
    with app.app_context():
        assert db.session.get(VoterParticipation, (other_id, 1)) is None
        assert db.session.get(BallotReview, (other_id, 1)) is None


def test_sec02_ineligible_voter_cannot_use_another_voters_review(app, client, login):
    login()
    envelope = review_fields(client.post(URL, data=RANKS))
    login('demo-voter2', 'TEST-ONLY-long-voter2-pass')
    response = client.post(URL + '/confirm', data=envelope,
                           query_string={'eligible': 'true', 'user_id': '2'})
    assert response.status_code == 403
    assert b'not eligible for this election' in response.data
    with app.app_context():
        for model in (Vote, VotePreference, BallotIntegrity, Ballot, BallotPreference, BallotEvidence, VoterParticipation):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0
        assert db.session.scalar(db.select(BallotReview.consumed)) is False


def database_rows():
    """Snapshot both isolated stores, including approvals, registry and audits."""
    snapshot = {}
    for bind, metadata in db.metadatas.items():
        with db.engines[bind].connect() as connection:
            for table in metadata.sorted_tables:
                snapshot[bind, table.name] = connection.execute(
                    db.select(table).order_by(*table.primary_key.columns)).all()
    return snapshot


@pytest.mark.parametrize('legacy', [False, True])
def test_sec02_upgrade_preserves_committed_ballots_and_both_stores(app, client, login, legacy):
    if legacy:
        from tests.ballot_helpers import cast_vote as historical_vote
        with app.app_context():
            voter = db.session.scalar(db.select(User).where(User.username == 'demo-voter1'))
            historical_vote(voter, db.session.get(Election, 1), [1, 2, 3])
    login()
    if not legacy:
        assert post_ballot(client, URL, data=RANKS).status_code == 302
    with app.app_context():
        # Reproduce the old schema without altering any historical row.
        with db.engine.begin() as connection:
            connection.exec_driver_sql('DROP INDEX uq_vote_user_election')
        before = database_rows()
    for command in ('init-db', 'seed-demo', 'init-db'):
        result = app.test_cli_runner().invoke(args=[command])
        assert result.exit_code == 0, result.output
    with app.app_context():
        assert database_rows() == before
    assert_consistent_tally(app, 1, legacy=legacy)
    assert client.post(URL, data=RANKS).status_code == 409
