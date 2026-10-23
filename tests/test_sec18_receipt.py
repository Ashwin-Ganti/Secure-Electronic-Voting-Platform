from tests.ballot_helpers import ballot_post
import re
import sqlite3
from urllib.parse import urlsplit

import pytest
from sqlalchemy.exc import SQLAlchemyError

from evp import create_app
from evp.extensions import db
from evp.models import BallotIntegrity, BallotReview, Vote, VotePreference
from tests.ballot_helpers import post_ballot, review_fields


def test_verify_route_loads_publicly(client):
    """AC1: Test that the verification page loads successfully without a voter session."""
    response = client.get("/voter/verify")

    # Must return 200 OK (not 302 Redirect to login)
    assert response.status_code == 200
    assert b"Verify Your Ballot" in response.data
    assert b"cryptographic receipt code" in response.data

def test_verify_invalid_receipt_fails_securely(client):
    """AC2: Test that submitting an invalid receipt fails securely without leaking data."""
    response = client.post("/voter/verify", data={"receipt_code": "invalid_hacked_code_1234567890"})

    assert response.status_code == 200
    assert b"Ballot Not Found" in response.data
    assert b"No ballot matches the provided receipt code" in response.data
    assert b"Ballot Verified" not in response.data

def test_verify_empty_receipt_submission(client):
    """AC3: Test that empty submissions are handled gracefully."""
    response = client.post("/voter/verify", data={"receipt_code": "   "})

    assert response.status_code == 200
    # Should just render the base page without triggering a search attempt
    assert b"Ballot Not Found" not in response.data
    assert b"Ballot Verified" not in response.data

# SEC-18 integration regressions: exercise real review/acceptance and legacy storage.

URL = '/voter/elections/1'
RANKS = {'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}


def test_accepted_receipt_is_displayed_and_publicly_lookupable(app, client, login):
    login()
    response = post_ballot(client, URL, data=RANKS)
    assert response.status_code == 302
    assert response.headers['Cache-Control'] == 'no-store'
    with app.app_context():
        receipt = db.session.scalar(db.select(Vote.receipt_id))
        assert re.fullmatch(r'[0-9a-f]{32}', receipt)
        assert urlsplit(response.headers['Location']).fragment == 'receipt=' + receipt
    confirmation = client.get(response.headers['Location'])
    assert b'Vote recorded' in confirmation.data
    assert b'js/receipt.js' in confirmation.data
    assert receipt.encode() not in confirmation.data
    with client.session_transaction() as browser:
        assert receipt not in repr(dict(browser))
    public = app.test_client()
    verified = public.post('/voter/verify', data={'receipt_code': receipt})
    assert verified.status_code == 200 and b'Ballot Verified' in verified.data
    for private in (b'demo-voter1', b'Alex Example', b'Blair Example', b'Casey Example'):
        assert private not in verified.data


def test_distinct_votes_have_distinct_receipts(app, client, login, grant_eligibility):
    login()
    assert post_ballot(client, URL, data=RANKS).status_code == 302
    grant_eligibility('demo-voter2')
    login('demo-voter2', 'TEST-ONLY-long-voter2-pass')
    assert post_ballot(client, URL, data=RANKS).status_code == 302
    with app.app_context():
        receipts = db.session.scalars(db.select(Vote.receipt_id)).all()
        assert len(receipts) == len(set(receipts)) == 2
        assert all(re.fullmatch(r'[0-9a-f]{32}', receipt) for receipt in receipts)


def test_historical_ballot_without_receipt_keeps_confirmation(app, client, login):
    login()
    assert post_ballot(client, URL, data=RANKS).status_code == 302
    with app.app_context():
        db.session.execute(db.update(Vote).values(receipt_id=None))
        db.session.commit()
    response = client.get(URL + '/confirmation')
    assert response.status_code == 200
    assert b'Vote recorded' in response.data
    assert b'No receipt is available on this page.' in response.data


def test_receipt_failure_rolls_back_ballot_and_review(app, client, login, monkeypatch):
    login()
    fields = review_fields(ballot_post(client, URL, data=RANKS))
    def unavailable(*args):
        raise SQLAlchemyError('PRIVATE-receipt-error')
    monkeypatch.setattr('evp.services.ballot_submission.secrets.token_hex', unavailable)
    response = ballot_post(client, URL + '/confirm', data=fields)
    assert response.status_code == 503 and b'PRIVATE-' not in response.data
    with app.app_context():
        for model in (Vote, VotePreference, BallotIntegrity):
            assert db.session.scalar(db.select(db.func.count()).select_from(model)) == 0
        assert db.session.scalar(db.select(BallotReview.consumed)) is False


def test_receipt_collision_does_not_accept_partial_second_ballot(app, client, login, grant_eligibility, monkeypatch):
    login()
    fields = review_fields(ballot_post(client, URL, data=RANKS))
    with monkeypatch.context() as receipt_patch:
        receipt_patch.setattr('evp.services.ballot_submission.new_receipt_id', lambda: 'ab' * 16)
        assert ballot_post(client, URL + '/confirm', data=fields).status_code == 302
    grant_eligibility('demo-voter2')
    login('demo-voter2', 'TEST-ONLY-long-voter2-pass')
    fields = review_fields(ballot_post(client, URL, data=RANKS))
    with monkeypatch.context() as receipt_patch:
        receipt_patch.setattr('evp.services.ballot_submission.new_receipt_id', lambda: 'ab' * 16)
        assert ballot_post(client, URL + '/confirm', data=fields).status_code == 503
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(Vote.id))) == 1
        assert db.session.scalar(db.select(db.func.count(VotePreference.vote_id))) == 3
        assert db.session.scalar(db.select(db.func.count()).select_from(BallotIntegrity)) == 1
        assert list(db.session.scalars(db.select(BallotReview.consumed))) == [False]


def test_receipt_upgrade_does_not_bypass_sec07_legacy_migration(tmp_path):
    path = tmp_path / 'legacy.sqlite'
    with sqlite3.connect(path) as connection:
        connection.execute('CREATE TABLE vote (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, '
                           'election_id INTEGER NOT NULL, candidate_id INTEGER NOT NULL, created_at DATETIME NOT NULL)')
        connection.executemany('INSERT INTO vote VALUES (?, ?, 1, 1, ?)',
                               [(1, 1, '2026-01-01'), (2, 2, '2026-01-02')])
    app = create_app({'TESTING': True, 'SECRET_KEY': 'test-only',
                      'SQLALCHEMY_DATABASE_URI': f'sqlite:///{path}',
                      'SQLALCHEMY_BINDS': {'registry': f'sqlite:///{tmp_path / "registry.sqlite"}'}})
    try:
        runner = app.test_cli_runner()
        with sqlite3.connect(path) as connection:
            before = connection.execute('SELECT * FROM vote ORDER BY id').fetchall()
        for _ in range(2):
            result = runner.invoke(args=['init-db'])
            assert result.exit_code != 0 and 'SEC07' in result.output
        with sqlite3.connect(path) as connection:
            assert connection.execute('SELECT * FROM vote ORDER BY id').fetchall() == before
            assert 'receipt_id' not in {row[1] for row in connection.execute('PRAGMA table_info(vote)')}
    finally:
        with app.app_context():
            db.session.remove()
            for engine in db.engines.values():
                engine.dispose()


@pytest.mark.parametrize('conflict', ['duplicate_receipts', 'incompatible_index'])
def test_receipt_upgrade_conflict_preserves_existing_database(tmp_path, conflict):
    path = tmp_path / 'conflict.sqlite'
    with sqlite3.connect(path) as connection:
        receipt_column = ', receipt_id VARCHAR(64)' if conflict == 'duplicate_receipts' else ''
        connection.execute('CREATE TABLE vote (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, '
                           'election_id INTEGER NOT NULL, candidate_id INTEGER NOT NULL, '
                           'created_at DATETIME NOT NULL' + receipt_column + ')')
        if conflict == 'duplicate_receipts':
            connection.executemany('INSERT INTO vote VALUES (?, ?, 1, 1, ?, ?)',
                                   [(1, 1, '2026-01-01', 'same'), (2, 2, '2026-01-02', 'same')])
        else:
            connection.execute("INSERT INTO vote VALUES (1, 1, 1, 1, '2026-01-01')")
            connection.execute('CREATE INDEX uq_vote_receipt_id ON vote(candidate_id)')
        before = connection.execute('SELECT * FROM vote ORDER BY id').fetchall()
        columns = connection.execute('PRAGMA table_info(vote)').fetchall()
    app = create_app({'TESTING': True, 'SECRET_KEY': 'test-only',
                      'SQLALCHEMY_DATABASE_URI': f'sqlite:///{path}',
                      'SQLALCHEMY_BINDS': {'registry': f'sqlite:///{tmp_path / "registry.sqlite"}'}})
    try:
        result = app.test_cli_runner().invoke(args=['init-db'])
        assert result.exit_code != 0 and 'SEC07' in result.output
        with sqlite3.connect(path) as connection:
            assert connection.execute('SELECT * FROM vote ORDER BY id').fetchall() == before
            assert connection.execute('PRAGMA table_info(vote)').fetchall() == columns
    finally:
        with app.app_context():
            db.session.remove()
            for engine in db.engines.values():
                engine.dispose()


@pytest.mark.parametrize('damage', ['tag', 'candidate'])
def test_public_receipt_cannot_verify_tampered_ballots(app, client, login, damage):
    login()
    assert post_ballot(client, URL, data=RANKS).status_code == 302
    with app.app_context():
        receipt = db.session.scalar(db.select(Vote.receipt_id))
        if damage == 'tag':
            db.session.execute(db.text("UPDATE ballot_integrity SET tag='bad'"))
        else:
            db.session.execute(db.text("UPDATE candidate SET name='PRIVATE-TAMPER' WHERE id=1"))
        db.session.commit()
    response = app.test_client().post('/voter/verify', data={'receipt_code': receipt})
    assert response.status_code == 409
    for private in (receipt.encode(), b'PRIVATE-TAMPER', b'demo-voter1', b'Ballot Verified'):
        assert private not in response.data
    assert response.headers['Cache-Control'] == 'no-store'
