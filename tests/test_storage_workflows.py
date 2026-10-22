"""Protected application and quiescent restore flows on real SQLCipher stores."""

from pathlib import Path
import shutil

import pytest

from evp import create_app
from evp.extensions import db
from evp.models import BallotIntegrity, MfaCredential, User, Vote
from evp.security.storage import StorageConfigurationError
from evp.services import audit
from evp.services.voting import election_result
from tests.ballot_helpers import post_ballot
from tests.transport_helpers import HTTPSClient, dispose, seeded_secured_app


@pytest.fixture
def app(tmp_path, test_account_hashes):
    application = seeded_secured_app(tmp_path, test_account_hashes, encrypted=True)
    yield application
    dispose(application)


def test_registration_mfa_registry_approval_and_acceptance(app, client, login, grant_eligibility,
                                                         submit_registration):
    password = 'sunlit cedar rivers drift'
    response = submit_registration(data={'username': 'Amelia Patel', 'password': password,
                                         'confirm_password': password})
    assert response.status_code == 302 and response.headers['Location'] == '/login'
    assert login('Amelia Patel', password).request.path == '/voter/'
    assert client.get('/voter/elections/1').status_code == 403
    grant_eligibility('Amelia Patel')  # Explicit authority only for this scenario.
    assert post_ballot(client, '/voter/elections/1', data={
        'rank_1': '1', 'rank_2': '2', 'rank_3': '3'}).status_code == 302
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == 'Amelia Patel'))
        credential = db.session.scalar(db.select(MfaCredential).where(MfaCredential.user_id == user.id))
        assert credential.confirmed
        assert user.check_password(password)
        vote = db.session.scalar(db.select(Vote))
        assert vote is not None and not hasattr(vote, 'user_id')
        secret = credential.secret
        assert audit.verify_chain().ok
        paths = [Path(engine.url.database) for engine in db.engines.values()]
    for path in paths:
        assert b'Amelia Patel' not in path.read_bytes()
        assert secret.encode() not in path.read_bytes()


def restart_configuration(app, folder):
    config = dict(app.config)
    config.update(STORAGE_ALLOW_CREATE=False,
        SQLALCHEMY_DATABASE_URI=f'sqlite:///{folder / "application.sqlite"}',
        SQLALCHEMY_BINDS={'registry': f'sqlite:///{folder / "registry.sqlite"}'},
        SQLALCHEMY_ENGINE_OPTIONS={})
    return config


def test_quiescent_encrypted_backup_restore_preserves_evidence_and_receipt(app, client, login, tmp_path):
    login()
    assert post_ballot(client, '/voter/elections/1', data={
        'rank_1': '2', 'rank_2': '1', 'rank_3': '3'}).status_code == 302
    with app.app_context():
        vote = db.session.scalar(db.select(Vote))
        receipt = vote.receipt_id
        tally = election_result(vote.election)
        evidence = db.session.scalar(db.select(BallotIntegrity))
        original = (vote.id, evidence.payload, evidence.tag)
        source_paths = [Path(db.engines[bind].url.database) for bind in (None, 'registry')]
        db.session.rollback()
    # Model an OFFLINE backup: no workers exist; close every pool before copying.
    dispose(app)
    backup = tmp_path / 'backup'
    backup.mkdir(mode=0o700)
    for path in source_paths:
        wal = Path(str(path) + '-wal')
        assert not wal.exists() or wal.stat().st_size == 0
        shutil.copy2(path, backup / path.name)
    assert {p.name for p in backup.iterdir()} == {'application.sqlite', 'registry.sqlite'}
    wrong = tmp_path / 'wrong-recovery.key'
    wrong.write_text('77' * 32)
    before = {p.name: p.read_bytes() for p in backup.iterdir()}
    with pytest.raises(StorageConfigurationError):
        create_app({**restart_configuration(app, backup), 'STORAGE_APPLICATION_KEY_FILE': str(wrong)})
    assert before == {p.name: p.read_bytes() for p in backup.iterdir()}
    restored = create_app(restart_configuration(app, backup))
    restored.test_client_class = HTTPSClient
    try:
        with restored.app_context():
            vote = db.session.scalar(db.select(Vote))
            evidence = db.session.scalar(db.select(BallotIntegrity))
            assert (vote.id, evidence.payload, evidence.tag) == original
            assert election_result(vote.election) == tally
            assert audit.verify_chain().ok
            db.session.rollback()
        public = restored.test_client().post('/voter/verify', data={'receipt_code': receipt})
        assert public.status_code == 200 and b'Ballot Verified' in public.data
    finally:
        dispose(restored)
