"""SEC10/SEC11 test-only setup; isolated stores and explicit synthetic authority."""
import os

from flask.testing import FlaskClient

from evp import create_app
from evp.cli import seed_demo_data
from evp.extensions import db
from evp.models import User

ORIGIN = 'https://evp.test:5443'


class HTTPSClient(FlaskClient):
    """Keep relative test requests and cookie scope on the secured origin."""
    def open(self, *args, **kwargs):
        if not args or isinstance(args[0], str):
            kwargs.setdefault('base_url', ORIGIN)
        return super().open(*args, **kwargs)

    def session_transaction(self, *args, **kwargs):
        kwargs.setdefault('base_url', ORIGIN)
        return super().session_transaction(*args, **kwargs)


def seeded_secured_app(folder, hashes, *, secret='transport-workflow-test-only', key='33' * 32,
                       encrypted=False):
    storage = {'STORAGE_ENCRYPTION_MODE': 'plaintext', 'STORAGE_ALLOW_CREATE': False}
    if encrypted:
        # Synthetic TEST-ONLY keys in a separate sibling directory, never within
        # the data mount or inherited from a developer's local environment.
        keys = folder.with_name(folder.name + '-storage-keys')
        keys.mkdir(mode=0o700)
        for name, value in (('application.key', '55' * 32), ('registry.key', '66' * 32)):
            descriptor = os.open(keys / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(descriptor, 'w') as stream:
                stream.write(value)
        storage.update(STORAGE_ENCRYPTION_MODE='sqlcipher', STORAGE_ALLOW_CREATE=True,
            STORAGE_APPLICATION_KEY_FILE=str(keys / 'application.key'),
            STORAGE_REGISTRY_KEY_FILE=str(keys / 'registry.key'))
    app_name = 'application.sqlite' if encrypted else 'evp.sqlite'
    registry_name = 'registry.sqlite' if encrypted else 'citizen_registry.sqlite'
    app = create_app({'TESTING': True, 'SECRET_KEY': secret, **storage,
                      'SEC10_TRANSPORT_MODE': 'secured', 'SEC10_HTTPS_ORIGIN': ORIGIN,
                      'TRUST_PROXY_HEADERS': False,
                      'BALLOT_INTEGRITY_KEY': key, 'BALLOT_INTEGRITY_KEY_ID': 'v1',
                      'BALLOT_INTEGRITY_VERIFICATION_KEYS': None, 'AUDIT_HMAC_KEY': None,
                      'SQLALCHEMY_DATABASE_URI': f'sqlite:///{folder / app_name}',
                      'SQLALCHEMY_BINDS': {'registry': f'sqlite:///{folder / registry_name}'}})
    app.test_client_class = HTTPSClient
    with app.app_context():
        db.create_all()
        seed_demo_data()
        for username, encoded in hashes.items():
            db.session.scalar(db.select(User).where(User.username == username)).password_hash = encoded
        second = User(username='demo-admin2', role='admin', password_hash=hashes['demo-admin'])
        db.session.add(second)
        db.session.commit()
    app.config['STORAGE_ALLOW_CREATE'] = False
    # Only demo-voter1 is eligible. No blanket authority/approval provisioning.
    return app


def dispose(app):
    with app.app_context():
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()
