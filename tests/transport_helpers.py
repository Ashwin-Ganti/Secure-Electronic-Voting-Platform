"""SEC10 test-only setup; isolated stores and explicit synthetic authority."""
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


def seeded_secured_app(folder, hashes, *, secret='transport-workflow-test-only', key='33' * 32):
    app = create_app({'TESTING': True, 'SECRET_KEY': secret,
                      'SEC10_TRANSPORT_MODE': 'secured', 'SEC10_HTTPS_ORIGIN': ORIGIN,
                      'TRUST_PROXY_HEADERS': False,
                      'BALLOT_INTEGRITY_KEY': key, 'BALLOT_INTEGRITY_KEY_ID': 'v1',
                      'BALLOT_INTEGRITY_VERIFICATION_KEYS': None, 'AUDIT_HMAC_KEY': None,
                      'SQLALCHEMY_DATABASE_URI': f'sqlite:///{folder / "evp.sqlite"}',
                      'SQLALCHEMY_BINDS': {'registry': f'sqlite:///{folder / "citizen_registry.sqlite"}'}})
    app.test_client_class = HTTPSClient
    with app.app_context():
        db.create_all()
        seed_demo_data()
        for username, encoded in hashes.items():
            db.session.scalar(db.select(User).where(User.username == username)).password_hash = encoded
        second = User(username='demo-admin2', role='admin', password_hash=hashes['demo-admin'])
        db.session.add(second)
        db.session.commit()
    # Only demo-voter1 is eligible. No blanket authority/approval provisioning.
    return app


def dispose(app):
    with app.app_context():
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()
