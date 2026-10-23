"""Explicit two-step ballot helpers for existing functional regression tests."""
from html.parser import HTMLParser
from collections.abc import Mapping
from functools import lru_cache
import re
from threading import Lock

from flask import current_app
from werkzeug.datastructures import MultiDict
from werkzeug.security import generate_password_hash

from evp.services.ballot_integrity import new_nonce
from evp.services.ballot_submission import prepare_ballot as prepare_review
from evp.services.voting import cast_vote as accept_vote

_fixture_lock = Lock()
_SERVICE_PASSWORD = 'TEST-ONLY-service-ballot-password'


@lru_cache(maxsize=1)
def service_password_hash():
    return generate_password_hash(_SERVICE_PASSWORD)


def review_fields(response):
    class Inputs(HTMLParser):
        def __init__(self):
            super().__init__()
            self.fields = {}

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == 'input' and attrs.get('type') == 'hidden':
                self.fields[attrs['name']] = attrs['value']

    parser = Inputs()
    parser.feed(response.data.decode())
    return parser.fields


def ballot_post(client, url, *, data=None, **kwargs):
    """Explicit browser preparation for baseline tests; never bypass validation.

    New security tests use raw client.post to exercise missing credentials. This
    helper fetches actual rendered CSRF/authorisation fields and preserves caller
    overrides, malformed fields and MultiDict duplicates. Non-ballot URLs pass
    through so parameterised baseline tests can share this request helper.
    """
    if not re.fullmatch(r'/voter/elections/\d+(?:/confirm)?', url) or not isinstance(data, Mapping):
        return client.post(url, data=data, **kwargs)
    form = MultiDict(data)
    if url.endswith('/confirm'):
        if 'csrf_token' not in form:
            fields = review_fields(client.get('/password'))
            if 'csrf_token' in fields:
                form.add('csrf_token', fields['csrf_token'])
    elif not {'csrf_token', 'authorisation_token'} <= set(form):
        fields = review_fields(client.get(url))
        if 'csrf_token' not in fields:
            fields |= review_fields(client.get('/password'))
        for name in ('csrf_token', 'authorisation_token'):
            if name not in form and name in fields:
                form.add(name, fields[name])
    return client.post(url, data=form, **kwargs)


def post_ballot(client, url, *, data, follow_redirects=False):
    review = ballot_post(client, url, data=data, follow_redirects=follow_redirects)
    fields = review_fields(review)
    if {'payload', 'tag', 'csrf_token', 'authorisation_token'} == set(fields):
        return ballot_post(client, url + '/confirm', data=fields, follow_redirects=follow_redirects)
    return review


def service_authorisation(user_id, election_id):
    """Provision trusted authenticated state explicitly for service-only tests.

    No eligibility grant, acceptance shortcut or production override. Synthetic
    'unused' fixture credentials become a real compliant TEST-ONLY credential;
    assess only a verified password. Cache the returned bearer like a browser,
    so a replay/expiry test never gets an automatic fresh authorisation.
    HTTP tests use their existing real login/MFA fixtures instead.
    """
    from evp.extensions import db
    from evp.models import User
    from evp.services import passwords, sessions, voting_authorisation
    app = current_app._get_current_object()
    with _fixture_lock:
        cache = getattr(app, '_ballot_test_credentials', None)
        if cache is None:
            cache = app._ballot_test_credentials = {}
        pair = user_id, election_id
        if pair not in cache:
            user = db.session.get(User, user_id)
            if user.password_hash == 'unused':
                user.password_hash = service_password_hash()
            candidates = [_SERVICE_PASSWORD,
                          f'TEST-ONLY-long-{user.username.removeprefix("demo-")}-pass']
            verified = next((password for password in candidates if user.check_password(password)), None)
            assert verified is not None, 'Provide an explicit compliant service-test credential'
            passwords.assess_password(user, verified)
            session_token = sessions.start_session(user_id)
            db.session.commit()
            issued = voting_authorisation.issue_authorisation(user_id, election_id, session_token)
            cache[pair] = dict(session_token=session_token, authorisation_token=issued.token)
        return dict(cache[pair])


def prepare_ballot(user_id, election_id, ranking, binding):
    envelope, prepared = prepare_review(user_id, election_id, ranking, binding)
    return envelope | service_authorisation(user_id, election_id), prepared


def cast_vote(user, election, ranking):
    binding = new_nonce()
    envelope, _ = prepare_ballot(user.id, election.id, ranking, binding)
    return accept_vote(user, election, **envelope, session_binding=binding)


def current_candidate_digest(election_id):
    from evp.extensions import db
    from evp.models import Candidate
    from evp.services.ballot_integrity import candidate_set_digest
    candidates = db.session.scalars(db.select(Candidate).where(Candidate.election_id == election_id)).all()
    return candidate_set_digest(election_id, [candidate.integrity_data() for candidate in candidates])
