"""Explicit two-step ballot helpers for existing functional regression tests."""
from html.parser import HTMLParser

from evp.services.ballot_integrity import new_nonce
from evp.services.ballot_submission import prepare_ballot
from evp.services.ballot_submission import accept_ballot


def review_fields(response):
    class Inputs(HTMLParser):
        def __init__(self):
            super().__init__()
            self.fields = {}

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == 'input' and attrs.get('name') in ('payload', 'tag'):
                self.fields[attrs['name']] = attrs['value']

    parser = Inputs()
    parser.feed(response.data.decode())
    return parser.fields


def post_ballot(client, url, *, data, follow_redirects=False):
    review = client.post(url, data=data, follow_redirects=follow_redirects)
    fields = review_fields(review)
    if set(fields) == {'payload', 'tag'}:
        return client.post(url + '/confirm', data=fields, follow_redirects=follow_redirects)
    return review


def cast_vote(user, election, ranking):
    """Build explicitly historical signed fixtures; HTTP tests use post_ballot.

    Legacy integrity/migration regressions still need the old stored format.
    Production voting.cast_vote always uses identity-separated persistence.
    """
    binding = new_nonce()
    envelope, _ = prepare_ballot(user.id, election.id, ranking, binding)
    return accept_ballot(user.id, election.id, **envelope, session_binding=binding)


def current_candidate_digest(election_id):
    from evp.extensions import db
    from evp.models import Candidate
    from evp.services.ballot_integrity import candidate_set_digest
    candidates = db.session.scalars(db.select(Candidate).where(Candidate.election_id == election_id)).all()
    return candidate_set_digest(election_id, [candidate.integrity_data() for candidate in candidates])
