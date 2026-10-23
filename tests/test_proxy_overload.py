"""SEC-19 — Opt-in real Nginx test against disposable Compose instance data.

Normal pytest/CI skips this external integration. See docker/nginx/README.md for
the isolated command sequence; never point this test at a shared/demo instance.
"""

from html.parser import HTMLParser
import http.cookiejar
import os
import re
import urllib.error
import urllib.parse
import urllib.request

import pyotp
import pytest

from evp import create_app
from evp.extensions import db
from evp.models import (
    AuditLog, AuthenticatedSession, BallotIntegrity, BallotReview, User, Vote,
    VotePreference, VoterParticipation, VotingAuthorisation,
)
from evp.services import audit
from evp.services.database_resilience import check_database_integrity

pytestmark = pytest.mark.skipif(
    os.environ.get("EVP_DISPOSABLE_PROXY_URL") != "http://proxy:5056",
    reason="requires the isolated docker/compose.sec19-test.yaml stack",
)


def test_real_proxy_throttled_confirmation_cannot_mutate_ballot_or_session():
    app = create_app()
    base_url = os.environ["EVP_DISPOSABLE_PROXY_URL"]
    browser = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def request(path, data=None, headers=None):
        encoded = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(base_url + path, data=encoded, headers=headers or {})
        try:
            response = browser.open(req, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, response.read(), response.headers

    def state():
        with app.app_context():
            return {
                "counts": {model.__tablename__: db.session.scalar(
                    db.select(db.func.count()).select_from(model)
                ) for model in (Vote, VotePreference, VoterParticipation, BallotIntegrity, BallotReview, VoterParticipation, AuditLog)},
                "activity": list(db.session.scalars(db.select(AuthenticatedSession.last_activity_at))),
                "consumed": db.session.scalar(db.select(BallotReview.consumed)),
                "authorisation_state": db.session.scalar(db.select(VotingAuthorisation.state)),
            }

    class ReviewFields(HTMLParser):
        def __init__(self):
            super().__init__()
            self.fields = {}

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "input" and attrs.get("name") in {"payload", "tag", "csrf_token", "authorisation_token"}:
                self.fields[attrs["name"]] = attrs["value"]

    try:
        with app.app_context():
            # Fail before changing anything if this is not fresh disposable data.
            assert db.session.scalar(db.select(db.func.count()).select_from(Vote)) == 0
            assert db.session.scalar(db.select(db.func.count()).select_from(AuthenticatedSession)) == 0
            voter = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
            assert voter is not None, "Start the disposable stack with initialization/seeding first"
            voter.set_password("TEST-ONLY-proxy-overload-voter-pass")
            db.session.commit()
        status, page, _ = request("/login", {
            "username": "demo-voter1", "password": "TEST-ONLY-proxy-overload-voter-pass"})
        assert status == 200
        match = re.search(rb'class="mfa-secret">([^<]+)', page)
        assert match, "Use a fresh disposable volume for each integration run"
        code = pyotp.TOTP(match.group(1).decode()).now()
        assert request("/mfa/setup", {"code": code})[0] == 200

        # Two valid review requests exhaust rate=1r/m with burst=1. No vote has
        # been accepted; the latest envelope is valid for a confirmation attempt.
        status, page, _ = request("/voter/elections/1")
        assert status == 200
        issued = ReviewFields()
        issued.feed(page.decode())
        assert set(issued.fields) == {"csrf_token", "authorisation_token"}
        for _ in range(2):
            status, page, _ = request("/voter/elections/1", {
                "rank_1": "1", "rank_2": "2", "rank_3": "3"} | issued.fields)
            assert status == 200
            parser = ReviewFields()
            parser.feed(page.decode())
            fields = parser.fields
            assert set(fields) == {"payload", "tag", "csrf_token", "authorisation_token"}
        before = state()
        assert before["counts"]["vote"] == 0 and before["consumed"] is False
        for address in ("198.51.100.10", "203.0.113.20"):
            status, body, headers = request("/voter/elections/1/confirm", fields, {
                "X-Forwarded-For": address, "X-Real-IP": address})
            assert status == 429 and headers["Retry-After"] == "1"
            assert body == b'{"status":"throttled"}'
            assert state() == before
        assert request("/health/live")[0] == 200
        assert request("/health/ready")[0] == 200
        assert state() == before
        with app.app_context():
            assert all(check_database_integrity().values())
            assert audit.verify_chain().ok
    finally:
        with app.app_context():
            db.session.remove()
            for engine in db.engines.values():
                engine.dispose()
