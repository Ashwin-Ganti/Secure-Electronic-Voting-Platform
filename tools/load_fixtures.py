"""SEC-19 — Synthetic provisioning and integrity evidence for disposable load runs.

Setup is deliberately outside measured traffic. Existing registry services and
password/MFA routes issue real sessions; no eligibility/authentication bypass is
added to application code. Credentials and cookie values never enter the report.
"""

from datetime import date
import hashlib
from html.parser import HTMLParser
import importlib.metadata
import json
import os
import platform
import sqlite3
import sys
import uuid

import pyotp

from evp import create_app
from evp.extensions import db
from evp.models import (
    BallotIntegrity, BallotReview, Candidate, Election, ElectorVerificationCredential,
    MfaCredential, SyntheticCitizenProfile, SyntheticElector, User, Vote, VotePreference, VoterParticipation,
)
from evp.services import audit
from evp.services.database_resilience import check_database_integrity
from evp.services.registry import link_voter_card, review_voter_eligibility
from evp.services.voting import election_result
from .load_test import Browser


def protected_snapshot(app):
    """Compare stored state except expected activity and unused authorisations.

    SEC-09 ballot GETs legitimately replace unused authorisations. Compare their
    consumed rows so resetting a completed authorisation is still detected.
    Ballots, participation, evidence, reviews and all other state remain covered.

    Return only digests, never log them or their underlying personal/secret data.
    The caller runs this with benchmark workers stopped, not as a live backup.
    """
    state = {}
    with app.app_context():
        for bind, metadata in db.metadatas.items():
            with db.engines[bind].connect() as connection:
                for table in metadata.tables.values():
                    columns = [column for column in table.columns
                               if not (table.name == "authenticated_session" and column.name == "last_activity_at")]
                    statement = db.select(*columns).order_by(*table.primary_key.columns)
                    if table.name == 'voting_authorisation':
                        statement = statement.where(table.c.state == 'consumed')
                    rows = connection.execute(statement).all()
                    encoded = json.dumps([tuple(row) for row in rows], default=str).encode()
                    state[(bind, table.name)] = hashlib.sha256(encoded).hexdigest()
    return state


class ReviewFields(HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields = {}

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "input" and values.get("name") in {"payload", "tag", "csrf_token", "authorisation_token"}:
            self.fields[values["name"]] = values["value"]


class LoadFixture:
    def __init__(self, concurrency, base_url, timeout):
        if os.environ.get("EVP_DISPOSABLE_LOAD") != "1":
            raise ValueError("Disposable load environment required")
        self.app = create_app()
        self.browser = Browser(base_url, timeout=timeout)
        if not all(self.health().values()):
            raise RuntimeError("Load target is not ready")
        browsers = []
        run = uuid.uuid4().hex[:12]
        password = "TEST-ONLY-SEC19-fixture-passphrase"
        for index in range(concurrency + 2):
            name = f"Fictional Load Voter {run} {index:03}"
            reference = f"SEC19-LOAD-{run}-{index:03}"
            code = uuid.uuid4().hex
            with self.app.app_context():
                admin = db.session.scalar(db.select(User).where(User.username == "demo-admin"))
                election = db.session.get(Election, 1)
                if admin is None or election is None or election.status != "open":
                    raise RuntimeError("Missing seeded open sample election")
                voter = User(username=name, role="voter")
                voter.set_password(password)
                elector = SyntheticElector(reference=reference, active=True, enrolled=True)
                profile = SyntheticCitizenProfile(elector=elector, full_name=name,
                                                  date_of_birth=date(1990, 1, 1), is_citizen=True)
                credential = ElectorVerificationCredential(elector_reference=reference)
                credential.set_code(code)
                db.session.add_all([voter, elector, profile, credential])
                db.session.flush()
                link_voter_card(voter, voter, reference, code, require_name_match=True)
                review_voter_eligibility(admin, voter, election, approved=True)
                db.session.commit()

            # SEC-19 — Exercise existing password and MFA routes in-process to
            # prepare independent sessions. Proxy login throughput is not timed.
            client = self.app.test_client()
            response = client.post("/login", data={"username": name, "password": password}, follow_redirects=True)
            if response.status_code != 200 or response.request.path != "/mfa/setup":
                raise RuntimeError("Fixture password authentication failed")
            with self.app.app_context():
                user = db.session.scalar(db.select(User).where(User.username == name))
                mfa = db.session.scalar(db.select(MfaCredential).where(MfaCredential.user_id == user.id))
                otp = pyotp.TOTP(mfa.secret).now()
            response = client.post("/mfa/setup", data={"code": otp}, follow_redirects=True)
            if response.status_code != 200 or response.request.path != "/voter/":
                raise RuntimeError("Fixture MFA completion failed")
            browsers.append(Browser(base_url, client.get_cookie("session").value, timeout))
            if (index + 1) % 10 == 0:
                print(f"Prepared {index + 1}/{concurrency + 2} synthetic voters.", file=sys.stderr)
        self.clients = browsers[:concurrency]
        self.before_voter, self.after_voter = browsers[-2:]

    def _cast(self, browser):
        with self.app.app_context():
            candidates = list(db.session.scalars(db.select(Candidate.id).where(Candidate.election_id == 1).order_by(Candidate.id)))
        page = browser.request("/voter/elections/1")
        if page.status != 200:
            return False
        issued = ReviewFields()
        issued.feed(page.body.decode())
        if set(issued.fields) != {"csrf_token", "authorisation_token"}:
            return False
        response = browser.request("/voter/elections/1", {f"rank_{candidate}": str(rank)
                                                       for rank, candidate in enumerate(candidates, 1)} | issued.fields)
        if response.status != 200:
            return False
        parser = ReviewFields()
        parser.feed(response.body.decode())
        if set(parser.fields) != {"payload", "tag", "csrf_token", "authorisation_token"}:
            return False
        response = browser.request("/voter/elections/1/confirm", parser.fields)
        if response.status != 302:
            return False
        confirmation = browser.request("/voter/elections/1/confirmation")
        return confirmation.status == 200 and b"Vote recorded" in confirmation.body

    def seed_committed_vote(self):
        if not self._cast(self.before_voter):
            raise RuntimeError("Pre-load vote failed")

    def confirm_fresh_vote(self):
        return self._cast(self.after_voter)

    def snapshot(self):
        return protected_snapshot(self.app)

    def health(self):
        results = {}
        for endpoint in ("live", "ready"):
            response = self.browser.request(f"/health/{endpoint}")
            results[endpoint] = response.status == 200 and response.body.strip() == b'{"status":"ok"}'
        return results

    def verify_ballots(self):
        with self.app.app_context():
            integrity = check_database_integrity()
            chain = audit.verify_chain().ok
            election = db.session.get(Election, 1)
            result = election_result(election)  # Reuse mandatory SEC08 MAC checks.
            votes = db.session.scalar(db.select(db.func.count()).select_from(Vote).where(Vote.election_id == 1))
            evidence = db.session.scalar(db.select(db.func.count()).select_from(BallotIntegrity).where(BallotIntegrity.election_id == 1))
            preferences = db.session.scalar(db.select(db.func.count()).select_from(VotePreference).join(Vote).where(Vote.election_id == 1))
            participation = db.session.scalar(db.select(db.func.count()).select_from(VoterParticipation).where(
                VoterParticipation.election_id == 1))
            # SEC07 deletes completed reviews atomically; retained consumed rows
            # are a regression, not evidence of successful acceptance.
            consumed = db.session.scalar(db.select(db.func.count()).select_from(BallotReview).where(
                BallotReview.election_id == 1, BallotReview.consumed.is_(True)))
            if not (all(integrity.values()) and chain and votes == evidence == participation == result["total"] and consumed == 0
                    and preferences == votes * len(election.candidates)):
                raise RuntimeError("Post-load data verification failed")
            db.session.rollback()  # Release verification's existing write lock.
            return {"votes": votes, "preferences": preferences, "integrity_evidence": evidence,
                    "participations": participation, "consumed_reviews": consumed, "sqlite_integrity": integrity,
                    "audit_chain_valid": chain, "stored_ballots_verified": True}

    def runtime(self):
        with self.app.app_context():
            modes = {}
            for label, bind in (("application", None), ("registry", "registry")):
                with db.engines[bind].connect() as connection:
                    modes[label] = connection.exec_driver_sql("PRAGMA journal_mode").scalar_one()
            return {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                    "gunicorn": importlib.metadata.version("gunicorn"),
                    "platform": platform.system(), "machine": platform.machine(),
                    "cpu_count": os.cpu_count(),
                    "proxy_limits": json.loads(os.environ.get("EVP_LOAD_PROXY_LIMITS", "{}")),
                    "workers": int(os.environ.get("WEB_CONCURRENCY", "2")),
                    "busy_timeout_ms": self.app.config["SQLITE_BUSY_TIMEOUT_MS"],
                    "journal_modes": modes}

    def close(self):
        with self.app.app_context():
            db.session.remove()
            for engine in db.engines.values():
                engine.dispose()
