"""SEC-20 — Destructive simulations ONLY inside self-created temporary storage.

No live database/input-directory argument exists. Each run owns and cleans up
its sources, backups and restores. Reports contain checks/counts/timing only;
credentials, MFA values, card details, ballot contents and row hashes stay local.
"""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import platform
import secrets
import sqlite3
import tempfile
import time

import pyotp
from sqlalchemy.engine import URL

from evp import create_app
from evp.cli import DEMO_CARD_CODES, seed_demo_data
from evp.extensions import db
from evp.models import (
    AuthenticatedSession, BallotIntegrity, BallotReview, Candidate, Election,
    ElectorVerificationCredential, MfaCredential, SyntheticCitizenProfile,
    SyntheticElector, User, Vote, VotePreference, VoterParticipation, VoterRegistryLink,
)
from evp.services import audit
from evp.services.database_resilience import check_database_integrity
from evp.services.eligibility import check_eligibility
from evp.services.recovery import RecoveryError, STORES, create_recovery_set, verify_recovery_set
from evp.services.recovery_restore import restore_recovery_set
from evp.services.registry import review_voter_eligibility
from evp.services.voting import election_result


class DrillError(RuntimeError):
    pass


def _require(condition, message):
    if not condition:
        raise DrillError(message)


def _app(config, directory):
    directory.mkdir(parents=True, exist_ok=True)
    return create_app({**config,
        "SQLALCHEMY_DATABASE_URI": URL.create("sqlite", database=str(directory / "evp.sqlite")),
        "SQLALCHEMY_BINDS": {"registry": URL.create(
            "sqlite", database=str(directory / "citizen_registry.sqlite"))}})


def _close(app):
    with app.app_context():
        db.session.remove()
        for engine in db.engines.values():
            engine.dispose()


def _fingerprint(app):
    """Private whole-row comparison, including MFA/SEC01/audit/ballot metadata."""
    result = {}
    with app.app_context():
        for bind, metadata in db.metadatas.items():
            with db.engines[bind].connect() as connection:
                for table in metadata.tables.values():
                    rows = connection.execute(db.select(table).order_by(*table.primary_key.columns)).all()
                    encoded = json.dumps([tuple(row) for row in rows], default=str).encode()
                    result[(bind, table.name)] = hashlib.sha256(encoded).hexdigest()
    return result


def _login(app, username, password):
    """Real password/MFA routes, with an unused accepted TOTP step; no resets."""
    client = app.test_client()
    response = client.post("/login", data={"username": username, "password": password}, follow_redirects=True)
    _require(response.request.path in {"/mfa", "/mfa/setup"}, "Password/MFA challenge failed")
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == username))
        credential = db.session.scalar(db.select(MfaCredential).where(MfaCredential.user_id == user.id))
        totp = pyotp.TOTP(credential.secret)
        current = int(time.time() // totp.interval)
        # Initial use takes the allowed previous step, leaving the current one
        # unused after recovery. Later login respects the persisted replay gate.
        step = current - 1 if credential.last_used_step is None else max(current, credential.last_used_step + 1)
        code = totp.generate_otp(step)
    response = client.post(response.request.path, data={"code": code}, follow_redirects=True)
    _require(response.status_code == 200 and response.request.path in {"/admin/", "/voter/"},
             "MFA login did not reach a dashboard")
    return client


class _ReviewFields(HTMLParser):
    def __init__(self):
        super().__init__()
        self.values = {}

    def handle_starttag(self, tag, attributes):
        fields = dict(attributes)
        if tag == "input" and fields.get("name") in {
                "payload", "tag", "csrf_token", "authorisation_token"}:
            self.values[fields["name"]] = fields["value"]


def _cast(client, ranks):
    # Follow the real ballot flow: GET issues the scoped authorisation and
    # renders a separate CSRF token. Never invent credentials or bypass checks.
    response = client.get("/voter/elections/1")
    _require(response.status_code == 200, "Ballot display failed")
    parser = _ReviewFields()
    parser.feed(response.get_data(as_text=True))
    _require(set(parser.values) == {"csrf_token", "authorisation_token"}, "Ballot credentials missing")
    response = client.post("/voter/elections/1", data={**ranks, **parser.values})
    _require(response.status_code == 200, "Ballot review failed")
    parser = _ReviewFields()
    parser.feed(response.get_data(as_text=True))
    _require(set(parser.values) == {"payload", "tag", "csrf_token", "authorisation_token"},
             "Signed ballot review missing")
    response = client.post("/voter/elections/1/confirm", data=parser.values, follow_redirects=True)
    _require(response.status_code == 200 and b"Vote recorded" in response.data, "Vote acceptance/confirmation failed")


def _expire(app, client, seconds, path):
    # Simulate inactivity in this disposable server-side record; do not sleep,
    # weaken policy, forge cookies or modify the application's clock.
    with client.session_transaction() as state:
        digest = hashlib.sha256(state["auth_session_token"].encode()).hexdigest()
    with app.app_context():
        row = db.session.get(AuthenticatedSession, digest)
        row.last_activity_at = datetime.now(timezone.utc) - timedelta(seconds=seconds + 1)
        db.session.commit()
    response = client.get(path)
    return response.status_code == 302 and response.headers.get("Location") == "/login"


def _checks(app):
    client = app.test_client()
    with app.app_context():
        return {"sqlite_integrity": all(check_database_integrity().values()),
                "liveness": client.get("/health/live").status_code == 200,
                "readiness": client.get("/health/ready").status_code == 200}


def _exercise_restored(app, password, ranks):
    admin = _login(app, "demo-admin", password)
    voter = _login(app, "demo-voter1", password)
    denied = _login(app, "demo-voter3", password)
    checks = {"fresh_admin_and_voter_mfa": True,
              "unlinked_voter_denied": denied.get("/voter/elections/1").status_code == 403,
              "duplicate_vote_refused": voter.post("/voter/elections/1", data=ranks).status_code == 409}
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
        link = db.session.get(VoterRegistryLink, user.id)
        profile = db.session.get(SyntheticCitizenProfile, link.elector_reference)
        credential = db.session.get(ElectorVerificationCredential, link.elector_reference)
        checks["eligible_adult_citizen_and_card"] = (
            check_eligibility(user, db.session.get(Election, 1)).allowed
            and profile.is_citizen and profile.age >= 18
            and credential.check_code(DEMO_CARD_CODES[link.elector_reference]))
        result = election_result(db.session.get(Election, 1))
        checks["committed_ballot_integrity_and_tally"] = result["total"] == 1
        checks["restored_audit_chain"] = audit.verify_chain().ok
        db.session.rollback()
        counts = {model.__tablename__: db.session.scalar(db.select(db.func.count()).select_from(model))
                  for model in (User, Election, Candidate, SyntheticElector, Vote,
                                VoterParticipation, BallotIntegrity, VotePreference, BallotReview)}
    fresh = _login(app, "demo-voter2", password)
    _cast(fresh, ranks)
    with app.app_context():
        checks["new_vote_after_recovery"] = election_result(db.session.get(Election, 1))["total"] == 2
        db.session.rollback()
        checks["audit_after_recovered_workflow"] = audit.verify_chain().ok
    checks["admin_180_second_timeout"] = _expire(app, admin, 180, "/admin/")
    checks["voter_600_second_timeout"] = _expire(app, voter, 600, "/voter/")
    _require(all(checks.values()), "Recovered workflow verification failed")
    return checks, counts


def run_scenario(scenario):
    if scenario not in {"loss", "corruption", "tamper"}:
        raise DrillError("Unknown recovery scenario")
    # All source/backup/restore paths and signing keys originate HERE. Never
    # accept developer DB paths, DATABASE_URL or a target app from the caller.
    with tempfile.TemporaryDirectory(prefix="evp-sec20-drill-") as temporary:
        root = Path(temporary)
        config = {"TESTING": True, "SECRET_KEY": secrets.token_hex(32),
                  "AUDIT_HMAC_KEY": secrets.token_hex(32), "BALLOT_INTEGRITY_KEY": secrets.token_hex(32),
                  "BALLOT_INTEGRITY_KEY_ID": "sec20-drill", "BALLOT_INTEGRITY_VERIFICATION_KEYS": None,
                  "BACKUP_DIRECTORY": str(root / "backups"), "BACKUP_INTERVAL_SECONDS": 300,
                  "BACKUP_RETENTION_COUNT": 10, "SEC10_TRANSPORT_MODE": "development",
                  "SEC10_HTTPS_ORIGIN": None, "TRUST_PROXY_HEADERS": False}
        app = _app(config, root / "live")
        restored = None
        try:
            password = "SEC20-DRILL-only-" + secrets.token_urlsafe(24)
            with app.app_context():
                db.create_all()
                seed_demo_data()
                for user in db.session.scalars(db.select(User)):
                    user.set_password(password)
                admin = db.session.scalar(db.select(User).where(User.username == "demo-admin"))
                voter2 = db.session.scalar(db.select(User).where(User.username == "demo-voter2"))
                review_voter_eligibility(admin, voter2, db.session.get(Election, 1), approved=True)
                db.session.commit()
                candidates = list(db.session.scalars(db.select(Candidate.id).order_by(Candidate.display_order)))
            ranks = {f"rank_{identifier}": str(rank) for rank, identifier in enumerate(candidates, 1)}
            _login(app, "demo-admin", password)
            _cast(_login(app, "demo-voter1", password), ranks)
            _require(all(_checks(app).values()), "Fixture was not healthy before backup")
            before = _fingerprint(app)
            with app.app_context():
                identifier = create_recovery_set()["recovery_id"]
                verify_recovery_set(identifier)
            _close(app)  # Stop/dispose every writer before simulated failure.
            target = root / "restored"
            if scenario == "tamper":
                with app.app_context():
                    restore_recovery_set(identifier, target)
                healthy = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in target.iterdir()}
                damaged = root / "backups" / identifier / "evp.sqlite"
                with damaged.open("ab") as stream:
                    stream.write(b"SEC20 isolated tamper")
                refused = []
                with app.app_context():
                    for destination in (target, root / "unpublished"):
                        try:
                            restore_recovery_set(identifier, destination)
                        except RecoveryError:
                            refused.append(True)
                    try:
                        verify_recovery_set(identifier)
                    except RecoveryError:
                        refused.append(True)
                checks = {"tampering_detected_and_restores_refused": len(refused) == 3,
                          "healthy_target_unchanged": healthy == {
                              path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in target.iterdir()},
                          "new_target_not_published": not (root / "unpublished").exists()}
                _require(all(checks.values()), "Tampered backup was not safely rejected")
                return {"scenario": scenario, "recovery_id": identifier, "checks": checks, "rto_seconds": None}
            if scenario == "loss":
                for filename in STORES:
                    (root / "live" / filename).unlink()
            else:
                (root / "live" / "evp.sqlite").write_bytes(b"SEC20 isolated database corruption")
            failed = _checks(app)
            _require(failed["liveness"] and not failed["readiness"] and not failed["sqlite_integrity"],
                     "Simulated failure was not detected")
            # RTO boundary: restore initiation -> both DB integrity + application
            # construction/liveness/readiness. No hardware timing threshold.
            started = time.perf_counter()
            with app.app_context():
                restore_recovery_set(identifier, target)
            restored = _app(config, target)
            checks = _checks(restored)
            elapsed = time.perf_counter() - started
            checks["all_committed_rows_preserved"] = _fingerprint(restored) == before
            _require(all(checks.values()), "Post-restore data/readiness verification failed")
            workflow, counts = _exercise_restored(restored, password, ranks)
            return {"scenario": scenario, "recovery_id": identifier, "checks": {**checks, **workflow},
                    "recovered_counts": counts, "rto_seconds": round(elapsed, 6),
                    "rto_boundary": "restore initiation through both integrity checks and Flask readiness",
                    "failed_readiness_observed": not failed["readiness"]}
        finally:
            if restored is not None:
                _close(restored)
            _close(app)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=("all", "loss", "corruption", "tamper"), default="all")
    parser.add_argument("--output", type=Path, help="Optional NEW aggregate JSON report; never overwritten")
    args = parser.parse_args()
    if args.output is not None and (args.output.exists() or args.output.is_symlink()):
        parser.error("Report already exists; choose a new output filename")
    scenarios = ("loss", "corruption", "tamper") if args.scenario == "all" else (args.scenario,)
    report = {"requirement": "SEC-20", "created_at": datetime.now(timezone.utc).isoformat(),
              "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
              "isolated_temporary_storage": True, "scenarios": [run_scenario(value) for value in scenarios]}
    encoded = json.dumps(report, indent=2) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with args.output.open("x", encoding="utf-8") as stream:
            args.output.chmod(0o600)
            stream.write(encoded)
    print(encoded, end="")


if __name__ == "__main__":
    main()
