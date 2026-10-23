from functools import lru_cache
from pathlib import Path

import click
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.security import generate_password_hash

from .demo_citizens import DEMO_CITIZEN_DETAILS
from .extensions import db
from .models import (
    Candidate, Election, ElectionEligibility, ElectorVerificationCredential,
    MfaCredential, SyntheticCitizenProfile, SyntheticElector,
    User, VoterElectionApproval, VoterRegistryLink,
)
from .services import audit
from .services.participation_schema import ParticipationUpgradeConflict, ensure_ballot_schema
from .services.receipt_schema import ReceiptUpgradeConflict, ensure_receipt_schema


def _prepare_database():
    # SEC07 — Check compatibility before seeding or creating missing tables.
    # A conflict leaves historical rows intact and stops Docker's startup chain.
    try:
        ensure_ballot_schema()
    except ParticipationUpgradeConflict as error:
        raise click.ClickException(str(error)) from error
    except SQLAlchemyError as error:
        raise click.ClickException(
            "SEC07 schema validation failed. Stop application writers, back up both "
            "databases and retry init-db; no votes were deleted."
        ) from error
    # SEC18 — Add only to a compatible anonymous schema; never bypass SEC07's
    # explicit legacy upgrade or fabricate receipts for historical ballots.
    try:
        ensure_receipt_schema()
    except ReceiptUpgradeConflict as error:
        raise click.ClickException(str(error)) from error
    except SQLAlchemyError:
        raise click.ClickException('SEC18 receipt schema upgrade failed; no votes were deleted.') from None
    # SEC-09 — Add the separate authorisation table through normal init-db.
    # No ALTER/rewrite/backfill of users, reviews, participation or ballots, and
    # no authorisations inferred from historical votes. Keep legacy gates above.
    db.create_all()


# Clearly fake local demonstration credentials; never use for real accounts.
DEMO_ACCOUNTS = (
    ("demo-admin", "DEMO-ONLY-admin", "admin"),
    ("demo-voter1", "DEMO-ONLY-voter1", "voter"),
    ("demo-voter2", "DEMO-ONLY-voter2", "voter"),
    # SEC-01 — This valid account deliberately has no authoritative registry link.
    ("demo-voter3", "DEMO-ONLY-voter3", "voter"),
)
DEMO_ELECTION_TITLE = "Demo: Student Representative"

# SEC-01 — Fake registry scenarios, not account credentials or real citizen data.
# Mappings are provisioned below; the voter workflow independently checks them.
DEMO_ELECTORS = (
    ("DEMO-ELECTOR-001", True, True, True, "Synthetic sample-election eligibility"),
    ("DEMO-ELECTOR-002", True, True, False, "Not eligible for the synthetic sample election"),
    ("DEMO-ELECTOR-003", False, True, True, "Inactive synthetic elector; activity must be checked separately"),
    ("DEMO-ELECTOR-004", True, True, False, "Unclaimed synthetic card; requires administrator approval"),
    ("DEMO-ELECTOR-005", True, True, False, "Unclaimed synthetic card; requires administrator approval"),
) + tuple(
    (reference, reference != "DEMO-ELECTOR-021", reference != "DEMO-ELECTOR-020", False,
     "Synthetic record; age/citizenship checks and election approval required")
    for reference in DEMO_CITIZEN_DETAILS if int(reference[-3:]) > 5
)

# SEC-01 — Public DEMO-ONLY codes for the coursework, never real credentials.
# Only salted hashes are written to the registry. Missing codes are provisioned
# once; reseeding must not replace an existing verification credential.
DEMO_CARD_CODES = {
    reference: f"DEMO-ONLY-card-{reference[-3:]}" for reference, *_ in DEMO_ELECTORS
}


# SEC-01 — Explicit simulated account links, never inferred from a login cookie,
# client eligibility flag, or a coincidentally matching account/elector ID.
DEMO_VOTER_LINKS = {
    "demo-voter1": "DEMO-ELECTOR-001",
    "demo-voter2": "DEMO-ELECTOR-002",
}


@lru_cache(maxsize=len(DEMO_CITIZEN_DETAILS))
def _demo_card_hash(reference):
    # SEC-01 — Cache only fixed public DEMO codes across isolated demo databases
    # in one process. Real/user-supplied credentials never use this cache. Each
    # reference receives its own randomly salted hash; reseeding preserves it.
    return generate_password_hash(DEMO_CARD_CODES[reference])


def seed_demo_registry(election_id):
    """SEC-01 — Seed separate authoritative demo data without resetting decisions."""
    for reference, active, enrolled, eligible, reason in DEMO_ELECTORS:
        elector = db.session.get(SyntheticElector, reference)
        if elector is None:
            db.session.add(SyntheticElector(reference=reference, active=active, enrolled=enrolled))
        if db.session.get(SyntheticCitizenProfile, reference) is None:
            name, birth_date, citizen = DEMO_CITIZEN_DETAILS[reference]
            db.session.add(SyntheticCitizenProfile(
                elector_reference=reference, full_name=name,
                date_of_birth=birth_date, is_citizen=citizen,
            ))
        if db.session.get(ElectorVerificationCredential, reference) is None:
            credential = ElectorVerificationCredential(elector_reference=reference)
            credential.verification_code_hash = _demo_card_hash(reference)
            db.session.add(credential)
        decision = db.session.scalar(db.select(ElectionEligibility).where(
            ElectionEligibility.elector_reference == reference,
            ElectionEligibility.election_id == election_id,
        ))
        if decision is None:
            db.session.add(ElectionEligibility(
                elector_reference=reference, election_id=election_id,
                eligible=eligible, reason=reason,
            ))
    db.session.commit()


def seed_demo_data():
    for username, password, role in DEMO_ACCOUNTS:
        user = db.session.scalar(db.select(User).where(User.username == username))
        if user is None:
            user = User(username=username, role=role)
            user.set_password(password)
            db.session.add(user)
    db.session.flush()
    admin = db.session.scalar(db.select(User).where(User.username == "demo-admin"))
    election = db.session.scalar(db.select(Election).where(
        Election.title == DEMO_ELECTION_TITLE, Election.created_by == admin.id
    ))
    if election is None:
        election = Election(title=DEMO_ELECTION_TITLE,
                            description="Rank all fictional student representative candidates from first to last preference.",
                            status="open", creator=admin)
        db.session.add(election)
        for order, name in enumerate(("Alex Example", "Blair Example", "Casey Example"), 1):
            db.session.add(Candidate(election=election, name=name,
                                    description="Fictional demonstration candidate.", display_order=order))
    # SEC-01 — Seed only missing demo mappings; repeated startup must not undo
    # a server-side reassignment. Self-registration verifies a card separately
    # and never grants election approval.
    for username, reference in DEMO_VOTER_LINKS.items():
        voter = db.session.scalar(db.select(User).where(User.username == username))
        if voter.role == "voter" and db.session.get(VoterRegistryLink, voter.id) is None:
            db.session.add(VoterRegistryLink(user=voter, elector_reference=reference))
    db.session.commit()
    # SEC-01 — Use the persisted sample election's actual ID, never assume ID 1.
    seed_demo_registry(election.id)
    # SEC-01 — Bootstrap only the documented eligible demonstration voter.
    # Keep an existing review (including revocation) untouched on every restart.
    voter = db.session.scalar(db.select(User).where(User.username == "demo-voter1"))
    link = db.session.get(VoterRegistryLink, voter.id)
    if (link is not None and link.elector_reference == DEMO_VOTER_LINKS["demo-voter1"]
            and db.session.get(VoterElectionApproval, (voter.id, election.id)) is None):
        db.session.add(VoterElectionApproval(
            user_id=voter.id, election_id=election.id,
            elector_reference=link.elector_reference, approved=True, reviewed_by=admin.id,
        ))
        db.session.commit()


def register_commands(app):
    from .recovery_cli import backup
    app.cli.add_command(backup)
    @app.cli.command("encrypt-storage")
    @click.option("--destination", required=True, type=click.Path(path_type=Path, file_okay=False),
                  help="New directory for the separate encrypted pair. Never overwrite source files.")
    @click.option("--apply", is_flag=True, help="Create encrypted copies after verification; default checks only.")
    @click.option("--writers-stopped", is_flag=True, help="Confirm all writers are stopped through manual cutover.")
    def encrypt_storage(destination, apply, writers_stopped):
        """SEC11: verify plaintext sources and optionally export encrypted copies offline."""
        from .services.storage_migration import StorageMigrationError, migrate_encrypted_storage
        try:
            result = migrate_encrypted_storage(destination, apply=apply, writers_stopped=writers_stopped)
        except StorageMigrationError as error:
            raise click.ClickException(str(error)) from None
        if result.state == "checked":
            click.echo("SEC11: both source stores and existing integrity evidence verified. No copies created. "
                       "Back up both stores and stop writers before --apply --writers-stopped.")
        else:
            click.echo("SEC11: both encrypted copies verified; VERIFIED.json marks the completed pair. "
                       "Sources retained. Keep writers stopped and configure BOTH database URLs for manual cutover. "
                       "Do not enable automatic creation or discard source backups.")

    @app.cli.command("check-db-integrity")
    def check_db_integrity():
        """SEC-19: read-only SQLite structure and foreign-key checks on both stores."""
        from .services.database_resilience import check_database_integrity
        results = check_database_integrity()
        for label, ok in results.items():
            click.echo(f"{label}: {'ok' if ok else 'FAILED'}")
        if not all(results.values()):
            raise click.ClickException("Database integrity verification failed.")

    @app.cli.command("init-db")
    @click.option("--reset", is_flag=True, help="Delete application and synthetic registry data; recreate tables.")
    def init_db(reset):
        """Create missing database tables; preserve existing data by default."""
        if reset:
            click.confirm("Delete all local application and synthetic registry data?", abort=True)
            # SEC-01 — Reset both database binds together so old election IDs
            # cannot remain associated with unrelated newly created elections.
            db.drop_all()
        _prepare_database()
        click.echo("Database initialized.")

    @app.cli.command('migrate-sec07')
    @click.option('--apply', is_flag=True,
                  help='Convert verified legacy v2 ballots; default only checks. Stop writers and back up both stores first.')
    def migrate_sec07(apply):
        """Explicit offline ballot minimisation; never part of normal startup."""
        from .services.ballot_migration import BallotMigrationError, migrate_ballot_storage
        from .services.ballot_integrity import BallotIntegrityConfigurationError
        try:
            result = migrate_ballot_storage(apply=apply)
        except BallotMigrationError as error:
            raise click.ClickException(str(error)) from None
        except BallotIntegrityConfigurationError:
            raise click.ClickException('SEC08 key configuration is unavailable; nothing was migrated.') from None
        except (SQLAlchemyError, audit.AuditLogError, ValueError, TypeError, KeyError, UnicodeError):
            raise click.ClickException('SEC07 verification or conversion failed; all changes rolled back.') from None
        if result.state == 'already-current':
            click.echo('SEC07 schema is already current; no conversion performed. Use verify-ballots to check data.')
        elif result.state == 'checked':
            click.echo(f'Verified {result.ballots} legacy ballots across {result.elections} elections. '
                       'No changes made. After backups and stopping writers, use --apply to convert.')
        else:
            click.echo(f'Migrated and verified {result.ballots} ballots across {result.elections} elections. '
                       'Participation preserved; pending reviews cleared. Run init-db and verify-ballots before restarting.')

    @app.cli.command("seed-demo")
    def seed_demo():
        """Add demo records without resetting existing accounts/elections/votes."""
        _prepare_database()
        seed_demo_data()
        click.echo("Demo data ready. DEMO-ONLY credentials:")
        for username, password, _ in DEMO_ACCOUNTS:
            click.echo(f"  {username} / {password}")
        click.echo("Synthetic SEC-01 registry ready: voter1 eligible, voter2 ineligible, voter3 unmapped.")
        click.echo(f"{len(DEMO_CITIZEN_DETAILS)} fictional citizen profiles ready; inspect citizen_registry_overview.")
        click.echo("Existing demo records are preserved; see README.md.")

    @app.cli.command("audit-verify")
    def audit_verify():
        """SEC12: check the audit log hash chain. Exits with code 1 if tampering is found."""
        result = audit.verify_chain()
        if result.ok:
            click.echo(f"Audit log OK: {result.checked} entries verified.")
            return
        from .security.events import emit
        emit("audit.chain_verification_failed", "chain_verification_failed", 409)
        click.echo(f"Audit log FAILED: {len(result.problems)} problem(s) found in {result.checked} entries.")
        for problem in result.problems:
            click.echo(f"  - {problem}")
        raise SystemExit(1)

    @app.cli.command("mfa-reset")
    @click.argument("username")
    @click.option("--yes", is_flag=True, help="Do not ask for confirmation.")
    def mfa_reset(username, yes):
        """SEC03: remove a user's authenticator so they set it up again at next login."""
        user = db.session.scalar(db.select(User).where(User.username == username))
        if user is None:
            click.echo(f"No user called {username}.")
            raise SystemExit(1)
        credential = db.session.scalar(db.select(MfaCredential).where(MfaCredential.user_id == user.id))
        if credential is None:
            click.echo(f"{username} does not have MFA set up.")
            return
        if not yes:
            click.confirm(f"Remove MFA for {username}? They will scan a new QR code at next login.", abort=True)
        db.session.delete(credential)
        audit.record("mfa.reset", actor=None, target_type="user", target_id=user.id,
                     details={"username": username, "source": "cli"})
        db.session.commit()
        click.echo(f"MFA removed for {username}. A new QR code will be shown at their next login.")

    @app.cli.command("create-admin")
    @click.argument("username")
    @click.password_option(help="Password for the new administrator.")
    def create_admin(username, password):
        """SEC13: add another administrator (needed to approve status changes)."""
        if not username or len(username) > 80:
            click.echo("Username must be 1 to 80 characters.")
            raise SystemExit(1)
        from .services.passwords import password_errors
        if errors := password_errors(password, username):
            click.echo(" ".join(errors))
            raise SystemExit(1)
        if db.session.scalar(db.select(User).where(User.username == username)) is not None:
            click.echo(f"A user called {username} already exists.")
            raise SystemExit(1)
        user = User(username=username, role="admin")
        user.set_password(password)
        db.session.add(user)
        db.session.flush()
        audit.record("user.create_admin", actor=None, target_type="user", target_id=user.id,
                     details={"username": username, "source": "cli"})
        db.session.commit()
        click.echo(f"Administrator {username} created. They will set up MFA at their first login.")

    @app.cli.command("verify-ballots")
    @click.option("--election-id", type=click.IntRange(min=1), default=None,
                  help="Check one election; omitted means all elections.")
    def verify_ballots(election_id):
        """Verify stored SEC08 evidence and audit detected failures; never repair it."""
        from sqlalchemy.exc import SQLAlchemyError
        from .services.ballot_integrity import BallotIntegrityConfigurationError
        from .services.ballot_verification import StoredBallotIntegrityError, load_verified_election_ballots
        try:
            query = db.select(Election.id).order_by(Election.id)
            if election_id is not None:
                query = query.where(Election.id == election_id)
            identifiers = list(db.session.scalars(query))
            db.session.rollback()
        except SQLAlchemyError:
            audit.security_failure("integrity.verification_unavailable", "configuration_or_storage_unavailable",
                                   status=503, persist=False)
            raise click.ClickException("Ballot verification store is unavailable.") from None
        if election_id is not None and not identifiers:
            raise click.ClickException("Election not found.")
        failures = 0
        for identifier in identifiers:
            try:
                load_verified_election_ballots(identifier)
            except StoredBallotIntegrityError:
                failures += 1
                saved = audit.security_failure("integrity.stored_ballot_failed", "verification_failed",
                                               election_id=identifier, status=409)
                click.echo(f"Election {identifier}: integrity failure detected; "
                           + ("audit event saved." if saved else "audit unavailable; server event emitted."))
            except (BallotIntegrityConfigurationError, SQLAlchemyError) as error:
                failures += 1
                audit.security_failure("integrity.verification_unavailable", "configuration_or_storage_unavailable",
                                       election_id=identifier, status=503,
                                       persist=not isinstance(error, SQLAlchemyError))
                click.echo(f"Election {identifier}: verification unavailable.")
            else:
                db.session.rollback()
                click.echo(f"Election {identifier}: stored ballot verification passed.")
        click.echo(f"Checked {len(identifiers)} elections; {failures} failed or unavailable.")
        if failures:
            raise click.ClickException("Stored ballot verification did not pass.")
