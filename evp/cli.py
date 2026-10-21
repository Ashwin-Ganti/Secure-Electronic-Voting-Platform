import click

from .extensions import db
from .models import Candidate, Election, User
from .services.audit import verify_chain

# Clearly fake local demonstration credentials; never use for real accounts.
DEMO_ACCOUNTS = (
    ("demo-admin", "DEMO-ONLY-admin", "admin"),
    ("demo-voter1", "DEMO-ONLY-voter1", "voter"),
    ("demo-voter2", "DEMO-ONLY-voter2", "voter"),
)
DEMO_ELECTION_TITLE = "Demo: Student Representative"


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
    db.session.commit()


def register_commands(app):
    @app.cli.command("init-db")
    @click.option("--reset", is_flag=True, help="Delete all existing data and recreate tables.")
    def init_db(reset):
        """Create missing database tables; preserve existing data by default."""
        if reset:
            click.confirm("Delete all local election, account and vote data?", abort=True)
            db.drop_all()
        db.create_all()
        click.echo("Database initialized.")

    @app.cli.command("seed-demo")
    def seed_demo():
        """Add demo records without resetting existing accounts/elections/votes."""
        db.create_all()
        seed_demo_data()
        click.echo("Demo data ready. DEMO-ONLY credentials:")
        for username, password, _ in DEMO_ACCOUNTS:
            click.echo(f"  {username} / {password}")
        click.echo("Existing demo records are preserved; see README.md.")

    @app.cli.command("audit-verify")
    def audit_verify():
        """SEC12: check the audit log hash chain. Exits with code 1 if tampering is found."""
        result = verify_chain()
        if result.ok:
            click.echo(f"Audit log OK: {result.checked} entries verified.")
            return
        click.echo(f"Audit log FAILED: {len(result.problems)} problem(s) found in {result.checked} entries.")
        for problem in result.problems:
            click.echo(f"  - {problem}")
        raise SystemExit(1)
