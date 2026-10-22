"""SEC-20 — Local operator CLI; no new public recovery HTTP endpoints."""

import json

import click
from flask.cli import with_appcontext

from .services.recovery import (
    RecoveryError, create_recovery_set, list_recovery_sets, verify_recovery_set,
)


@click.group()
def backup():
    """Create, list and verify sensitive paired SQLite recovery sets."""


def _run(operation, *args):
    try:
        return operation(*args)
    except RecoveryError as error:
        raise click.ClickException(str(error)) from None


@backup.command("create")
@with_appcontext
def create():
    """Create a complete, verified recovery set of both managed stores."""
    manifest = _run(create_recovery_set)
    click.echo(manifest["recovery_id"])


@backup.command("list")
@with_appcontext
def list_sets():
    """List recovery IDs and verification status as JSON (no row data)."""
    click.echo(json.dumps(_run(list_recovery_sets), indent=2))


@backup.command("verify")
@click.argument("recovery_id")
@with_appcontext
def verify(recovery_id):
    """Verify the manifest, both checksums and both SQLite databases."""
    _run(verify_recovery_set, recovery_id)
    click.echo(f"{recovery_id}: verified (both databases).")
