"""CSRF tokens for registry, password and ballot forms.

These forms can bind an identity, change credentials or grant ballot access, so require a token
from the same browser session before changing state. This helper is scoped to
these workflows; it does not retrofit unrelated baseline forms.
"""

import hmac
import secrets
from functools import wraps

from flask import abort, request, session


def csrf_token():
    if "registry_csrf" not in session:
        session["registry_csrf"] = secrets.token_urlsafe(32)
    return session["registry_csrf"]


def valid_ballot_csrf():
    """Supporting SEC-09 protection, separate from single-use authorisation."""
    expected = session.get('registry_csrf', '')
    submitted = request.form.getlist('csrf_token')
    return (bool(expected) and len(submitted) == 1 and submitted[0].isascii()
            and len(submitted[0]) <= 128 and hmac.compare_digest(expected, submitted[0]))


def protected_form(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if request.method == "POST":
            expected = session.get("registry_csrf", "")
            submitted = request.form.get("csrf_token", "")
            if (not expected or not submitted.isascii() or len(submitted) > 128
                    or not hmac.compare_digest(expected, submitted)):
                from . import audit
                audit.security_failure("security.csrf_rejected", "invalid_csrf", status=403)
                abort(403, description="The form expired or could not be verified. Reload the page and try again.")
        return view(*args, **kwargs)
    return wrapped
