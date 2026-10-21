"""SEC-01 — CSRF tokens for registration, card linking and eligibility review.

These forms can bind an identity or grant ballot access, so require a token
from the same browser session before changing state. This helper is scoped to
the new workflow; it does not retrofit unrelated baseline forms.
"""

import hmac
import secrets
from functools import wraps

from flask import abort, request, session


def csrf_token():
    if "registry_csrf" not in session:
        session["registry_csrf"] = secrets.token_urlsafe(32)
    return session["registry_csrf"]


def protected_form(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if request.method == "POST":
            expected = session.get("registry_csrf", "")
            submitted = request.form.get("csrf_token", "")
            if (not expected or not submitted.isascii() or len(submitted) > 128
                    or not hmac.compare_digest(expected, submitted)):
                abort(403, description="The form expired or could not be verified. Reload the page and try again.")
        return view(*args, **kwargs)
    return wrapped
