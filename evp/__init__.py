from pathlib import Path

from flask import Flask, flash, g, redirect, render_template, request, session, url_for

from .config import Config, voting_authorisation_ttl
from .extensions import db


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)
    if test_config is not None:
        app.config.update(test_config)
    if not app.config.get("SECRET_KEY"):
        raise RuntimeError("Set SECRET_KEY in your environment or .env; see README.md.")
    voting_authorisation_ttl(app.config)
    # SEC11 — Reject invalid storage configuration before creating engines/files.
    from .security.storage import StorageConfigurationError, configure_storage, verify_storage_engines
    storage_policy = configure_storage(app)
    # SEC10: intercept plaintext before Flask session/authentication/DB handlers.
    from .security.transport import init_app as init_transport
    init_transport(app)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    db.init_app(app)
    from .services.database_resilience import install_database_resilience
    install_database_resilience(app)
    verify_storage_engines(app, db, storage_policy)
    if app.config["TRUST_PROXY_HEADERS"]:
        # SEC10 requires the genuine TLS socket scheme, never proxy claims.
        if app.config["SEC10_TRANSPORT_MODE"] != "development":
            raise ValueError("TRUST_PROXY_HEADERS is only supported in development mode")
        # SEC-19 — Compose keeps Gunicorn internal; Nginx overwrites these two
        # headers. Preserve real-client audit/SEC14 attribution through one hop.
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=0,
                                x_port=0, x_prefix=0)

    from .models import User
    from .auth.routes import bp as auth_bp
    from .admin.routes import bp as admin_bp
    from .voter.routes import bp as voter_bp
    from .health import bp as health_bp
    from .cli import register_commands
    from .services.forms import csrf_token
    from .services import mfa, passwords
    from .services.session_guard import enforce_session, refresh_activity
    from .security.enforcement import enforce_route_permissions

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(voter_bp)
    app.register_blueprint(health_bp)
    register_commands(app)
    app.jinja_env.globals["registry_csrf_token"] = csrf_token
    app.jinja_env.globals.update(password_min_length=passwords.MIN_LENGTH,
                                password_max_length=passwords.MAX_LENGTH)
    app.after_request(refresh_activity)

    @app.before_request
    def load_user():
        g.session_activity = None  # SEC-05 — Activity markers belong to one request.
        # SEC-19 — Monitoring must work without authentication/database sessions
        # and must never refresh SEC-05 inactivity or produce auth audit writes.
        if request.endpoint in {"health.live", "health.ready"}:
            g.user = None
            return
        user_id = session.get("user_id")
        g.user = db.session.get(User, user_id) if user_id is not None else None
        if g.user is None or request.endpoint == "static":
            return
        # Password policy — Old/unbound sessions must reauthenticate so the
        # entered password can be assessed. Changing a hash invalidates sessions
        # issued for the previous credential, even in another browser.
        if ((mfa.requires_mfa(g.user) and not session.get("mfa_verified"))
                or session.get("credential_version") != passwords.credential_digest(g.user)):
            session.clear()
            g.user = None
            flash("Please log in again to verify your current credentials.", "warning")
            return redirect(url_for("auth.login"))
        # SEC-05 — Expire authenticated state before any protected view, CSRF
        # form handler, eligibility lookup or application mutation can execute.
        timeout_response = enforce_session()
        if timeout_response is not None or g.user is None:
            return timeout_response
        # Password policy — Enforce the update on GET and POST centrally, not
        # merely by hiding dashboard links or trusting a client session flag.
        if (passwords.needs_password_change(g.user)
                and request.endpoint not in {"auth.change_password", "auth.logout"}):
            g.session_activity = None  # A policy-denied request is not activity.
            return redirect(url_for("auth.change_password"))

    # SEC-04 — Every matched route/method is checked centrally, including new
    # endpoints without a decorator. Existing auth/session/password guards run
    # first; permission denial precedes CSRF parsing and privileged side effects.
    app.before_request(enforce_route_permissions)

    @app.get("/")
    def index():
        if g.user is None:
            return redirect(url_for("auth.login"))
        return redirect(url_for(f"{g.user.role}.dashboard"))

    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(503)
    def error_page(error):
        return render_template("error.html", error=error), error.code

    @app.errorhandler(500)
    def internal_error(error):
        from .services import audit
        audit.security_failure("application.error", "unhandled_error", status=500)
        # Avoid querying failed/expired ORM state through the shared navigation.
        return "The service encountered an unexpected error.", 500, {"Cache-Control": "no-store"}

    @app.errorhandler(StorageConfigurationError)
    def storage_unavailable(error):
        from .services import audit
        # A failed encrypted connection cannot provide a reliable audit store.
        # Emit sanitized evidence independently; do not query ORM navigation.
        audit.security_failure("integrity.verification_unavailable",
                               "configuration_or_storage_unavailable", status=503, persist=False)
        return "Protected storage is temporarily unavailable.", 503, {"Cache-Control": "no-store"}

    return app
