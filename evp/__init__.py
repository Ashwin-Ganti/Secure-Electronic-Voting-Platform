from pathlib import Path

from flask import Flask, flash, g, redirect, render_template, request, session, url_for

from .config import Config
from .extensions import db


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)
    if test_config is not None:
        app.config.update(test_config)
    if not app.config.get("SECRET_KEY"):
        raise RuntimeError("Set SECRET_KEY in your environment or .env; see README.md.")
    # SEC10: intercept plaintext before Flask session/authentication/DB handlers.
    from .security.transport import init_app as init_transport
    init_transport(app)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    db.init_app(app)

    from .models import User
    from .auth.routes import bp as auth_bp
    from .admin.routes import bp as admin_bp
    from .voter.routes import bp as voter_bp
    from .cli import register_commands
    from .services.forms import csrf_token
    from .services import mfa, passwords

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(voter_bp)
    register_commands(app)
    app.jinja_env.globals["registry_csrf_token"] = csrf_token
    app.jinja_env.globals.update(password_min_length=passwords.MIN_LENGTH,
                                password_max_length=passwords.MAX_LENGTH)

    @app.before_request
    def load_user():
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
        # Password policy — Enforce the update on GET and POST centrally, not
        # merely by hiding dashboard links or trusting a client session flag.
        if (passwords.needs_password_change(g.user)
                and request.endpoint not in {"auth.change_password", "auth.logout"}):
            return redirect(url_for("auth.change_password"))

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

    return app
