from pathlib import Path

from flask import Flask, g, redirect, render_template, session, url_for

from .config import Config
from .extensions import db


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)
    if test_config is not None:
        app.config.update(test_config)
    if not app.config.get("SECRET_KEY"):
        raise RuntimeError("Set SECRET_KEY in your environment or .env; see README.md.")
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    db.init_app(app)

    from .models import User
    from .auth.routes import bp as auth_bp
    from .admin.routes import bp as admin_bp
    from .voter.routes import bp as voter_bp
    from .cli import register_commands
    from .services.forms import csrf_token

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(voter_bp)
    register_commands(app)
    app.jinja_env.globals["registry_csrf_token"] = csrf_token

    @app.before_request
    def load_user():
        user_id = session.get("user_id")
        g.user = db.session.get(User, user_id) if user_id is not None else None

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

    return app
