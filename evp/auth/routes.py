from functools import wraps

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for
from sqlalchemy.exc import IntegrityError

from ..extensions import db
from ..models import User
from ..services import audit

bp = Blueprint("auth", __name__)


def role_required(role):
    def decorate(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("auth.login"))
            if g.user.role != role:
                # SEC12: record attempts to use pages outside the user's role.
                audit.record("access.denied", "denied", details={"path": request.path, "required_role": role},
                             commit=True)
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorate


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db.session.scalar(db.select(User).where(User.username == username))
        if user is not None and user.check_password(password):
            session.clear()
            session["user_id"] = user.id
            audit.record("auth.login", actor=user, commit=True)
            return redirect(url_for(f"{user.role}.dashboard"))
        # SEC12: failed logins are logged with the username tried, never the password.
        audit.record("auth.login", "failure", actor=None, details={"username": username[:80]}, commit=True)
        flash("Invalid username or password.", "danger")
    return render_template("auth/login.html")


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        if not username or len(username) > 80:
            flash("Enter a username of 1–80 characters.", "danger")
        elif not password:
            flash("Enter a password.", "danger")
        elif password != confirm_password:
            flash("Passwords do not match.", "danger")
        elif db.session.scalar(db.select(User).where(User.username == username)) is not None:
            flash("That username is already in use.", "danger")
        else:
            user = User(username=username, role="voter")
            user.set_password(password)
            db.session.add(user)
            try:
                db.session.flush()
                audit.record("auth.register", actor=user, target_type="user", target_id=user.id)
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                # Another registration may have claimed the username meanwhile.
                if db.session.scalar(db.select(User).where(User.username == username)) is None:
                    raise
                flash("That username is already in use.", "danger")
            else:
                flash("Voter account created. Please log in.", "success")
                return redirect(url_for("auth.login"))
    return render_template("auth/register.html")


@bp.post("/logout")
def logout():
    if g.user is not None:
        audit.record("auth.logout", commit=True)
    session.clear()
    return redirect(url_for("auth.login"))
