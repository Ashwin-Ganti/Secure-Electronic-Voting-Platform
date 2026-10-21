import time
from functools import wraps

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from ..extensions import db
from ..models import User
from ..services import audit, mfa
from ..services.forms import protected_form
from ..services.registry import RegistryValidationError, link_voter_card

bp = Blueprint("auth", __name__)

# SEC03: how long a user has to enter their code after the password, and how many
# wrong codes are allowed before they must enter the password again.
PENDING_MFA_SECONDS = 300
MAX_MFA_ATTEMPTS = 5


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
            # SEC03: a privileged session is only valid if MFA was completed.
            if mfa.requires_mfa(g.user) and not session.get("mfa_verified"):
                session.clear()
                return redirect(url_for("auth.login"))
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
            if mfa.requires_mfa(user):
                # SEC03: the password alone does not log an admin in.
                session["pending_user_id"] = user.id
                session["pending_since"] = int(time.time())
                session["mfa_attempts"] = 0
                audit.record("auth.password", actor=user, details={"mfa": "required"}, commit=True)
                return redirect(url_for("auth.mfa_verify"))
            session["user_id"] = user.id
            audit.record("auth.login", actor=user, commit=True)
            return redirect(url_for(f"{user.role}.dashboard"))
        # SEC12: failed logins are logged with the username tried, never the password.
        audit.record("auth.login", "failure", actor=None, details={"username": username[:80]}, commit=True)
        flash("Invalid username or password.", "danger")
    return render_template("auth/login.html")



def _pending_user():
    """Return the user waiting to enter an MFA code, or None if there is none or it expired."""
    user_id = session.get("pending_user_id")
    if user_id is None or time.time() - session.get("pending_since", 0) > PENDING_MFA_SECONDS:
        return None
    return db.session.get(User, user_id)


def _finish_login(user):
    # New session after MFA, so nothing from the pending login is carried over.
    session.clear()
    session["user_id"] = user.id
    session["mfa_verified"] = True
    audit.record("auth.login", actor=user, details={"mfa": True})
    db.session.commit()
    return redirect(url_for(f"{user.role}.dashboard"))


def _wrong_code(user, stage):
    attempts = session.get("mfa_attempts", 0) + 1
    session["mfa_attempts"] = attempts
    audit.record("auth.mfa", "failure", actor=user, details={"stage": stage, "attempt": attempts},
                 commit=True)
    if attempts >= MAX_MFA_ATTEMPTS:
        session.clear()
        flash("Too many incorrect codes. Please log in again.", "danger")
        return redirect(url_for("auth.login"))
    flash("Incorrect or expired code. Please try again.", "danger")
    return redirect(request.path)


@bp.route("/mfa", methods=["GET", "POST"])
def mfa_verify():
    user = _pending_user()
    if user is None:
        session.clear()
        flash("Please log in again.", "warning")
        return redirect(url_for("auth.login"))
    credential = mfa.get_credential(user)
    if credential is None or not credential.confirmed:
        return redirect(url_for("auth.mfa_setup"))
    if request.method == "POST":
        if mfa.verify_code(credential, request.form.get("code")):
            return _finish_login(user)
        return _wrong_code(user, "login")
    return render_template("auth/mfa_verify.html")


@bp.route("/mfa/setup", methods=["GET", "POST"])
def mfa_setup():
    user = _pending_user()
    if user is None:
        session.clear()
        flash("Please log in again.", "warning")
        return redirect(url_for("auth.login"))
    credential = mfa.start_enrolment(user)
    if credential.confirmed:
        return redirect(url_for("auth.mfa_verify"))
    if request.method == "POST":
        if mfa.verify_code(credential, request.form.get("code")):
            credential.confirmed = True
            audit.record("auth.mfa_enrol", actor=user)
            return _finish_login(user)
        return _wrong_code(user, "setup")
    return render_template("auth/mfa_setup.html", qr_svg=mfa.qr_code_svg(user, credential.secret),
                           secret=credential.secret)


@bp.route("/register", methods=["GET", "POST"])
@protected_form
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
            # SEC-01 — Verified registration: create the account and link only
            # after checking the synthetic card's separate hashed credential.
            # Roll back both on failure; never create an election approval here.
            user = User(username=username, role="voter")
            user.set_password(password)
            db.session.add(user)
            try:
                db.session.flush()
                link_voter_card(user, user, request.form.get("elector_reference", ""),
                                request.form.get("verification_code", ""))
                audit.record("auth.register", actor=user, target_type="user", target_id=user.id)
                db.session.commit()
            except RegistryValidationError as error:
                db.session.rollback()
                flash(str(error), "danger")
            except IntegrityError:
                db.session.rollback()
                # Another registration may have claimed the username meanwhile.
                if db.session.scalar(db.select(User).where(User.username == username)) is not None:
                    flash("That username is already in use.", "danger")
                else:
                    flash("Card details could not be verified or the card is already linked.", "danger")
            except SQLAlchemyError:
                db.session.rollback()
                abort(503, description="Registration could not be completed. Please try again later.")
            else:
                flash("Voter account created. Please log in. An administrator must approve your election eligibility.", "success")
                return redirect(url_for("auth.login"))
    return render_template("auth/register.html")


@bp.post("/logout")
def logout():
    if g.user is not None:
        audit.record("auth.logout", commit=True)
    session.clear()
    return redirect(url_for("auth.login"))
