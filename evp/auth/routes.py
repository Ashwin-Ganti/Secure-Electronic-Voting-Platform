import time
from functools import wraps

from flask import Blueprint, abort, flash, g, redirect, render_template, request, session, url_for
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from ..extensions import db
from ..models import User
from ..services import audit, mfa, password_reset, passwords, sessions
from ..services.forms import protected_form
from ..services.registry import RegistryValidationError, link_voter_card
from ..services.session_guard import revoke_current_session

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
            # SEC03: a session is only valid if MFA was completed.
            if mfa.requires_mfa(g.user) and not session.get("mfa_verified"):
                session.clear()
                return redirect(url_for("auth.login"))
            return view(*args, **kwargs)
        # SEC-05 — Let the central guard recognize role-protected endpoints.
        wrapped.required_session_role = role
        return wrapped
    return decorate


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db.session.scalar(db.select(User).where(User.username == username))
        if user is not None and user.check_password(password):
            try:
                # SEC-05 — A new login retires this browser's prior server record
                # before entering MFA. Copied old cookies cannot skip that step.
                revoke_current_session()
                # Password policy — Assess verified input, never infer strength
                # from a stored hash or trust a submitted compliance flag.
                passwords.assess_password(user, password)
                session.clear()
                if mfa.requires_mfa(user):
                    # SEC03: reuse existing MFA; no authenticated row exists yet.
                    session["pending_user_id"] = user.id
                    session["pending_since"] = int(time.time())
                    session["mfa_attempts"] = 0
                    audit.record("auth.password", actor=user, details={"mfa": "required"}, commit=True)
                    return redirect(url_for("auth.mfa_verify"))
                return _start_session(user)
            except (SQLAlchemyError, audit.AuditLogError, sessions.SessionPolicyConfigurationError):
                db.session.rollback()
                session.clear()
                return "Your session could not be established. Please try again later.", 503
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


def _start_session(user, *, mfa_verified=False):
    # Password policy — A weak credential authenticates only far enough to
    # replace it. The application-wide guard blocks all operational routes.
    session.clear()
    session["user_id"] = user.id
    session["credential_version"] = passwords.credential_digest(user)
    if mfa_verified:
        session["mfa_verified"] = True
    try:
        # SEC-05 — Existing password/MFA authentication must finish before an
        # authoritative inactivity record is created. Pending MFA has no row.
        session["auth_session_token"] = sessions.start_session(user.id)
        audit.record("auth.login", actor=user, details={"mfa": True} if mfa_verified else None)
        db.session.commit()
    except (SQLAlchemyError, audit.AuditLogError, sessions.SessionPolicyConfigurationError):
        db.session.rollback()
        session.clear()
        return "Your session could not be established. Please try again later.", 503
    if passwords.needs_password_change(user):
        return redirect(url_for("auth.change_password"))
    return redirect(url_for(f"{user.role}.dashboard"))


def _finish_login(user):
    # SEC03 — Complete MFA before even a required password-change session.
    return _start_session(user, mfa_verified=True)


@bp.route("/password", methods=["GET", "POST"])
@protected_form
def change_password():
    if g.user is None:
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirmation = request.form.get("confirm_password", "")
        # Password policy — Require the current credential and a session CSRF
        # token; never let a submitted user ID select whose password is changed.
        if not g.user.check_password(current):
            flash("The current password is incorrect.", "danger")
        elif new != confirmation:
            flash("Passwords do not match.", "danger")
        elif errors := passwords.password_errors(new, g.user.username):
            for error in errors:
                flash(error, "danger")
        elif g.user.check_password(new):
            flash("Choose a password different from your current password.", "danger")
        else:
            try:
                # SEC-05 — Retire the current record in the password transaction;
                # other browsers remain rejected by the existing credential digest.
                revoke_current_session()
                g.user.set_password(new)
                passwords.assess_password(g.user, new)
                audit.record("auth.password_change", actor=g.user, target_type="user", target_id=g.user.id)
                db.session.commit()
            except SQLAlchemyError:
                db.session.rollback()
                abort(503, description="Your password could not be updated. Please try again later.")
            # Password policy — Old sessions are bound to the previous hash and
            # will be rejected. Reauthenticate using the existing MFA policy.
            session.clear()
            flash("Password updated. Please log in with your new password.", "success")
            return redirect(url_for("auth.login"))
    return render_template("auth/change_password.html", required=passwords.needs_password_change(g.user))


@bp.route("/forgot-password", methods=["GET", "POST"])
@protected_form
def forgot_password():
    # FEA-005: logged-in users already have the normal Update password page.
    if g.user is not None:
        return redirect(url_for("auth.change_password"))
    if request.method == "POST":
        try:
            password_reset.reset_password(request.form.get("username", ""), request.form.get("code", ""),
                                          request.form.get("new_password", ""),
                                          request.form.get("confirm_password", ""))
        except password_reset.PasswordResetError as error:
            flash(str(error), "danger")
        except (SQLAlchemyError, audit.AuditLogError):
            db.session.rollback()
            abort(503, description="Your password could not be reset. Please try again later.")
        else:
            session.clear()
            flash("Password reset. Please log in with your new password and your next authenticator code.",
                  "success")
            return redirect(url_for("auth.login"))
    return render_template("auth/forgot_password.html")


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
        elif errors := passwords.password_errors(password, username):
            for error in errors:
                flash(error, "danger")
        else:
            # SEC-01 — Verified registration: create the account and link only
            # after checking the synthetic card's separate hashed credential.
            # Roll back both on failure; never create an election approval here.
            user = User(username=username, role="voter")
            user.set_password(password)
            db.session.add(user)
            try:
                db.session.flush()
                passwords.assess_password(user, password)
                link_voter_card(user, user, request.form.get("elector_reference", ""),
                                request.form.get("verification_code", ""), require_name_match=True)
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
        try:
            # SEC-05 — Clearing a cookie alone leaves copied cookies usable.
            revoke_current_session()
            audit.record("auth.logout")
            db.session.commit()
        except (SQLAlchemyError, audit.AuditLogError):
            db.session.rollback()
            session.clear()
            return "Your session could not be closed. Please sign in again.", 503
    session.clear()
    return redirect(url_for("auth.login"))
