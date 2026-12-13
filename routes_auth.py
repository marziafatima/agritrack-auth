"""AgriTrack - Sign Up, Sign In, Log out, Dashboard and My Profile pages."""
import logging

from flask import flash, redirect, render_template, request, session, url_for
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from app_security import FAILED_LOGINS, is_locked_out, login_required, register_failed_login
from db_models import DUMMY_HASH, User, db
from form_checks import validate_profile, validate_registration

log = logging.getLogger("agritrack")  # security events are written here (never passwords)


def home():
    """Send the visitor to the dashboard or the login page."""
    return redirect(url_for("dashboard") if session.get("uid") else url_for("login"))


def register():
    """Create a new Pending account after checking the form."""
    errors, form = {}, {}
    if request.method == "POST":
        errors, form = validate_registration(request.form)
        if not errors and User.query.filter_by(username=form["username"]).first():
            errors["username"] = "This username is already taken"
        if not errors:
            db.session.add(User(password_hash=generate_password_hash(request.form["password"]),
                                status="Pending", **form))
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                errors["username"] = "This username is already taken"
            else:
                flash("Account created. It will work after the Admin verifies it.", "success")
                return redirect(url_for("login"))
    return render_template("register.html", errors=errors, form=form)


def login():
    """Check the username and password, then log the user in."""
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        if is_locked_out(username):
            log.warning("Login blocked (too many wrong attempts) for username %r", username)
            flash("Too many wrong attempts. Please try again in 5 minutes.", "danger")
            return render_template("login.html")
        user = User.query.filter_by(username=username).first()
        ok = check_password_hash(user.password_hash if user else DUMMY_HASH, password)
        if not user or not ok:
            register_failed_login(username)
            log.warning("Failed login for username %r", username)
            flash("Wrong username or password", "danger")
        elif user.status == "Pending":
            flash("Your account is waiting for Admin verification", "warning")
        elif user.status == "Blocked":
            flash("Your account is blocked. Contact Admin", "danger")
        else:
            FAILED_LOGINS.pop(username, None)
            log.info("Login OK for username %r", username)
            session.clear()
            session["uid"] = user.id
            session.permanent = True
            return redirect(url_for("admin" if user.role == "Admin" else "dashboard"))
    return render_template("login.html")


@login_required()
def dashboard(user):
    """Show the welcome page for the logged-in user."""
    return render_template("dashboard.html", user=user)


@login_required()
def profile(user):
    """Let the user update name, phone and location (username and role cannot be changed)."""
    errors = {}
    form = dict(name=user.name, phone=user.phone, location=user.location)
    if request.method == "POST":
        errors, cleaned = validate_profile(request.form)
        if not errors:
            user.name, user.phone, user.location = cleaned["name"], cleaned["phone"], cleaned["location"]
            db.session.commit()
            flash("Profile updated", "success")
            return redirect(url_for("profile"))
        form = dict(name=request.form.get("name", ""), phone=request.form.get("phone", ""),
                    location=request.form.get("location", ""))
    back = url_for("admin" if user.role == "Admin" else "dashboard")
    return render_template("profile.html", user=user, errors=errors, form=form, back=back)


def logout():
    """Log the user out and return to the login page."""
    session.clear()
    return redirect(url_for("login"))


def init_routes(app):
    """Add the account pages to the app."""
    both = ["GET", "POST"]
    app.add_url_rule("/", "home", home)
    app.add_url_rule("/register", "register", register, methods=both)
    app.add_url_rule("/login", "login", login, methods=both)
    app.add_url_rule("/dashboard", "dashboard", dashboard)
    app.add_url_rule("/profile", "profile", profile, methods=both)
    app.add_url_rule("/logout", "logout", logout, methods=["POST"])
