"""AgriTrack - security: CSRF protection, login limit and role-based access."""
import secrets
import time
from functools import wraps

from flask import abort, redirect, request, session, url_for

from db_models import User, db

FAILED_LOGINS = {}  # username -> (wrong attempts, time of first wrong attempt)
MAX_ATTEMPTS = 5
LOCK_SECONDS = 300


def csrf_token():
    """Return the secret token that every form must send back."""
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


def check_csrf():
    """Reject any POST that does not carry the right CSRF token."""
    if request.method == "POST":
        token = session.get("_csrf")
        if not token or not secrets.compare_digest(request.form.get("_csrf", ""), token):
            abort(400)


def is_locked_out(username):
    """Return True if this username had too many wrong passwords in the last 5 minutes."""
    entry = FAILED_LOGINS.get(username)
    if not entry:
        return False
    count, start = entry
    if time.monotonic() - start >= LOCK_SECONDS:
        FAILED_LOGINS.pop(username, None)
        return False
    return count >= MAX_ATTEMPTS


def register_failed_login(username):
    """Count one more wrong password for this username."""
    entry = FAILED_LOGINS.get(username)
    if not entry or time.monotonic() - entry[1] >= LOCK_SECONDS:
        FAILED_LOGINS[username] = (1, time.monotonic())
    else:
        FAILED_LOGINS[username] = (entry[0] + 1, entry[1])


def login_required(role=None):
    """Allow only logged-in Active users (and only the given role, if one is named)."""
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **k):
            uid = session.get("uid")
            user = db.session.get(User, uid) if uid else None
            if not user or user.status != "Active":
                session.clear()
                return redirect(url_for("login"))
            if role and user.role != role:
                abort(403)
            return fn(user, *a, **k)
        return wrapper
    return deco


def init_routes(app):
    """Switch on CSRF protection for the app."""
    app.before_request(check_csrf)
    app.jinja_env.globals["csrf_token"] = csrf_token
