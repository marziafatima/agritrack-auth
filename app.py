"""AgriTrack - Sign In / Sign Up module (Flask + MySQL, hashed passwords)."""
import logging
import os
import re
import secrets
import socket
import ssl
import time
from datetime import date, datetime
from functools import wraps

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = bool(os.environ.get("DATABASE_URL"))
app.config["PERMANENT_SESSION_LIFETIME"] = 1800

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("agritrack")  # security events are written here (never passwords)


# ---------------- Database connection (SQLite locally, MySQL when DATABASE_URL is set) ----------------
def build_db():
    url = make_url(os.environ.get("DATABASE_URL", "sqlite:///agritrack.db"))
    options = {"pool_pre_ping": True, "pool_recycle": 280}
    if url.get_backend_name() == "mysql":
        url = url.set(drivername="mysql+pymysql").difference_update_query(["ssl-mode", "ssl_mode"])
        if os.environ.get("DB_SSL", "1") != "0":  # cloud MySQL (Aiven etc.) needs an encrypted connection
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            options["connect_args"] = {"ssl": ctx, "connect_timeout": 8}
    return url.render_as_string(hide_password=False), options


uri, engine_options = build_db()
app.config["SQLALCHEMY_DATABASE_URI"] = uri
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = engine_options
db = SQLAlchemy(app)


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(40), nullable=False)
    username = db.Column(db.String(20), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.Enum("Farmer", "Buyer", "Supplier", "Admin", name="role_enum"), nullable=False)
    phone = db.Column(db.String(15), nullable=False)
    location = db.Column(db.String(30), nullable=False)
    status = db.Column(db.Enum("Pending", "Active", "Blocked", name="status_enum"),
                       nullable=False, default="Pending")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


CROP_NAMES = ("Wheat", "Rice", "Cotton", "Maize", "Sugarcane")


class Crop(db.Model):
    """One crop planted by a farmer. The stage (Planted/Growing/Ready) is worked out from dates, not saved."""
    __tablename__ = "crops"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    crop_name = db.Column(db.String(40), nullable=False)
    sow_date = db.Column(db.Date, nullable=False)
    harvest_date = db.Column(db.Date, nullable=False)
    status = db.Column(db.Enum("Active", "Harvested", name="crop_status_enum"),
                       nullable=False, default="Active")
    yield_kg = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    @property
    def stage(self):
        """Ready to Harvest once harvest date is reached; Planted for the first 30 days; otherwise Growing."""
        today = date.today()
        if self.status == "Harvested":
            return "Harvested"
        if today >= self.harvest_date:
            return "Ready to Harvest"
        if (today - self.sow_date).days < 30:
            return "Planted"
        return "Growing"


DUMMY_HASH = generate_password_hash("not-a-real-password")


def init_db():
    """Create tables and make sure one Admin account exists."""
    db.create_all()
    if not User.query.filter_by(role="Admin").first():
        pw = os.environ.get("ADMIN_PASSWORD")
        if not pw:
            pw = secrets.token_urlsafe(9)
            print(f"[AgriTrack] No ADMIN_PASSWORD set. Generated admin password: {pw}", flush=True)
        db.session.add(User(name="System Admin", username="admin", password_hash=generate_password_hash(pw),
                            role="Admin", phone="0300-0000000", location="Lahore", status="Active"))
        try:
            db.session.commit()
        except IntegrityError:  # another worker created it first
            db.session.rollback()


_db_ready = False
_last_try = None
NO_DB_ENDPOINTS = {"home", "healthz", "diag", "static"}


def ensure_db(force=False):
    """Prepare the database (tables + admin). Retries at most every 30 seconds so pages never hang."""
    global _db_ready, _last_try
    if _db_ready:
        return True
    if not force and _last_try is not None and time.monotonic() - _last_try < 30:
        return False
    _last_try = time.monotonic()
    try:
        with app.app_context():
            init_db()
        _db_ready = True
    except Exception as exc:
        print("[AgriTrack] Database not ready:", type(exc).__name__, flush=True)
    return _db_ready


@app.before_request
def _lazy_db():
    ep = request.endpoint
    if ep in NO_DB_ENDPOINTS or (request.method == "GET" and ep in ("login", "register")):
        return None
    if not ensure_db():
        return ("Service temporarily unavailable: the database cannot be reached right now. "
                "Please try again in a minute.", 503)


@app.route("/healthz")
def healthz():
    """Tell the host that the app is running."""
    return "ok"


# ---------------- CSRF protection ----------------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        token = session.get("_csrf")
        if not token or not secrets.compare_digest(request.form.get("_csrf", ""), token):
            abort(400)


# ---------------- Validation (same rules as the prototype forms.js) ----------------
def validate_registration(f):
    e = {}
    name, username = f.get("name", "").strip(), f.get("username", "").strip().lower()
    password, role = f.get("password", ""), f.get("role", "")
    phone, location = f.get("phone", "").strip(), f.get("location", "").strip()
    if not 3 <= len(name) <= 40:
        e["name"] = "Full name must be 3 to 40 characters"
    if not re.fullmatch(r"[A-Za-z0-9_]{4,20}", username):
        e["username"] = "4 to 20 letters, numbers or _ only"
    if not 8 <= len(password) <= 30 or not re.search(r"\d", password):
        e["password"] = "8 to 30 characters, with at least one digit"
    if role not in ("Farmer", "Buyer", "Supplier"):  # Admin can never be self-registered
        e["role"] = "Please choose a role"
    if not re.fullmatch(r"[0-9+\-\s]{7,15}", phone):
        e["phone"] = "7 to 15 digits, e.g. 0300-1234567"
    if not 2 <= len(location) <= 30:
        e["location"] = "Location must be 2 to 30 characters"
    return e, dict(name=name, username=username, role=role, phone=phone, location=location)


def validate_crop(f):
    """Check the Add Crop form. Returns (errors, cleaned values)."""
    e = {}
    crop_name = f.get("crop_name", "").strip()
    sow_raw, harvest_raw = f.get("sow_date", ""), f.get("harvest_date", "")
    sow = harvest = None
    if crop_name not in CROP_NAMES:
        e["crop_name"] = "Please choose a crop"
    try:
        sow = date.fromisoformat(sow_raw)
    except ValueError:
        e["sow_date"] = "Please enter the sowing date"
    try:
        harvest = date.fromisoformat(harvest_raw)
    except ValueError:
        e["harvest_date"] = "Please enter the expected harvest date"
    if sow and sow > date.today():
        e["sow_date"] = "Sowing date cannot be in the future"
    if sow and harvest and harvest <= sow:
        e["harvest_date"] = "Harvest date must be after the sowing date"
    return e, dict(crop_name=crop_name, sow_date=sow, harvest_date=harvest)


def validate_profile(f):
    """Check the Update Profile form (same rules as registration). Returns (errors, cleaned values)."""
    e = {}
    name, phone, location = f.get("name", "").strip(), f.get("phone", "").strip(), f.get("location", "").strip()
    if not 3 <= len(name) <= 40:
        e["name"] = "Full name must be 3 to 40 characters"
    if not re.fullmatch(r"[0-9+\-\s]{7,15}", phone):
        e["phone"] = "7 to 15 digits, e.g. 0300-1234567"
    if not 2 <= len(location) <= 30:
        e["location"] = "Location must be 2 to 30 characters"
    return e, dict(name=name, phone=phone, location=location)


# ---------------- Access control ----------------
def login_required(role=None):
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


# ---------------- Routes ----------------
@app.route("/")
def home():
    """Send the visitor to the dashboard or the login page."""
    return redirect(url_for("dashboard") if session.get("uid") else url_for("login"))


@app.route("/register", methods=["GET", "POST"])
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


FAILED_LOGINS = {}  # username -> (wrong attempts, time of first wrong attempt)
MAX_ATTEMPTS = 5
LOCK_SECONDS = 300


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


@app.route("/login", methods=["GET", "POST"])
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


@app.route("/dashboard")
@login_required()
def dashboard(user):
    """Show the welcome page for the logged-in user."""
    return render_template("dashboard.html", user=user)


# ---------------- My Profile (all roles) ----------------
@app.route("/profile", methods=["GET", "POST"])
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


# ---------------- Crop Management (Farmer only) ----------------
@app.route("/crops")
@login_required("Farmer")
def crops(user):
    """Show the list of this farmer's crops."""
    rows = Crop.query.filter_by(user_id=user.id).order_by(Crop.sow_date.desc()).all()
    return render_template("crops.html", user=user, crops=rows)


@app.route("/crops/add", methods=["GET", "POST"])
@login_required("Farmer")
def crop_add(user):
    """Add a new crop after checking the form."""
    errors, form = {}, {}
    if request.method == "POST":
        errors, form = validate_crop(request.form)
        if not errors:
            db.session.add(Crop(user_id=user.id, **form))
            db.session.commit()
            flash("Crop saved", "success")
            return redirect(url_for("crops"))
        form = dict(crop_name=request.form.get("crop_name", ""),
                    sow_date=request.form.get("sow_date", ""),
                    harvest_date=request.form.get("harvest_date", ""))
    return render_template("crop_form.html", user=user, errors=errors, form=form,
                           crop_names=CROP_NAMES, today=date.today().isoformat())


@app.route("/admin")
@login_required("Admin")
def admin(user):
    """Show the Admin panel with the list of all users."""
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template("admin.html", user=user, users=users)


@app.route("/admin/<int:uid>/<action>", methods=["POST"])
@login_required("Admin")
def admin_action(user, uid, action):
    """Let the Admin verify, activate or block another user."""
    target = db.session.get(User, uid) or abort(404)
    new = {"verify": "Active", "activate": "Active", "block": "Blocked"}.get(action) or abort(404)
    if target.id == user.id:
        flash("You cannot change your own account", "warning")
    else:
        target.status = new
        db.session.commit()
        log.info("Admin %r set %r to %s", user.username, target.username, new)
        flash(f"{target.username} is now {new}", "success")
    return redirect(url_for("admin"))


@app.route("/_diag")
def diag():
    """TEMPORARY connection check (shows no passwords or host names). Remove after deployment works."""
    ensure_db(force=True)
    lines = []

    def tcp(label, host, port):
        try:
            socket.create_connection((host, port), timeout=6).close()
            lines.append(f"{label}: OK")
        except Exception as exc:
            lines.append(f"{label}: FAILED ({type(exc).__name__}: {exc})")

    u = make_url(app.config["SQLALCHEMY_DATABASE_URI"])
    lines.append(f"Database type: {u.get_backend_name()}")
    if u.host:
        port = u.port or 3306
        try:
            socket.getaddrinfo(u.host, port)
            lines.append("DNS lookup of database host: OK")
        except Exception as exc:
            lines.append(f"DNS lookup of database host: FAILED ({type(exc).__name__})")
        tcp(f"Network connection to database (port {port})", u.host, port)
    tcp("Network connection to github.com port 443", "github.com", 443)
    tcp("Network connection to github.com port 22", "github.com", 22)
    try:
        with db.engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        lines.append("Database login: OK")
    except Exception as exc:
        code = getattr(getattr(exc, "orig", None), "args", [""])[0]
        lines.append(f"Database login: FAILED ({type(exc).__name__}, code {code})")
    lines.append(f"Tables ready: {_db_ready}")
    return "\n".join(lines), 200, {"Content-Type": "text/plain"}


@app.route("/logout", methods=["POST"])
def logout():
    """Log the user out and return to the login page."""
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
