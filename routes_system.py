"""AgriTrack - system pages: health check, database start-up and the temporary diagnostic page."""
import socket
import time

from flask import current_app, request
from sqlalchemy import text
from sqlalchemy.engine import make_url

from db_models import db, init_db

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
        with current_app.app_context():
            init_db()
        _db_ready = True
    except Exception as exc:
        print("[AgriTrack] Database not ready:", type(exc).__name__, flush=True)
    return _db_ready


def lazy_db():
    """Before each page, make sure the database is ready (login and register forms can open without it)."""
    ep = request.endpoint
    if ep in NO_DB_ENDPOINTS or (request.method == "GET" and ep in ("login", "register")):
        return None
    if not ensure_db():
        return ("Service temporarily unavailable: the database cannot be reached right now. "
                "Please try again in a minute.", 503)


def healthz():
    """Tell the host that the app is running."""
    return "ok"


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

    u = make_url(current_app.config["SQLALCHEMY_DATABASE_URI"])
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


def init_routes(app):
    """Add the database start-up check and the system pages to the app."""
    app.before_request(lazy_db)
    app.add_url_rule("/healthz", "healthz", healthz)
    app.add_url_rule("/_diag", "diag", diag)
