"""AgriTrack - settings: secret key, cookies, logging and the database connection."""
import logging
import os
import secrets
import ssl

from sqlalchemy.engine import make_url


def build_db():
    """Return the database address and engine options (SQLite locally, MySQL when DATABASE_URL is set)."""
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


def apply_config(app):
    """Put all settings on the Flask app and start logging."""
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = bool(os.environ.get("DATABASE_URL"))
    app.config["PERMANENT_SESSION_LIFETIME"] = 1800
    uri, engine_options = build_db()
    app.config["SQLALCHEMY_DATABASE_URI"] = uri
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = engine_options
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
