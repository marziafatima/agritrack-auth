"""AgriTrack - main file. Builds the Flask app and connects all the modules.

Modules:
  app_config.py    settings and database connection
  db_models.py     database tables (User, Crop)
  form_checks.py   form validation rules
  app_security.py  CSRF, login limit, role-based access
  routes_system.py health check, database start-up, temporary /_diag page
  routes_auth.py   sign up, sign in, log out, dashboard, profile
  routes_admin.py  Admin panel
  routes_crops.py  Crop Management
"""
import os

from flask import Flask

import app_security
import routes_admin
import routes_auth
import routes_crops
import routes_system
from app_config import apply_config
from app_security import FAILED_LOGINS
from db_models import Crop, User, db

__all__ = ["app", "db", "User", "Crop", "FAILED_LOGINS"]  # the tests use these names from app

app = Flask(__name__)
apply_config(app)
db.init_app(app)

# The order matters: the database check must run before the CSRF check, as before.
routes_system.init_routes(app)
app_security.init_routes(app)
routes_auth.init_routes(app)
routes_admin.init_routes(app)
routes_crops.init_routes(app)

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
