"""AgriTrack - Admin panel: list users, verify, activate and block."""
import logging

from flask import abort, flash, redirect, render_template, url_for

from app_security import login_required
from db_models import User, db

log = logging.getLogger("agritrack")


@login_required("Admin")
def admin(user):
    """Show the Admin panel with the list of all users."""
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template("admin.html", user=user, users=users)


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


def init_routes(app):
    """Add the Admin pages to the app."""
    app.add_url_rule("/admin", "admin", admin)
    app.add_url_rule("/admin/<int:uid>/<action>", "admin_action", admin_action, methods=["POST"])
