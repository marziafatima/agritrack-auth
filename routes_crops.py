"""AgriTrack - Crop Management pages (Farmer only): crop list and Add Crop."""
from datetime import date

from flask import flash, redirect, render_template, request, url_for

from app_security import login_required
from db_models import CROP_NAMES, Crop, db
from form_checks import validate_crop


@login_required("Farmer")
def crops(user):
    """Show the list of this farmer's crops."""
    rows = Crop.query.filter_by(user_id=user.id).order_by(Crop.sow_date.desc()).all()
    return render_template("crops.html", user=user, crops=rows)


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


def init_routes(app):
    """Add the Crop pages to the app."""
    app.add_url_rule("/crops", "crops", crops)
    app.add_url_rule("/crops/add", "crop_add", crop_add, methods=["GET", "POST"])
