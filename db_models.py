"""AgriTrack - database tables (users, crops) and the first-time database setup."""
import os
import secrets
from datetime import date, datetime

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

db = SQLAlchemy()

DUMMY_HASH = generate_password_hash("not-a-real-password")
CROP_NAMES = ("Wheat", "Rice", "Cotton", "Maize", "Sugarcane")


class User(db.Model):
    """A person who can log in: Farmer, Buyer, Supplier or Admin."""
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
