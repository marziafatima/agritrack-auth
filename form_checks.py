"""AgriTrack - checks for what the user types in forms (same rules as the prototype)."""
import re
from datetime import date

from db_models import CROP_NAMES


def validate_registration(f):
    """Check the Sign Up form. Returns (errors, cleaned values)."""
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
