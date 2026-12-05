from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)

class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), unique=True, nullable=False)
    display_name = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    phone_enc = db.Column(db.Text)
    role = db.Column(db.String(12), nullable=False, default="client")
    active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=now)
    __table_args__ = (db.CheckConstraint("role IN ('client','staff','admin')"),)

class UserSession(db.Model):
    __tablename__ = "user_sessions"
    token_hash = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(db.ForeignKey("users.id"), index=True, nullable=False)
    expires_at = db.Column(db.DateTime, index=True, nullable=False)

class Pet(db.Model):
    __tablename__ = "pets"
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.ForeignKey("users.id"), index=True, nullable=False)
    name = db.Column(db.String(80), nullable=False)
    species = db.Column(db.String(50), nullable=False)
    birth_date = db.Column(db.Date)
    archived = db.Column(db.Boolean, nullable=False, default=False)
    head_version = db.Column(db.Integer, nullable=False, default=0)
    head_mac = db.Column(db.String(64), nullable=False, default="0"*64)
    owner = db.relationship("User")

class Vaccination(db.Model):
    __tablename__ = "vaccinations"
    id = db.Column(db.Integer, primary_key=True)
    pet_id = db.Column(db.ForeignKey("pets.id"), index=True, nullable=False)
    staff_id = db.Column(db.ForeignKey("users.id"), nullable=False)
    vaccine = db.Column(db.String(120), nullable=False)
    given_on = db.Column(db.Date, nullable=False, index=True)
    due_on = db.Column(db.Date, index=True)
    __table_args__ = (db.CheckConstraint("due_on IS NULL OR due_on >= given_on"),)

class HomeCall(db.Model):
    __tablename__ = "home_calls"
    id = db.Column(db.Integer, primary_key=True)
    pet_id = db.Column(db.ForeignKey("pets.id"), index=True, nullable=False)
    requester_id = db.Column(db.ForeignKey("users.id"), index=True, nullable=False)
    address_enc = db.Column(db.Text, nullable=False)
    note_enc = db.Column(db.Text, nullable=False)
    preferred_on = db.Column(db.Date, nullable=False)
    status = db.Column(db.String(12), nullable=False, default="new")
    created_at = db.Column(db.DateTime, nullable=False, default=now)
    pet = db.relationship("Pet")
    __table_args__ = (db.CheckConstraint("status IN ('new','accepted','completed','cancelled')"),)

class HistoryRevision(db.Model):
    __tablename__ = "history_revisions"
    id = db.Column(db.Integer, primary_key=True)
    pet_id = db.Column(db.ForeignKey("pets.id"), index=True, nullable=False)
    staff_id = db.Column(db.ForeignKey("users.id"), nullable=False)
    version = db.Column(db.Integer, nullable=False)
    # NULL for a new clinical entry; corrections reference its latest revision.
    corrects_version = db.Column(db.Integer)
    diagnosis_enc = db.Column(db.Text, nullable=False)
    notes_enc = db.Column(db.Text, nullable=False)
    reason_enc = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False)
    previous_mac = db.Column(db.String(64), nullable=False)
    mac = db.Column(db.String(64), nullable=False)
    __table_args__ = (db.UniqueConstraint("pet_id", "version"), db.CheckConstraint("version > 0"),
                      db.CheckConstraint("corrects_version IS NULL OR corrects_version < version"))

class AuditEvent(db.Model):
    __tablename__ = "audit_events"
    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.ForeignKey("users.id"), index=True)
    action = db.Column(db.String(48), nullable=False, index=True)
    resource = db.Column(db.String(32), nullable=False)
    resource_id = db.Column(db.Integer)
    outcome = db.Column(db.String(12), nullable=False, default="ok")
    detail = db.Column(db.String(120), nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=now, index=True)

class LoginThrottle(db.Model):
    __tablename__ = "login_throttle"
    key = db.Column(db.String(64), primary_key=True)
    count = db.Column(db.Integer, nullable=False)
    until = db.Column(db.DateTime, nullable=False, index=True)
