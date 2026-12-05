import hashlib
import hmac
import json
import secrets
from datetime import timedelta
from functools import wraps

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from cryptography.fernet import Fernet, InvalidToken
from flask import abort, current_app, g, redirect, request, session, url_for
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from .models import AuditEvent, HistoryRevision, LoginThrottle, User, UserSession, db, now

PASSWORDS = PasswordHasher()
DUMMY_HASH = PASSWORDS.hash(secrets.token_urlsafe(24))
ZERO_MAC = "0"*64

def verify_password(stored, password):
    try:
        return PASSWORDS.verify(stored or DUMMY_HASH, password) and bool(stored)
    except (VerificationError, InvalidHashError):
        return False

def encrypt(value):
    return current_app.extensions["clinic_fernet"].encrypt(value.encode("utf-8")).decode("ascii")

def decrypt(value):
    if not value:
        return ""
    try:
        return current_app.extensions["clinic_fernet"].decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeError):
        return "[не удалось расшифровать поле]"

def token_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()

def load_session():
    g.user = None
    token = session.get("token")
    if not token:
        return
    record = db.session.get(UserSession, token_hash(token))
    if record and record.expires_at > now():
        user = db.session.get(User, record.user_id)
        if user and user.active:
            g.user = user
            return
    if record:
        db.session.delete(record)
        db.session.commit()
    session.clear()

def start_session(user):
    invalidate_session()
    token = secrets.token_urlsafe(32)
    session.permanent = True
    session["token"] = token
    db.session.add(UserSession(token_hash=token_hash(token), user_id=user.id,
                               expires_at=now()+current_app.config["PERMANENT_SESSION_LIFETIME"]))

def invalidate_session():
    old = session.get("token")
    if old:
        row = db.session.get(UserSession, token_hash(old))
        if row:
            db.session.delete(row)
    session.clear()

def audit(action, resource, resource_id=None, *, outcome="ok", detail="", actor=None):
    if actor is None and g.get("user"):
        actor = g.user.id
    db.session.add(AuditEvent(actor_id=actor, action=action, resource=resource, resource_id=resource_id,
                              outcome=outcome, detail=detail))

def require(*roles):
    def decorate(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not g.user:
                return redirect(url_for("auth.login"))
            if roles and g.user.role not in roles:
                audit("access_denied", "route", outcome="denied", detail=request.endpoint or "")
                db.session.commit()
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorate

def login_budget(ip):
    # Atomic database upsert; IP is pseudonymized instead of stored in plaintext.
    stamp = now()
    key = hmac.new(current_app.config["SECRET_KEY"].encode(), ip.encode(), "sha256").hexdigest()
    upsert = pg_insert if db.engine.dialect.name == "postgresql" else sqlite_insert
    from sqlalchemy import case
    stale = LoginThrottle.until <= stamp
    next_until = stamp + timedelta(minutes=10)
    query = upsert(LoginThrottle).values(key=key,count=1,until=next_until)
    query = query.on_conflict_do_update(index_elements=["key"],set_={
        "count": case((stale, 1), else_=LoginThrottle.count+1),
        "until": case((stale, next_until), else_=LoginThrottle.until),
    }).returning(LoginThrottle.count)
    count = db.session.execute(query).scalar_one()
    db.session.commit()
    return count <= 12

def calc_mac(row):
    fields = [row.pet_id, row.version, row.staff_id, row.corrects_version,
              row.created_at.isoformat(timespec="microseconds"), row.diagnosis_enc,
              row.notes_enc, row.reason_enc, row.previous_mac]
    data = json.dumps(fields, ensure_ascii=True, separators=(",",":")).encode("ascii")
    return hmac.new(current_app.config["HISTORY_HMAC_KEY"], data, "sha256").hexdigest()

def verify_history(pet):
    rows = db.session.scalars(select(HistoryRevision).filter_by(pet_id=pet.id)
                              .order_by(HistoryRevision.version)).all()
    prev = ZERO_MAC
    for i, row in enumerate(rows, 1):
        if row.version != i or not hmac.compare_digest(row.previous_mac, prev):
            return False, "Нарушена последовательность версий.", rows
        if not hmac.compare_digest(row.mac, calc_mac(row)):
            return False, "Контрольная подпись записи не совпадает.", rows
        prev = row.mac
    if pet.head_version != len(rows) or not hmac.compare_digest(pet.head_mac, prev):
        return False, "Контрольная точка карточки не совпадает.", rows
    return True, "Цепочка версий целостна.", rows

def append_history(pet, staff_id, diagnosis, notes, reason, corrects_version=None):
    # Route holds SELECT FOR UPDATE on the pet to serialize revisions in PostgreSQL.
    ok, _, rows = verify_history(pet)
    if not ok:
        raise ValueError("Нельзя добавлять записи: нарушена целостность истории.")
    if corrects_version is not None:
        versions = {row.version for row in rows}
        superseded = {row.corrects_version for row in rows}
        if corrects_version not in versions or corrects_version in superseded:
            raise ValueError("Можно исправлять только существующую актуальную версию записи.")
    row = HistoryRevision(pet_id=pet.id, staff_id=staff_id, version=pet.head_version+1,
                          corrects_version=corrects_version, diagnosis_enc=encrypt(diagnosis),
                          notes_enc=encrypt(notes), reason_enc=encrypt(reason), created_at=now(),
                          previous_mac=pet.head_mac)
    row.mac = calc_mac(row)
    pet.head_version, pet.head_mac = row.version, row.mac
    db.session.add(row)
    return row
