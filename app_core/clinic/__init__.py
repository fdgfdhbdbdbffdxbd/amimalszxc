from datetime import timedelta
import os
import re

from cryptography.fernet import Fernet
from flask import Flask, render_template, request
from flask_wtf.csrf import CSRFError, CSRFProtect
from sqlalchemy import event

from .models import db
from .security import decrypt, load_session
from .routes import auth, web, TRANSITIONS

def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("CLINIC_SECRET_KEY",""),
        DATA_KEY=os.getenv("CLINIC_DATA_KEY",""),
        HISTORY_HMAC_KEY=os.getenv("CLINIC_HISTORY_HMAC_KEY",""),
        SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL",""),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SQLALCHEMY_ENGINE_OPTIONS={"pool_pre_ping":True},
        SESSION_COOKIE_NAME="clinic_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=os.getenv("CLINIC_LOCAL_HTTP") != "1",
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_REFRESH_EACH_REQUEST=False,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
        MAX_CONTENT_LENGTH=64*1024,
    )
    if config:
        app.config.update(config)
    if not app.config["SQLALCHEMY_DATABASE_URI"]:
        raise RuntimeError("Установите DATABASE_URL (PostgreSQL).")
    if len(app.config["SECRET_KEY"]) < 32 or not re.fullmatch(r"[a-fA-F0-9]{64}", app.config["HISTORY_HMAC_KEY"]):
        raise RuntimeError("Нужны CLINIC_SECRET_KEY (не менее 32 символов) и CLINIC_HISTORY_HMAC_KEY (64 hex).")
    if app.config["SECRET_KEY"].lower() == app.config["HISTORY_HMAC_KEY"].lower():
        raise RuntimeError("Ключ сессий и ключ HMAC должны отличаться.")
    app.config["HISTORY_HMAC_KEY"] = bytes.fromhex(app.config["HISTORY_HMAC_KEY"])
    try:
        app.extensions["clinic_fernet"] = Fernet(app.config["DATA_KEY"].encode("ascii"))
    except (ValueError, UnicodeError) as exc:
        raise RuntimeError("Установите корректный CLINIC_DATA_KEY (ключ Fernet).") from exc
    db.init_app(app)
    with app.app_context():
        if db.engine.dialect.name == "sqlite":
            def sqlite_foreign_keys(connection, _):
                cursor=connection.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.close()
            event.listen(db.engine, "connect", sqlite_foreign_keys)
    app.before_request(load_session)
    CSRFProtect(app)
    app.register_blueprint(auth)
    app.register_blueprint(web)
    app.jinja_env.globals.update(decrypt=decrypt, transitions=TRANSITIONS)
    from .commands import register_commands
    register_commands(app)

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.errorhandler(CSRFError)
    def csrf_error(err):
        return render_template("error.html",code=400,message="Форма устарела или не прошла проверку. Откройте страницу заново."),400

    def standard_error(err):
        messages = {403:"Для этого действия нет прав.",404:"Страница или запись не найдена.",
                    409:"Действие несовместимо с текущим состоянием записи.",413:"Запрос слишком велик."}
        return render_template("error.html",code=err.code,message=messages[err.code]),err.code
    for code in (403,404,409,413):
        app.register_error_handler(code,standard_error)
    return app
