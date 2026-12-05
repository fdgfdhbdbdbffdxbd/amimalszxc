import csv
from datetime import date, timedelta
import os
import re
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.engine import make_url

from clinic import create_app
from clinic.commands import init_schema
from clinic.models import AuditEvent, HistoryRevision, HomeCall, Pet, User, UserSession, Vaccination, db
from clinic.security import PASSWORDS, encrypt, verify_history

PASSWORD = "sufficient-example-pass_47"
BACKENDS = ["sqlite"] + (["postgresql"] if os.getenv("CLINIC_TEST_PG_URL") else [])

@pytest.fixture(params=BACKENDS)
def app(request):
    opts = {}
    control = None
    if request.param == "postgresql":
        raw = os.environ["CLINIC_TEST_PG_URL"]
        url = make_url(raw)
        schema = "vettest_" + uuid4().hex
        control=create_engine(raw,isolation_level="AUTOCOMMIT")
        with control.connect() as conn:
            conn.execute(text(f"CREATE SCHEMA {schema}"))
        url=url.update_query_dict({"options":f"-csearch_path={schema}"})
    else:
        url = "sqlite:///:memory:"
    app=create_app({
        "TESTING":True,"SECRET_KEY":"session_test_"*5,"DATA_KEY":Fernet.generate_key().decode(),
        "HISTORY_HMAC_KEY":"ab"*32,"SQLALCHEMY_DATABASE_URI":url,
        "SESSION_COOKIE_SECURE":False,
    })
    with app.app_context():
        init_schema()
        password = PASSWORDS.hash(PASSWORD)
        people={role:User(email=f"{role}@example.invalid",display_name=role,role=base_role,password_hash=password,
                         phone_enc=encrypt("+7 000 000-00-00") if role=="client" else None)
                for role,base_role in [("client","client"),("other","client"),("staff","staff"),("admin","admin")]}
        db.session.add_all(people.values()); db.session.flush()
        db.session.add(Pet(owner_id=people["client"].id,name="Марс",species="Кошка"))
        db.session.flush()
        db.session.add(Pet(owner_id=people["other"].id,name="Бакс",species="Собака"))
        db.session.commit()
    yield app
    with app.app_context():
        db.session.remove()
        db.engine.dispose()
    if control:
        with control.connect() as conn:
            conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        control.dispose()

def token(response):
    match=re.search(rb'name="csrf_token" value="([^"]+)"',response.data)
    assert match
    return match.group(1).decode()

def post(client,path,source,data):
    return client.post(path,data={**data,"csrf_token":token(client.get(source))})

def login(app, role):
    client=app.test_client()
    result=post(client,"/login","/login",{"email":f"{role}@example.invalid","password":PASSWORD})
    assert result.status_code==302
    return client

def add_version(client, **data):
    return post(client,"/pets/1/history","/pets/1",
                {"diagnosis":"Плановый осмотр","notes":"Вымышленная клиническая запись",**data})

def test_login_logout_server_session_and_headers(app):
    client=app.test_client()
    result=post(client,"/login","/login",{"email":"client@example.invalid","password":PASSWORD})
    cookie=result.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert "frame-ancestors 'none'" in result.headers["Content-Security-Policy"]
    with app.app_context():
        assert db.session.scalar(select(db.func.count(UserSession.token_hash)))==1
    assert post(client,"/logout","/",{}).status_code==302
    with app.app_context():
        assert db.session.scalar(select(db.func.count(UserSession.token_hash)))==0
    assert client.get("/pets").status_code==302

def test_registration_forces_client_role(app):
    client=app.test_client()
    data={"display_name":"Учебный клиент","email":"new@example.invalid","password":PASSWORD,
          "role":"admin","phone":"+7 111 111-11-11"}
    assert post(client,"/register","/register",data).status_code==302
    with app.app_context():
        row=db.session.scalar(select(User).where(User.email=="new@example.invalid"))
        assert row.role=="client"
        assert row.password_hash.startswith("$argon2id$")
        assert row.phone_enc and "111" not in row.phone_enc[:12]

def test_csrf_required_for_mutation(app):
    client=login(app,"client")
    response=client.post("/pets",data={"name":"Луна","species":"Кошка"})
    assert response.status_code==400
    with app.app_context():
        assert db.session.scalar(select(Pet).where(Pet.name=="Луна")) is None

def test_role_and_owner_access(app):
    client=login(app,"client")
    assert client.get("/pets/1").status_code==200
    assert client.get("/pets/2").status_code==404
    assert client.get("/audit").status_code==403
    assert add_version(client).status_code==403
    with app.app_context():
        logs=db.session.scalars(select(AuditEvent).where(AuditEvent.outcome=="denied")).all()
        assert {log.resource for log in logs}=={"pet","route"}

def test_medical_history_revisions_and_audit(app):
    staff=login(app,"staff")
    assert add_version(staff).status_code==302
    assert add_version(staff,diagnosis="Уточнение",corrects_version="1",reason="Уточнение записи").status_code==302
    response=staff.get("/pets/1")
    assert "Заменена новой версией" in response.get_data(as_text=True)
    with app.app_context():
        ok,_,rows=verify_history(db.session.get(Pet,1))
        assert ok and len(rows)==2 and rows[1].corrects_version==1
        assert rows[0].diagnosis_enc!="Плановый осмотр"
        assert rows[1].previous_mac==rows[0].mac
        logs=set(db.session.scalars(select(AuditEvent.action)).all())
        assert {"history_add","history_correct","pet_view"}<=logs

def test_history_requires_reason_and_valid_version(app):
    staff=login(app,"staff")
    assert add_version(staff).status_code==302
    bad=add_version(staff,corrects_version="1")
    assert bad.status_code==302
    add_version(staff,corrects_version="90",reason="Причина")
    with app.app_context():
        assert db.session.scalar(select(db.func.count(HistoryRevision.id)))==1

def test_history_inconsistent_head_is_reported(app):
    staff=login(app,"staff")
    add_version(staff)
    with app.app_context():
        pet=db.session.get(Pet,1)
        pet.head_version=7
        db.session.commit()
        assert not verify_history(pet)[0]
    assert "Записи скрыты" in staff.get("/pets/1").get_data(as_text=True)
    admin=login(app,"admin")
    result=post(admin,"/integrity","/integrity",{"pet_id":"1"})
    assert "Контрольная точка карточки не совпадает" in result.get_data(as_text=True)

def test_append_only_database_invariants(app):
    staff=login(app,"staff")
    add_version(staff)
    with app.app_context():
        with pytest.raises(DBAPIError):
            db.session.execute(db.update(HistoryRevision).values(notes_enc="inconsistent fixture"))
        db.session.rollback()
        with pytest.raises(DBAPIError):
            db.session.execute(db.delete(AuditEvent))
        db.session.rollback()
        if db.engine.dialect.name=="postgresql":
            with pytest.raises(DBAPIError):
                db.session.execute(text("TRUNCATE history_revisions"))
            db.session.rollback()

def test_home_call_scope_encryption_and_state_machine(app):
    client=login(app,"client")
    other=login(app,"other")
    staff=login(app,"staff")
    data={"pet_id":"1","address":"Демонстрационная улица, 9","notes":"Учебный выезд",
          "preferred_on":str(date.today()+timedelta(days=2))}
    assert post(client,"/calls","/calls",data).status_code==302
    assert "Демонстрационная улица" not in other.get("/calls").get_data(as_text=True)
    assert "Демонстрационная улица" in client.get("/calls").get_data(as_text=True)
    assert post(other,"/calls/1/status","/calls",{"status":"cancelled"}).status_code==404
    assert post(client,"/calls/1/status","/calls",{"status":"completed"}).status_code==409
    assert post(staff,"/calls/1/status","/calls",{"status":"accepted"}).status_code==302
    assert post(staff,"/calls/1/status","/calls",{"status":"completed"}).status_code==302
    with app.app_context():
        row=db.session.get(HomeCall,1)
        assert row.status=="completed" and row.address_enc!=data["address"] and row.note_enc!=data["notes"]

def test_vaccination_creation_and_dates(app):
    staff=login(app,"staff")
    base={"vaccine":"Комплексная","given_on":"2025-03-15","due_on":"2026-03-15"}
    assert post(staff,"/pets/1/vaccinations","/pets/1",base).status_code==302
    assert post(staff,"/pets/1/vaccinations","/pets/1",{**base,"due_on":"2024-01-01"}).status_code==302
    client=login(app,"client")
    assert "Комплексная" in client.get("/pets/1").get_data(as_text=True)
    with app.app_context():
        assert db.session.scalar(select(db.func.count(Vaccination.id)))==1

def test_disabled_staff_loses_session(app):
    staff=login(app,"staff")
    admin=login(app,"admin")
    assert post(admin,"/staff/3/toggle","/staff",{}).status_code==302
    assert staff.get("/pets").status_code==302

def test_login_throttle(app):
    client=app.test_client()
    data={"email":"unknown@example.invalid","password":"incorrect"}
    for _ in range(12):
        assert post(client,"/login","/login",data).status_code==200
    assert post(client,"/login","/login",data).status_code==429

def test_seed_and_export_is_synthetic_only(tmp_path):
    app=create_app({"TESTING":True,"SECRET_KEY":"test_"*10,"DATA_KEY":Fernet.generate_key().decode(),
                    "HISTORY_HMAC_KEY":"34"*32,"SQLALCHEMY_DATABASE_URI":"sqlite:///:memory:"})
    cli=app.test_cli_runner()
    assert cli.invoke(args=["init-db"]).exit_code==0
    seeded=cli.invoke(args=["seed-demo"])
    assert seeded.exit_code==0, seeded.output
    target=tmp_path/"doses.csv"
    output=cli.invoke(args=["export-vaccinations",str(target)])
    assert output.exit_code==0, output.output
    with target.open(encoding="utf-8",newline="") as file:
        reader=csv.DictReader(file)
        assert reader.fieldnames==["vaccination_date","species","vaccine","dose_count"]
        assert sum(int(row["dose_count"]) for row in reader)==5400
    result=cli.invoke(args=["verify-history"])
    assert result.exit_code==0, result.output

def test_pet_edit_and_archive_preserve_card(app):
    client=login(app,"client")
    data={"name":"Марсик","species":"Кошка","birth_date":"2022-04-12"}
    assert post(client,"/pets/1/edit","/pets/1",data).status_code==302
    assert post(client,"/pets/2/edit","/pets/1",data).status_code==404
    assert post(client,"/pets/1/archive","/pets/1",{"archive":"yes"}).status_code==302
    assert "Марсик" not in client.get("/pets").get_data(as_text=True)
    assert "Марсик" in client.get("/pets?archived=1").get_data(as_text=True)
    assert post(client,"/pets/1/edit","/pets/1",data).status_code==409
    assert post(client,"/pets/1/archive","/pets/1",{"archive":"no"}).status_code==302
    assert "Марсик" in client.get("/pets").get_data(as_text=True)
