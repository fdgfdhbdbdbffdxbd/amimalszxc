import csv
import random
import secrets
from datetime import date, timedelta
from pathlib import Path

import click
from flask import current_app
from sqlalchemy import delete, func, select, text

from .models import AuditEvent, LoginThrottle, Pet, User, UserSession, Vaccination, db, now
from .security import PASSWORDS, append_history, encrypt, verify_history

def init_schema():
    db.create_all()
    names = ("history_revisions","audit_events")
    with db.engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            conn.execute(text("""CREATE OR REPLACE FUNCTION prevent_clinic_row_mutation() RETURNS trigger
                   LANGUAGE plpgsql AS $$ BEGIN
                   RAISE EXCEPTION 'Clinic journal is append-only';
                   END; $$"""))
            for table in names:
                conn.execute(text(f"DROP TRIGGER IF EXISTS prevent_clinic_row_mutation ON {table}"))
                conn.execute(text(f"CREATE TRIGGER prevent_clinic_row_mutation BEFORE UPDATE OR DELETE OR TRUNCATE "
                                  f"ON {table} FOR EACH STATEMENT EXECUTE FUNCTION prevent_clinic_row_mutation()"))
        elif conn.dialect.name == "sqlite":
            for table in names:
                for kind in ("UPDATE","DELETE"):
                    conn.execute(text(f"CREATE TRIGGER IF NOT EXISTS {table}_no_{kind.lower()} "
                         f"BEFORE {kind} ON {table} BEGIN SELECT RAISE(ABORT, 'Clinic journal is append-only'); END"))

def register_commands(app):
    @app.cli.command("init-db")
    def init_db():
        init_schema()
        click.echo("Схема приложения и защитные триггеры готовы.")

    @app.cli.command("create-staff")
    @click.option("--email", required=True)
    @click.option("--name", required=True)
    @click.option("--role", required=True, type=click.Choice(["staff","admin"]))
    @click.password_option()
    def create_staff(email,name,role,password):
        from .routes import EMAIL
        email = email.strip().lower()
        if (len(email)>254 or not EMAIL.fullmatch(email) or email.endswith("@demo.invalid")
                or not 1<=len(name.strip())<=120 or not 12<=len(password)<=128):
            raise click.ClickException("Проверьте почту, имя и длину пароля (12–128 символов).")
        if db.session.scalar(select(User.id).where(User.email == email)):
            raise click.ClickException("Указанный адрес уже зарегистрирован.")
        person = User(email=email,display_name=name.strip(),role=role,password_hash=PASSWORDS.hash(password))
        db.session.add(person); db.session.flush()
        db.session.add(AuditEvent(action="staff_create_cli",resource="user",resource_id=person.id))
        db.session.commit()
        click.echo(f"Создана учётная запись: {person.email} ({person.role}).")

    @app.cli.command("seed-demo")
    def seed_demo():
        if db.session.scalar(select(User.id).where(User.email == "vet@demo.invalid")):
            raise click.ClickException("Демонстрационные данные уже загружены.")
        if db.session.scalar(select(func.count(User.id))):
            raise click.ClickException("Демонстрационные данные можно загрузить только в пустую учебную БД.")
        rng = random.Random(802030)
        users={}; passcodes={}
        for ident,display,role in (("admin","Администратор Демо","admin"),
                                  ("vet","Ветеринар Демо","staff"),("client","Клиент Демо","client"),
                                  ("archive","Архив Демо","client")):
            code = secrets.token_urlsafe(15)
            users[ident] = User(email=f"{ident}@demo.invalid",display_name=display,role=role,
                              active=ident!="archive",password_hash=PASSWORDS.hash(code))
            passcodes[ident]=code
        db.session.add_all(users.values()); db.session.flush()
        starter = Pet(owner_id=users["client"].id,name="Марс",species="Кошка",birth_date=date(2022,4,12))
        db.session.add(starter); db.session.flush()
        rev = append_history(starter,users["vet"].id,"Плановый осмотр","Синтетическая запись для демонстрации.","")
        db.session.flush()
        db.session.add(AuditEvent(actor_id=users["vet"].id,action="history_add",resource="history",resource_id=rev.id))
        cycle = ["Кошка"]*4+["Собака"]*5+["Кролик"]
        synthetic = [Pet(owner_id=users["archive"].id,name=f"Учебная карточка {i:03d}",species=cycle[i%10])
                     for i in range(1,181)]
        db.session.add_all(synthetic); db.session.flush()
        vaccines = {"Кошка":["Комплексная","Бешенство"],"Собака":["Комплексная","Бешенство","Лептоспироз"],
                    "Кролик":["Миксоматоз","Комплексная"]}
        initial = date(2025,1,1)
        for i in range(5400):
            pet=synthetic[i % len(synthetic)]
            offset = min(364,int(rng.betavariate(1.7,1.3)*365))
            if pet.species=="Кошка" and i%7==0:
                offset = 90 + offset%58
            given = initial+timedelta(days=offset)
            label = rng.choices(vaccines[pet.species],weights=[6,4,2][:len(vaccines[pet.species])])[0]
            db.session.add(Vaccination(pet_id=pet.id,staff_id=users["vet"].id,vaccine=label,
                                       given_on=given,due_on=given+timedelta(days=365)))
        db.session.commit()
        click.echo("Готово: 181 карточка, 5 400 синтетических вакцинаций и история осмотра в карточке Марса.")
        click.echo("Одноразовый вывод сгенерированных паролей. Не включайте его в репозиторий.")
        for ident in ("admin","vet","client"):
            click.echo(f"{users[ident].email} : {passcodes[ident]}")

    @app.cli.command("export-vaccinations")
    @click.argument("path",type=click.Path(path_type=Path))
    def export_vaccinations(path):
        demo = db.session.scalar(select(User.id).where(User.email == "archive@demo.invalid"))
        if demo is None:
            raise click.ClickException("Демонстрационный набор не найден.")
        query=select(Vaccination.given_on,Pet.species,Vaccination.vaccine,func.count(Vaccination.id)).join(Pet).where(
            Pet.owner_id==demo).group_by(Vaccination.given_on,Pet.species,Vaccination.vaccine).order_by(
            Vaccination.given_on,Pet.species,Vaccination.vaccine)
        rows=db.session.execute(query).all()
        with path.open("w",encoding="utf-8",newline="") as out:
            writer=csv.writer(out)
            writer.writerow(("vaccination_date","species","vaccine","dose_count"))
            writer.writerows((day.isoformat(),species,label,count) for day,species,label,count in rows)
        click.echo(f"{len(rows)} групп; сумма доз: {sum(row[3] for row in rows)}.")

    @app.cli.command("verify-history")
    @click.option("--pet-id",type=int)
    def verify_all(pet_id):
        ids = select(Pet.id)
        if pet_id is not None:
            ids = ids.where(Pet.id==pet_id)
        keys=db.session.scalars(ids.order_by(Pet.id)).all()
        if not keys:
            raise click.ClickException("Карточки не найдены.")
        broken = []
        for pid in keys:
            pet = db.session.scalar(select(Pet).where(Pet.id==pid).with_for_update())
            ok, reason, _=verify_history(pet)
            db.session.commit()
            if not ok:
                broken.append(pid)
                click.echo(f"#{pid}: {reason}")
        if broken:
            raise click.ClickException(f"Нарушена целостность: {len(broken)} карточек из {len(keys)}.")
        click.echo(f"Целостность подтверждена: {len(keys)} карточек.")

    @app.cli.command("cleanup-expired")
    def cleanup_expired():
        total=db.session.execute(delete(UserSession).where(UserSession.expires_at <= now())).rowcount
        limits=db.session.execute(delete(LoginThrottle).where(LoginThrottle.until <= now())).rowcount
        db.session.commit()
        click.echo(f"Удалено истёкших сессий: {total}; счётчиков входа: {limits}.")
