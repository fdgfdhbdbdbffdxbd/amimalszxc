import re
from datetime import date

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from .models import AuditEvent, HomeCall, Pet, User, UserSession, Vaccination, db, now
from .security import (PASSWORDS, append_history, audit, decrypt, encrypt, invalidate_session,
                       login_budget, require, start_session, verify_history, verify_password)

auth = Blueprint("auth", __name__)
web = Blueprint("web", __name__)
STAFF = ("staff", "admin")
SPECIES = ("Кошка","Собака","Кролик","Другое")
STATUS = {"new":"Создана", "accepted":"Принята", "completed":"Выполнена", "cancelled":"Отменена"}
TRANSITIONS = {"new": ("accepted", "cancelled"), "accepted": ("completed", "cancelled"),
               "completed": (), "cancelled": ()}
EMAIL = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+")

def field(key, maximum, minimum=1):
    val = request.form.get(key, "").strip()
    if not minimum <= len(val) <= maximum:
        raise ValueError(f"Проверьте поле «{ {'name':'Имя','address':'Адрес','phone':'Телефон','species':'Вид','notes':'Примечание','diagnosis':'Диагноз','reason':'Причина исправления','display_name':'Имя','email':'Почта','vaccine':'Вакцина'}.get(key,key) }».")
    return val

def date_field(key, required=True):
    val = field(key, 10, 1 if required else 0)
    if not val:
        return None
    try:
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", val):
            raise ValueError
        d = date.fromisoformat(val)
    except ValueError:
        raise ValueError("Проверьте введённую дату.") from None
    if not 1900 <= d.year <= 2200:
        raise ValueError("Дата находится за пределами допустимого диапазона.")
    return d

def list_for_pets():
    q = select(Pet)
    return q.where(Pet.owner_id == g.user.id) if g.user.role == "client" else q

def pet_or_404(pet_id, *, locked=False):
    q = list_for_pets().where(Pet.id == pet_id)
    if locked:
        q = q.with_for_update()
    pet = db.session.scalar(q)
    if not pet:
        audit("access_denied", "pet", pet_id, outcome="denied")
        db.session.commit()
        abort(404)
    return pet

@auth.route("/register", methods=["GET","POST"])
def register():
    if g.user:
        return redirect(url_for("web.pets"))
    if request.method == "POST":
        try:
            email = field("email",254).lower()
            name = field("display_name",120)
            phone = field("phone",32,0)
            password = request.form.get("password","")
            if not EMAIL.fullmatch(email) or not 12 <= len(password) <= 128:
                raise ValueError("Проверьте почту и пароль: пароль должен быть длиной 12–128 символов.")
            if email.endswith("@demo.invalid"):
                raise ValueError("Этот домен зарезервирован для учебных данных.")
            if phone and not re.fullmatch(r"[0-9+() -]{5,32}",phone):
                raise ValueError("Некорректный номер телефона.")
            user = User(email=email,display_name=name,phone_enc=encrypt(phone) if phone else None,
                        password_hash=PASSWORDS.hash(password),role="client")
            db.session.add(user); db.session.flush()
            start_session(user)
            audit("register","user",user.id,actor=user.id)
            db.session.commit()
            return redirect(url_for("web.pets"))
        except IntegrityError:
            db.session.rollback()
            flash("Не удалось зарегистрировать этот адрес электронной почты.","error")
        except ValueError as exc:
            flash(str(exc),"error")
    return render_template("auth.html", register=True)

@auth.route("/login", methods=["GET","POST"])
def login():
    if g.user:
        return redirect(url_for("web.pets"))
    if request.method == "POST":
        if not login_budget(request.remote_addr or "local"):
            return render_template("error.html",code=429,message="Слишком много попыток. Повторите через 10 минут."),429
        email = request.form.get("email","").strip().lower()[:254]
        password = request.form.get("password","")[:129]
        user = db.session.scalar(select(User).where(User.email == email))
        if verify_password(user.password_hash if user else None,password) and user.active:
            if PASSWORDS.check_needs_rehash(user.password_hash):
                user.password_hash = PASSWORDS.hash(password)
            start_session(user)
            audit("login","user",user.id,actor=user.id)
            db.session.commit()
            return redirect(url_for("web.pets"))
        audit("login","user",outcome="denied")
        db.session.commit()
        flash("Неверная почта или пароль.","error")
    return render_template("auth.html",register=False)

@auth.post("/logout")
@require()
def logout():
    audit("logout","user",g.user.id)
    invalidate_session()
    db.session.commit()
    return redirect(url_for("web.home"))

@web.get("/")
def home():
    return render_template("home.html")

@web.get("/health")
def health():
    db.session.execute(db.text("SELECT 1"))
    return {"status":"ok"}

@web.route("/pets",methods=["GET","POST"])
@require()
def pets():
    if request.method == "POST":
        if g.user.role != "client":
            abort(403)
        try:
            name, species = field("name",80), field("species",50)
            birth = date_field("birth_date",False)
            if species not in SPECIES or (birth and birth > date.today()):
                raise ValueError("Проверьте вид питомца и дату рождения.")
            pet = Pet(owner_id=g.user.id,name=name,species=species,birth_date=birth)
            db.session.add(pet); db.session.flush()
            audit("pet_create","pet",pet.id)
            db.session.commit()
            return redirect(url_for("web.pet_details",pet_id=pet.id))
        except ValueError as exc:
            flash(str(exc),"error")
    archived = request.args.get("archived") == "1"
    q = list_for_pets().where(Pet.archived == archived)
    search = request.args.get("q","").strip()[:80]
    if search:
        q = q.where(Pet.name.icontains(search, autoescape=True))
    page = db.paginate(q.order_by(Pet.id.desc()),per_page=24,max_per_page=24,error_out=False)
    return render_template("pets.html",page=page,species=SPECIES,search=search,archived=archived)

@web.get("/pets/<int:pet_id>")
@require()
def pet_details(pet_id):
    pet = pet_or_404(pet_id,locked=True)
    ok, reason, rows = verify_history(pet)
    superseded = {row.corrects_version for row in rows}
    vaccines = db.session.scalars(select(Vaccination).filter_by(pet_id=pet.id)
                    .order_by(Vaccination.given_on.desc(),Vaccination.id.desc()).limit(100)).all()
    if g.user.role in STAFF:
        audit("pet_view","pet",pet.id,outcome="ok" if ok else "denied",detail="history_integrity" if not ok else "")
        db.session.commit()
    return render_template("pet.html",pet=pet,ok=ok,reason=reason,history=rows if ok else [],
                           superseded=superseded,vaccines=vaccines,today=date.today(),species=SPECIES)

@web.post("/pets/<int:pet_id>/edit")
@require()
def edit_pet(pet_id):
    pet = pet_or_404(pet_id,locked=True)
    if pet.archived:
        abort(409)
    try:
        name, species = field("name",80), field("species",50)
        birth = date_field("birth_date",False)
        if species not in SPECIES or (birth and birth > date.today()):
            raise ValueError("Проверьте вид питомца и дату рождения.")
        pet.name, pet.species, pet.birth_date = name,species,birth
        audit("pet_update","pet",pet.id)
        db.session.commit()
        flash("Карточка обновлена.","ok")
    except ValueError as exc:
        flash(str(exc),"error")
    return redirect(url_for("web.pet_details",pet_id=pet_id))

@web.post("/pets/<int:pet_id>/archive")
@require("client","admin")
def archive_pet(pet_id):
    pet = pet_or_404(pet_id,locked=True)
    archive = request.form.get("archive")
    if archive not in {"yes","no"}:
        abort(409)
    if (archive == "yes") == pet.archived:
        return redirect(url_for("web.pet_details",pet_id=pet.id))
    pet.archived = archive == "yes"
    audit("pet_archive" if pet.archived else "pet_restore","pet",pet.id)
    db.session.commit()
    return redirect(url_for("web.pet_details",pet_id=pet.id))

@web.post("/pets/<int:pet_id>/vaccinations")
@require(*STAFF)
def add_vaccination(pet_id):
    pet = pet_or_404(pet_id,locked=True)
    if pet.archived:
        abort(409)
    try:
        name = field("vaccine",120)
        given, due = date_field("given_on"), date_field("due_on",False)
        if given > date.today() or (due and due < given):
            raise ValueError("Дата вакцинации не может быть будущей, а следующая дата не может быть раньше неё.")
        row = Vaccination(pet_id=pet.id,staff_id=g.user.id,vaccine=name,given_on=given,due_on=due)
        db.session.add(row); db.session.flush()
        audit("vaccination_add","vaccination",row.id)
        db.session.commit()
        flash("Вакцинация сохранена.","ok")
    except ValueError as exc:
        flash(str(exc),"error")
    return redirect(url_for("web.pet_details",pet_id=pet_id))

@web.post("/pets/<int:pet_id>/history")
@require(*STAFF)
def add_history(pet_id):
    pet = pet_or_404(pet_id,locked=True)
    if pet.archived:
        abort(409)
    try:
        prev = request.form.get("corrects_version","").strip()
        if prev and not re.fullmatch(r"[1-9][0-9]{0,8}",prev):
            raise ValueError("Некорректный номер исправляемой версии.")
        target = int(prev) if prev else None
        row = append_history(pet,g.user.id,field("diagnosis",500),field("notes",4000,0),
                             field("reason",500,1 if target else 0),target)
        db.session.flush()
        audit("history_correct" if target else "history_add","history",row.id)
        db.session.commit()
        flash("Версия истории сохранена.","ok")
    except ValueError as exc:
        audit("history_write_rejected","pet",pet.id,outcome="denied")
        db.session.commit()
        flash(str(exc),"error")
    return redirect(url_for("web.pet_details",pet_id=pet_id))

@web.route("/calls",methods=["GET","POST"])
@require()
def calls():
    if request.method == "POST":
        if g.user.role != "client":
            abort(403)
        try:
            raw = field("pet_id",9)
            if not raw.isdigit():
                raise ValueError("Выберите питомца.")
            pet = pet_or_404(int(raw),locked=True)
            if pet.archived:
                abort(409)
            requested = date_field("preferred_on")
            if requested < date.today():
                raise ValueError("Дата выезда не может быть в прошлом.")
            row = HomeCall(pet_id=pet.id,requester_id=g.user.id,address_enc=encrypt(field("address",400)),
                           note_enc=encrypt(field("notes",1000,0)),preferred_on=requested)
            db.session.add(row); db.session.flush()
            audit("call_create","home_call",row.id)
            db.session.commit()
            flash("Заявка на вызов создана.","ok")
            return redirect(url_for("web.calls"))
        except ValueError as exc:
            flash(str(exc),"error")
    q = select(HomeCall)
    if g.user.role == "client":
        q = q.where(HomeCall.requester_id == g.user.id)
    else:
        audit("call_list_view","home_call")
        db.session.commit()
    page = db.paginate(q.order_by(HomeCall.id.desc()),per_page=20,max_per_page=20,error_out=False)
    own = db.session.scalars(list_for_pets().where(Pet.archived.is_(False)).order_by(Pet.name)).all() if g.user.role == "client" else []
    return render_template("calls.html",page=page,pets=own,today=date.today(),states=STATUS)

@web.post("/calls/<int:call_id>/status")
@require()
def change_call(call_id):
    q = select(HomeCall).where(HomeCall.id == call_id).with_for_update()
    if g.user.role == "client":
        q = q.where(HomeCall.requester_id == g.user.id)
    row = db.session.scalar(q)
    if not row:
        audit("access_denied","home_call",call_id,outcome="denied")
        db.session.commit()
        abort(404)
    state = request.form.get("status")
    allowed = TRANSITIONS[row.status]
    if g.user.role == "client":
        allowed = ("cancelled",) if row.status == "new" else ()
    if state not in allowed:
        audit("call_status_denied","home_call",row.id,outcome="denied")
        db.session.commit()
        abort(409)
    previous = row.status
    row.status = state
    audit("call_state","home_call",row.id,detail=f"{previous}:{state}")
    db.session.commit()
    return redirect(url_for("web.calls"))

@web.get("/audit")
@require("admin")
def audit_view():
    audit("audit_view","audit")
    db.session.commit()
    q = select(AuditEvent).order_by(AuditEvent.id.desc())
    page = db.paginate(q,per_page=30,max_per_page=30,error_out=False)
    return render_template("audit.html",page=page)

@web.route("/integrity",methods=["GET","POST"])
@require("admin")
def integrity():
    results = []
    if request.method == "POST":
        raw = request.form.get("pet_id","").strip()
        if not re.fullmatch(r"[1-9][0-9]{0,8}",raw):
            flash("Укажи ID карточки.","error")
        else:
            pet = pet_or_404(int(raw),locked=True)
            valid, reason, items = verify_history(pet)
            audit("verify_history","pet",pet.id,outcome="ok" if valid else "denied",
                  detail="valid" if valid else "failed")
            results.append((pet,valid,reason,len(items)))
            db.session.commit()
    return render_template("integrity.html",results=results)

@web.get("/staff")
@require("admin")
def staff():
    q = select(User).where(User.role.in_(STAFF)).order_by(User.id)
    return render_template("staff.html",people=db.session.scalars(q).all())

@web.post("/staff/<int:user_id>/toggle")
@require("admin")
def toggle_staff(user_id):
    person = db.session.scalar(select(User).where(User.id == user_id,User.role == "staff").with_for_update())
    if not person:
        abort(404)
    person.active = not person.active
    if not person.active:
        db.session.execute(db.delete(UserSession).where(UserSession.user_id == person.id))
    audit("staff_activate" if person.active else "staff_deactivate","user",person.id)
    db.session.commit()
    return redirect(url_for("web.staff"))
