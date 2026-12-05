"""Optional evidence script. Uses a fresh dedicated PostgreSQL database and synthetic data."""
from datetime import date, timedelta
from pathlib import Path
import re
from threading import Thread

from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

from clinic import create_app

DEST = Path("evidence")
CODES = re.compile(r"(admin|vet|client)@demo\.invalid : ([^\s]+)")
ADDRESS = "Учебная улица, дом 12 (вымышленный адрес)"
BASE = "http://127.0.0.1:8125"

def login(page, username, code):
    page.context.clear_cookies()
    page.goto(f"{BASE}/login")
    page.locator("input[name=email]").fill(username+"@demo.invalid")
    page.locator("input[name=password]").fill(code)
    page.get_by_role("button",name="Войти").click()
    page.wait_for_url(f"{BASE}/pets")
    return page

def screenshot(page,name):
    page.screenshot(path=str(DEST/name),full_page=True)

def main():
    import os
    DEST.mkdir(exist_ok=True)
    app=create_app()
    cli=app.test_cli_runner()
    result=cli.invoke(args=["init-db"])
    if result.exit_code:
        raise result.exception
    result=cli.invoke(args=["seed-demo"])
    if result.exit_code:
        raise result.exception
    creds=dict(CODES.findall(result.output))
    assert len(creds)==3
    result=cli.invoke(args=["export-vaccinations",str(DEST/"vaccinations_export.csv")])
    assert result.exit_code==0, result.output
    print(result.output.strip())
    result=cli.invoke(args=["verify-history"])
    assert result.exit_code==0, result.output
    print(result.output.strip())
    srv=make_server("127.0.0.1",8125,app,threaded=True)
    thread=Thread(target=srv.serve_forever,daemon=True)
    thread.start()
    try:
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path=os.getenv("CLINIC_EVIDENCE_BROWSER") or None,
                args=["--no-sandbox","--disable-dev-shm-usage","--disable-gpu",
                      "--no-zygote","--single-process","--disable-background-networking"])
            try:
                public=browser.new_page(viewport={"width":1440,"height":920},locale="ru-RU")
                public.goto(BASE)
                screenshot(public,"01_home.png")
                client=login(public,"client",creds["client"])
                client.goto(f"{BASE}/calls")
                client.locator("input[name=preferred_on]").fill(str(date.today()+timedelta(days=2)))
                client.locator("input[name=address]").fill(ADDRESS)
                client.locator("textarea[name=notes]").fill("Вымышленная заявка на консультацию.")
                client.get_by_role("button",name="Отправить заявку").click()
                client.get_by_text(ADDRESS,exact=False).wait_for()
                screenshot(client,"02_client_call.png")
                response=client.goto(f"{BASE}/audit")
                assert response.status==403
                screenshot(client,"03_role_denied.png")
                vet=login(public,"vet",creds["vet"])
                vet.goto(f"{BASE}/pets/1")
                vet.get_by_text("Добавить осмотр или исправление",exact=True).click()
                vet.locator("input[name=diagnosis]").fill("Осмотр: уточнение записи")
                vet.locator("textarea[name=notes]").fill("Демонстрационное уточнение. Реальных сведений нет.")
                vet.locator("select[name=corrects_version]").select_option("1")
                vet.locator("input[name=reason]").fill("Добавлены результаты повторного осмотра.")
                vet.get_by_role("button",name="Сохранить версию").click()
                vet.get_by_text("Заменена новой версией",exact=True).wait_for()
                vet.get_by_text("Добавить вакцинацию",exact=True).click()
                vet.locator("input[name=vaccine]").fill("Комплексная")
                vet.locator("input[name=given_on]").fill(str(date.today()-timedelta(days=2)))
                vet.locator("input[name=due_on]").fill(str(date.today()+timedelta(days=363)))
                vet.locator("form[action$='/vaccinations']").get_by_role("button",name="Сохранить").click()
                vet.get_by_text("Вакцинация сохранена.",exact=True).wait_for()
                screenshot(vet,"04_history_vaccination.png")
                admin=login(public,"admin",creds["admin"])
                admin.goto(f"{BASE}/integrity")
                admin.locator("input[name=pet_id]").fill("1")
                admin.get_by_role("button",name="Проверить").click()
                admin.get_by_text("Найдено версий: 2",exact=True).wait_for()
                screenshot(admin,"05_integrity.png")
                admin.goto(f"{BASE}/audit")
                admin.get_by_text("history_correct",exact=True).wait_for()
                screenshot(admin,"06_audit.png")
            finally:
                browser.close()
    finally:
        srv.shutdown()
        thread.join(timeout=10)

if __name__=="__main__":
    main()
