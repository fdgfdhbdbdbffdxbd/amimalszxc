from base64 import urlsafe_b64encode
from pathlib import Path
import os
import secrets

path=Path(__file__).with_name(".env")
values={
    "POSTGRES_PASSWORD":secrets.token_urlsafe(27),
    "CLINIC_SECRET_KEY":secrets.token_urlsafe(42),
    "CLINIC_DATA_KEY":urlsafe_b64encode(os.urandom(32)).decode("ascii"),
    "CLINIC_HISTORY_HMAC_KEY":secrets.token_hex(32),
}
try:
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
except FileExistsError:
    print("Файл .env уже существует; ключи сохранены без изменений.")
else:
    with os.fdopen(fd,"w",encoding="utf-8") as file:
        for name,value in values.items():
            file.write(f"{name}={value}\n")
    print("Файл .env с новыми локальными ключами создан.")
