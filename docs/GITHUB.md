# Как перенести комплект в приватный GitHub

Если рядом с ZIP передан файл `VetClinic_History.bundle`, используйте его, чтобы сохранить реальные коммиты. В PowerShell перейдите в каталог, где лежит пакет, затем выполните:

```powershell
git clone .\VetClinic_History.bundle vet-clinic
cd vet-clinic
git log --oneline
```

Если GitHub CLI установлен, создайте новый приватный репозиторий и отправьте ветку:

```powershell
gh auth login --hostname github.com --web
gh repo create vet-clinic --private --source=. --remote=github --push
```

Если репозиторий уже создан и **пуст**, вместо второй строки укажите его фактический URL:

```powershell
git remote add github https://github.com/ВАШ_ЛОГИН/НАЗВАНИЕ.git
git push -u github main
```

Если репозиторий уже содержит ветку с материалами, не перезаписывайте её принудительно: используйте отдельную ветку или новый репозиторий. Перед отправкой не добавляйте `.env`, базы, реальную информацию о клиентах или пароли из демонстрационного запуска. Даты коммитов отражают фактическую работу и не имитируют прошедшие недели.
