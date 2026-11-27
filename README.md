# SIBERIA SANDBOX

Песочница для анализа вредоносного ПО под **Astra Linux 1.7.x и 1.8.x** для отделов информационной безопасности.

**Разработчик: Иван Сергеевич Бычков (Поль)**

Статический и динамический анализ Linux-образцов (ELF, shell, Python, Perl), статический разбор PE,
изолированная детонация, FakeNet, сигнатуры с MITRE ATT&CK, извлечение конфигураций вредоносов
и экспорт индикаторов в STIX 2.1 / MISP. Многопользовательский веб-интерфейс с ролями и журналом
действий, светлая и тёмная темы.

## Возможности

| Область | Что есть |
|---|---|
| Статика | MD5/SHA1/SHA256/SHA512, энтропия, ELF (секции, импорты, упаковщики), PE (imphash, импорты), эвристики скриптов + декодирование base64, строки и IOC (IP, URL, домены, BTC/XMR), YARA |
| Детонация | отдельная network namespace, bubblewrap (tmpfs-корень, системные каталоги ro), uid 64000, `no_new_privs`, пустой bounding set, лимиты памяти/процессов/размера файлов |
| Трассировка | auditd (exec, файлы, сокеты, fork, kill, ptrace, prctl, модули ядра, memfd). Защита `astra-ptrace-lock` **не** отключается |
| Сеть | FakeNet: DNS-синкхол, HTTP, TLS SNI, сырой TCP; запись PCAP и разбор потоков |
| Как в CAPE v2 | определение семейства (YARA `family` + поведение), экстракторы конфигов (XMRig, загрузчики, SSH-бэкдоры, таблицы учёток Mirai), рекурсивный разбор дроп-файлов, похожие образцы, комментарии аналитиков, экспорт STIX 2.1 и MISP |
| Вердикт | 39 поведенческих сигнатур + YARA, матрица MITRE ATT&CK, балл 0–10 |
| Безопасность | роли (наблюдатель / аналитик / администратор), сессии с HMAC, отзыв при смене пароля, PBKDF2-SHA256 600k, блокировка перебора, CSRF, CSP/HSTS/X-Frame-Options, белый список подсетей, HTTPS, журнал всех действий, персональные API-токены (хранится только хеш), hardening systemd, автоочистка |

## Установка

Поддерживаются Astra Linux SE **1.7.x** (Debian 10, Python 3.7) и **1.8.x** (Debian 12, Python 3.11), x86_64.
Установщик сам определяет версию. Для 1.7 подключается `repository-extended` (там пакет `yara`), а Python-модули ставятся
из `requirements-py37.txt`: это последние выпуски FastAPI/uvicorn с поддержкой Python 3.7.

> SIBERIA исполняет образцы **на том же сервере**. Ставьте её на выделенный сервер или ВМ анализа,
> а не на рабочие станции и не на боевые серверы. Сотрудники работают через браузер.

### Без интернета (закрытый контур)

1. На Astra **той же версии**, что и целевой сервер (1.7 или 1.8), с интернетом соберите комплект:
   ```bash
   sudo bash tools/build-offline.sh            # -> dist/siberia-sandbox-offline-<версия>-astra<1.7|1.8>/
   ```
2. Перенесите папку на сервер и выполните:
   ```bash
   sudo bash install-offline.sh
   sudo SIBERIA_ALLOWED_NETS="10.0.5.0/24" bash install-offline.sh   # доступ только из подсети ИБ
   ```
   Пакеты ставятся из локального репозитория `debs/`, Python-модули из `wheels/`, целостность
   проверяется по `SHA256SUMS`. Комплект для 1.7 не встанет на 1.8 и наоборот: установщик это проверяет.

### С интернетом

```bash
curl -fsSL https://raw.githubusercontent.com/brthr22/siberia-sandbox/main/install-siberia.sh | sudo bash
```

### После установки

- Интерфейс: `https://<IP>:8080` (самоподписанный сертификат `/etc/siberia/tls/`, можно заменить корпоративным).
- Первый администратор: логин `admin`, пароль в `/root/siberia-initial-admin.txt`. Смените пароль после входа.
- Сотрудники: `sudo siberia-admin create-user ivanov --role analyst --name "Иванов И.И."`
- Настройки: `/etc/siberia/siberia.env` (подсети, порт, сроки хранения, лимиты), затем `systemctl restart siberia-web siberia-worker`.
- Самопроверка: `sudo bash tests/e2e.sh` (48 проверок: роли, CSRF, перебор, токены, детонация, экспорт).

## Роли

| Роль | Права |
|---|---|
| Наблюдатель | просмотр отчётов, экспорт JSON/IOC/STIX/MISP, комментарии |
| Аналитик | + загрузка образцов, скачивание образцов/дропов/PCAP, повтор анализа, удаление своих задач, API-токен |
| Администратор | + пользователи, журнал действий, удаление любых задач |

## API

Токен выпускается в профиле пользователя (роль «Аналитик» и выше).

```bash
curl -k -H "Authorization: Bearer $TOKEN" -F file=@sample.elf -F timeout=60 https://<IP>:8080/api/submit
curl -k -H "Authorization: Bearer $TOKEN" https://<IP>:8080/api/task/1
curl -k -H "Authorization: Bearer $TOKEN" https://<IP>:8080/api/hash/<sha256>
curl -k -H "Authorization: Bearer $TOKEN" -o ioc.json https://<IP>:8080/task/1/stix.json
```

## Ограничения

- На Astra 1.7 используются более старые FastAPI 0.103 / Starlette 0.27 (Python 3.7 не поддерживается новыми выпусками).
  Ограничьте доступ к интерфейсу подсетью ИБ (`SIBERIA_ALLOWED_NETS`); по возможности используйте 1.8.
- Нет KVM-гостей: PE-файлы Windows разбираются только статически.
- Исполняются ELF x86/x86_64 и скрипты. Для ARM/MIPS выполняется только статика (qemu-user отсутствует в репозиториях Astra).

## Структура

```
siberia/static   статический анализ          siberia/dynamic  netns, FakeNet, bwrap, auditd
siberia/cape     семейства, конфиги, PCAP, STIX/MISP
siberia/web      интерфейс, авторизация, API  rules/           YARA-правила
deploy/          systemd, auditd              tools/           сборка офлайн-комплекта
```

© 2026 Иван Сергеевич Бычков (Поль). См. [LICENSE](LICENSE).
