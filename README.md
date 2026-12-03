# secure-net-app

Навчальний захищений клієнт-серверний застосунок (ПР № 5-7): FastAPI + TLS + bcrypt + JWT + TOTP-MFA + rate limiting + JSON-логи + CI з перевірками безпеки.

## Топологія (два вузли)
| Вузол | Роль | IP |
|---|---|---|
| ВМ Ubuntu | сервер | 192.168.56.101 (VirtualBox host-only, `enp0s8`) |
| Хост Windows | клієнт | 192.168.56.1 |

Сервер слухає `0.0.0.0`: HTTP на `8000` (без шифрування) і HTTPS на `8443` (TLS). У брандмауері ВМ потрібні `8000/tcp` і `8443/tcp`.

## Структура
```
server/    app.py, security.py, ratelimit.py, models.py, logger_setup.py, users.json, scripts/gencerts.sh
client/    client.py (CLI-клієнт), bench.py (HTTP vs HTTPS)
tools/     analyze_logs.py (аналіз логів), users_tool.py (створення користувачів)
tests/     test_app.py
.github/workflows/security.yml
```

## Сервер (ВМ)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# сертифікати: CA + сертифікат сервера, у SAN додається IP сервера
bash server/scripts/gencerts.sh 192.168.56.101

# облікові записи (у репозиторії вже є users.json з bcrypt-хешами: admin / alice)
python tools/users_tool.py add admin --role admin --password 'Admin#2026'
python tools/users_tool.py add alice --role user  --password 'Alice#2026'

# HTTP :8000 і HTTPS :8443
RL_MAX=60 uvicorn server.app:app --host 0.0.0.0 --port 8000 &
RL_MAX=60 uvicorn server.app:app --host 0.0.0.0 --port 8443 \
  --ssl-keyfile server/certs/server.key --ssl-certfile server/certs/server.crt &
```
Файл `server/certs/ca.crt` скопіюйте на клієнтський вузол.

## Клієнт (хост, PowerShell)
```powershell
pip install requests pyotp pyjwt
$H = "192.168.56.101"
python client\client.py echo --http --host $H
python client\client.py tls-info --host $H --ca ca.crt
python client\client.py login --host $H --ca ca.crt --user alice --password 'Alice#2026'
python client\client.py token-info
python client\client.py me --host $H --ca ca.crt
python client\client.py admin-users --host $H --ca ca.crt        # 403 для alice
python client\client.py refresh --host $H --ca ca.crt
python client\client.py logout --host $H --ca ca.crt
python client\client.py brute --host $H --ca ca.crt --user alice --wrong 8   # 401 x5, далі 429
python client\client.py flood --host $H --ca ca.crt --n 100
python client\client.py mfa-setup --host $H --ca ca.crt          # після входу admin
python client\client.py mfa-enable --host $H --ca ca.crt --code (python client\client.py totp --secret $S)
python client\bench.py --host $H --ca ca.crt --n 300             # на сервері RL_MAX=100000
```

## Аналіз журналу (сервер)
```bash
python tools/analyze_logs.py --summary
python tools/analyze_logs.py --suspicious
python tools/analyze_logs.py --event login_failed,account_locked --limit 6
python tools/analyze_logs.py --user alice
python tools/analyze_logs.py --ip 192.168.56.1
python tools/analyze_logs.py --since 2026-12-03T21:00:00Z --until 2026-12-03T22:00:00Z
```

## Безпека
- TLS з власним CA, клієнт завжди перевіряє ланцюг і ім'я (SAN); `verify=False` не використовується.
- Паролі лише у вигляді bcrypt (cost 12); однакова відповідь для невідомого користувача і хибного пароля.
- JWT HS256 з фіксованим списком алгоритмів, `exp`, `jti`, `iss`; refresh/logout через відкликання `jti`; роль перевіряється на сервері за базою.
- TOTP (RFC 6238) із захистом від повторного використання коду.
- Rate limit: ковзне вікно на IP (`RL_MAX` запитів за `RL_WINDOW` = 10 с; за замовчуванням 30, у тестах 60) + блокування входу після 5 невдач на 60 с (429, Retry-After).
- JSON-логи з маскуванням секретів.
- CI (GitHub Actions): pytest, Bandit, pip-audit.

Змінні середовища: `JWT_SECRET`, `JWT_TTL_SEC`, `RL_MAX`, `RL_WINDOW`, `LOGIN_MAX_FAILS`, `LOGIN_WINDOW`, `LOGIN_LOCK`, `USERS_FILE`, `APP_LOG`.
