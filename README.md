# secure-net-app

Навчальний захищений клієнт-серверний застосунок (ПР № 5-7): FastAPI + TLS + bcrypt + JWT + TOTP-MFA + rate limiting + JSON-логи + CI з перевірками безпеки.

## Структура
```
server/    app.py, security.py, ratelimit.py, models.py, logger_setup.py, scripts/gencerts.sh
client/    client.py (CLI-клієнт), bench.py (HTTP vs HTTPS)
tools/     analyze_logs.py (аналіз логів), users_tool.py (створення користувачів)
tests/     test_app.py
.github/workflows/security.yml
```

## Запуск
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# сертифікати (додатково вкажіть IP сервера)
bash server/scripts/gencerts.sh 192.168.56.10

# користувачі (bcrypt)
python tools/users_tool.py add admin --role admin --password 'Admin#2026'
python tools/users_tool.py add alice --role user  --password 'Alice#2026'

# сервер: HTTP :8000 (без шифрування) і HTTPS :8443
uvicorn server.app:app --host 0.0.0.0 --port 8000 &
uvicorn server.app:app --host 0.0.0.0 --port 8443 \
  --ssl-keyfile server/certs/server.key --ssl-certfile server/certs/server.crt &
```

## Клієнт
```bash
python client/client.py echo --http --host 192.168.56.10
python client/client.py tls-info --host 192.168.56.10 --ca server/certs/ca.crt
python client/client.py login --host 192.168.56.10 --ca server/certs/ca.crt --user alice --password 'Alice#2026'
python client/client.py me --host 192.168.56.10 --ca server/certs/ca.crt
python client/client.py admin-users --host 192.168.56.10 --ca server/certs/ca.crt   # 403 для user
python client/client.py brute --user alice --ca server/certs/ca.crt                 # 401 ... 429
python client/bench.py --ca server/certs/ca.crt --n 200                             # RL_MAX=100000 на сервері
python tools/analyze_logs.py --suspicious
```

## Безпека
- TLS з власним CA, клієнт завжди перевіряє ланцюг і ім'я (SAN); `verify=False` не використовується.
- Паролі лише у вигляді bcrypt (cost 12); однакова відповідь для невідомого користувача і хибного пароля.
- JWT HS256 з фіксованим списком алгоритмів, `exp`, `jti`, `iss`; refresh/logout через відкликання `jti`; роль перевіряється на сервері за базою.
- TOTP (RFC 6238) із захистом від повторного використання коду.
- Rate limit: ковзне вікно на IP + блокування входу після 5 невдач (429, Retry-After).
- JSON-логи з маскуванням секретів.
- CI: pytest, Bandit, pip-audit.

Змінні середовища: `JWT_SECRET`, `JWT_TTL_SEC`, `RL_MAX`, `RL_WINDOW`, `LOGIN_MAX_FAILS`, `LOGIN_LOCK`, `USERS_FILE`, `APP_LOG`.
