"""Паролі (bcrypt), токени JWT, ролі, TOTP."""
import hmac
import json
import os
import secrets
import threading
import time
import uuid

import bcrypt
import jwt
import pyotp

BASE = os.path.dirname(os.path.abspath(__file__))
USERS_PATH = os.environ.get("USERS_FILE", os.path.join(BASE, "users.json"))
SECRET_PATH = os.path.join(BASE, ".jwt_secret")
JWT_ALG = "HS256"
BCRYPT_COST = 12
ISSUER = "SecureNetApp"

_lock = threading.Lock()
_revoked = {}      # jti -> exp (чорний список відкликаних токенів)
_last_step = {}    # (логін, призначення) -> останній використаний крок TOTP (захист від повтору коду)


class TokenRevoked(Exception):
    pass


# ---------- користувачі ----------

def load_users():
    if not os.path.exists(USERS_PATH):
        return {}
    with open(USERS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def save_users(users):
    tmp = USERS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(users, f, ensure_ascii=False, indent=2)
    os.replace(tmp, USERS_PATH)


def hash_password(password):
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(BCRYPT_COST)).decode()


_DUMMY_HASH = hash_password("dummy-password-for-timing")


def authenticate(username, password):
    """Повертає запис користувача або None. Для неіснуючого логіна перевірка
    виконується з фіктивним хешем, щоб час відповіді не розкривав існування акаунта."""
    user = load_users().get(username)
    stored = user["pwd"].encode() if user else _DUMMY_HASH.encode()
    try:
        ok = bcrypt.checkpw(password.encode("utf-8"), stored)
    except ValueError:        # пароль довший за 72 байти
        ok = False
    return user if (user and ok) else None


def get_user(username):
    return load_users().get(username)


# ---------- JWT ----------

def jwt_ttl():
    return int(os.environ.get("JWT_TTL_SEC", "900"))


def _secret():
    """Секрет з JWT_SECRET або випадковий ключ у server/.jwt_secret (поза репозиторієм)."""
    env = os.environ.get("JWT_SECRET")
    if env:
        return env
    with _lock:
        if not os.path.exists(SECRET_PATH):
            fd = os.open(SECRET_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(secrets.token_hex(32))
        with open(SECRET_PATH, "r") as f:
            return f.read().strip()


def create_token(sub, role):
    now = int(time.time())
    payload = {"sub": sub, "role": role, "iat": now, "exp": now + jwt_ttl(), "jti": uuid.uuid4().hex, "iss": ISSUER}
    return jwt.encode(payload, _secret(), algorithm=JWT_ALG)


def decode_token(token):
    """Перевіряє підпис, термін дії, обов'язкові claims і чорний список."""
    payload = jwt.decode(token, _secret(), algorithms=[JWT_ALG], issuer=ISSUER,
                         options={"require": ["exp", "iat", "sub", "jti"]})
    with _lock:
        if payload["jti"] in _revoked:
            raise TokenRevoked()
    return payload


def revoke_token(payload):
    now = time.time()
    with _lock:
        for jti in [j for j, exp in _revoked.items() if exp < now]:
            del _revoked[jti]
        _revoked[payload["jti"]] = payload["exp"]


# ---------- TOTP ----------

def new_totp_secret():
    return pyotp.random_base32()


def totp_uri(secret, username):
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)


def verify_totp(username, secret, code, purpose="login"):
    """Код дійсний у межах ±1 кроку (30 с) і не може бути використаний повторно (окремо для входу й підключення)."""
    totp = pyotp.TOTP(secret)
    now = time.time()
    for offset in (-1, 0, 1):
        moment = now + 30 * offset
        if hmac.compare_digest(totp.at(moment), code):
            step = int(moment // 30)
            with _lock:
                if step <= _last_step.get((username, purpose), 0):
                    return False
                _last_step[(username, purpose)] = step
            return True
    return False


def enable_totp(username, secret):
    users = load_users()
    users[username]["totp_secret"] = secret
    users[username]["mfa_enabled"] = True
    users[username].pop("totp_pending", None)
    save_users(users)


def set_pending_totp(username, secret):
    users = load_users()
    users[username]["totp_pending"] = secret
    save_users(users)
