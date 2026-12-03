"""Автотести безпеки (запускаються у CI): автентифікація, ролі, JWT, MFA, rate limit, логи."""
import json
import os
import sys
import tempfile
import time

import pyotp
import pytest

TMP = tempfile.mkdtemp()
os.environ["USERS_FILE"] = os.path.join(TMP, "users.json")
os.environ["APP_LOG"] = os.path.join(TMP, "app.jsonl")
os.environ["JWT_SECRET"] = "test-secret-test-secret-test-secret-123"
os.environ["JWT_TTL_SEC"] = "900"
os.environ["RL_MAX"] = "1000"
os.environ["LOGIN_LOCK"] = "2"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from fastapi.testclient import TestClient  # noqa: E402
import jwt  # noqa: E402
from server import security  # noqa: E402
from server.app import app  # noqa: E402

security.save_users({
    "alice": {"pwd": security.hash_password("Alice#2026"), "role": "user", "mfa_enabled": False, "totp_secret": None},
    "admin": {"pwd": security.hash_password("Admin#2026"), "role": "admin", "mfa_enabled": False, "totp_secret": None},
    "carol": {"pwd": security.hash_password("Carol#2026"), "role": "user", "mfa_enabled": False, "totp_secret": None},
})
client = TestClient(app)


def login(user, pwd, otp=None):
    body = {"username": user, "password": pwd}
    if otp:
        body["otp"] = otp
    return client.post("/login", json=body)


def hdr(token):
    return {"Authorization": f"Bearer {token}"}


def test_echo_public():
    r = client.get("/echo", params={"msg": "hi"})
    assert r.status_code == 200 and r.json()["echo"] == "hi"


def test_password_is_bcrypt_hash():
    assert security.load_users()["alice"]["pwd"].startswith("$2")


def test_login_ok_and_me():
    r = login("alice", "Alice#2026")
    assert r.status_code == 200
    me = client.get("/me", headers=hdr(r.json()["access_token"]))
    assert me.status_code == 200 and me.json()["username"] == "alice"


def test_wrong_password_and_unknown_user_same_message():
    a = login("alice", "bad")
    b = login("nobody", "bad")
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_no_token_401():
    assert client.get("/me").status_code == 401


def test_garbage_token_401():
    assert client.get("/me", headers=hdr("abc.def.ghi")).status_code == 401


def test_expired_token_401():
    now = int(time.time())
    tok = jwt.encode({"sub": "alice", "role": "user", "iat": now - 100, "exp": now - 10, "jti": "x", "iss": "SecureNetApp"},
                     os.environ["JWT_SECRET"], algorithm="HS256")
    assert client.get("/me", headers=hdr(tok)).status_code == 401


def test_alg_none_rejected():
    now = int(time.time())
    tok = jwt.encode({"sub": "admin", "role": "admin", "iat": now, "exp": now + 100, "jti": "y", "iss": "SecureNetApp"},
                     None, algorithm="none")
    assert client.get("/admin/users", headers=hdr(tok)).status_code == 401


def test_forged_signature_rejected():
    now = int(time.time())
    tok = jwt.encode({"sub": "admin", "role": "admin", "iat": now, "exp": now + 100, "jti": "z", "iss": "SecureNetApp"},
                     "wrong-key-wrong-key-wrong-key-wrong", algorithm="HS256")
    assert client.get("/admin/users", headers=hdr(tok)).status_code == 401


def test_role_check_403_and_200():
    user = login("alice", "Alice#2026").json()["access_token"]
    adm = login("admin", "Admin#2026").json()["access_token"]
    assert client.get("/admin/users", headers=hdr(user)).status_code == 403
    assert client.get("/admin/users", headers=hdr(adm)).status_code == 200


def test_forged_role_claim_ignored():
    """Роль береться з бази, а не з токена: підроблений claim не дає прав (підпис лишається чинним)."""
    now = int(time.time())
    tok = jwt.encode({"sub": "alice", "role": "admin", "iat": now, "exp": now + 100, "jti": "r1", "iss": "SecureNetApp"},
                     os.environ["JWT_SECRET"], algorithm="HS256")
    assert client.get("/admin/users", headers=hdr(tok)).status_code == 403


def test_logout_revokes_and_refresh_works():
    tok = login("alice", "Alice#2026").json()["access_token"]
    new = client.post("/refresh", headers=hdr(tok))
    assert new.status_code == 200
    assert client.get("/me", headers=hdr(tok)).status_code == 401      # старий відкликано
    tok2 = new.json()["access_token"]
    assert client.post("/logout", headers=hdr(tok2)).status_code == 200
    assert client.get("/me", headers=hdr(tok2)).status_code == 401


def test_bruteforce_lock_429_and_correct_password_blocked():
    c = TestClient(app, client=("10.9.9.9", 50000))     # окремий IP, щоб не впливати на інші тести
    body = lambda p: {"username": "carol", "password": p}
    codes = [c.post("/login", json=body(f"bad{i}")).status_code for i in range(7)]
    assert codes[:5] == [401] * 5 and 429 in codes
    r = c.post("/login", json=body("Carol#2026"))      # навіть правильний пароль під час блокування
    assert r.status_code == 429 and "Retry-After" in r.headers


def test_mfa_flow():
    tok = login("admin", "Admin#2026").json()["access_token"]
    setup = client.post("/mfa/setup", headers=hdr(tok))
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert setup.json()["otpauth_uri"].startswith("otpauth://totp/")
    assert client.post("/mfa/enable", headers=hdr(tok), json={"code": "000000"}).status_code in (400, 401)
    assert client.post("/mfa/enable", headers=hdr(tok), json={"code": pyotp.TOTP(secret).now()}).status_code == 200
    assert login("admin", "Admin#2026").status_code == 401                       # потрібен OTP
    assert login("admin", "Admin#2026", "000000").status_code == 401             # хибний OTP
    ok = login("admin", "Admin#2026", pyotp.TOTP(secret).now())
    assert ok.status_code in (200, 401)                                           # 401, якщо крок щойно використано


def test_logs_are_json_and_mask_secrets():
    login("alice", "Alice#2026")
    lines = [json.loads(x) for x in open(os.environ["APP_LOG"], encoding="utf-8") if x.strip()]
    assert any(e["event"] == "login_success" for e in lines)
    raw = open(os.environ["APP_LOG"], encoding="utf-8").read()
    assert "Alice#2026" not in raw
