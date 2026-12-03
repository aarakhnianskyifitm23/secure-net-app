"""Безпечний мережевий застосунок: echo, TLS, bcrypt, JWT, MFA (TOTP), rate-limit, JSON-журнал."""
import time

import jwt
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from server import security
from server.logger_setup import log_event
from server.models import LoginIn, OtpIn, TokenOut
from server.ratelimit import LoginGuard, SlidingWindow

app = FastAPI(title="Secure Net App", docs_url=None, redoc_url=None, openapi_url=None)
RATE = SlidingWindow()
GUARD = LoginGuard()


def client_ip(request: Request):
    return request.client.host if request.client else "unknown"


def too_many(detail, retry_after):
    return JSONResponse({"detail": detail}, status_code=429, headers={"Retry-After": str(retry_after)})


@app.middleware("http")
async def protect_and_log(request: Request, call_next):
    """Глобальний ліміт запитів на IP, обробка помилок і журнал усіх запитів."""
    ip = client_ip(request)
    allowed, retry = RATE.allow(ip)
    if not allowed:
        log_event("rate_limited", "WARNING", ip=ip, method=request.method, path=request.url.path, status=429)
        return too_many("Too many requests", retry)
    started = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception as exc:    # необроблена помилка: журнал і безпечна відповідь
        log_event("error", "ERROR", ip=ip, method=request.method, path=request.url.path, reason=type(exc).__name__)
        response = JSONResponse({"detail": "Internal server error"}, status_code=500)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    log_event("request", ip=ip, user=getattr(request.state, "user", None), method=request.method,
              path=request.url.path, status=response.status_code,
              ms=round((time.perf_counter() - started) * 1000, 1))
    return response


# ---------- публічні ендпоінти ----------

@app.get("/health")
def health():
    return {"ok": True}


@app.get("/echo")
def echo(request: Request, msg: str = Query(default="", max_length=256)):
    """Мінімальний протокол «запит-відповідь»; scheme показує, чи був канал зашифрований."""
    return {"echo": msg, "scheme": request.url.scheme, "server_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


@app.post("/login", response_model=TokenOut)
def login(request: Request, data: LoginIn):
    ip = client_ip(request)
    left = GUARD.blocked(ip, data.username)
    if left:                                    # блокування перевіряється ДО пароля
        log_event("login_blocked", "WARNING", ip=ip, user=data.username, retry_after=left)
        return too_many("Too many failed attempts", left)

    def failed(reason, detail):
        locked = GUARD.fail(ip, data.username)
        log_event("login_failed", "WARNING", ip=ip, user=data.username, reason=reason)
        if locked:
            log_event("account_locked", "WARNING", ip=ip, user=data.username, lock_seconds=GUARD.lock_seconds)
        raise HTTPException(status_code=401, detail=detail)

    user = security.authenticate(data.username, data.password)
    if user is None:
        known = security.get_user(data.username) is not None
        failed("bad_password" if known else "unknown_user", "Invalid credentials")
    if user.get("mfa_enabled"):
        if not data.otp:
            log_event("mfa_required", ip=ip, user=data.username)
            raise HTTPException(status_code=401, detail="OTP required")
        if not security.verify_totp(data.username, user["totp_secret"], data.otp):
            failed("bad_otp", "Invalid OTP")
    GUARD.success(data.username)
    token = security.create_token(data.username, user.get("role", "user"))
    log_event("login_success", ip=ip, user=data.username, mfa=bool(user.get("mfa_enabled")))
    return TokenOut(access_token=token, expires_in=security.jwt_ttl())


# ---------- сесії та контроль доступу ----------

def current_user(request: Request):
    ip = client_ip(request)
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        log_event("auth_missing_token", "WARNING", ip=ip, path=request.url.path)
        raise HTTPException(status_code=401, detail="Missing token", headers={"WWW-Authenticate": "Bearer"})
    try:
        payload = security.decode_token(header[7:])
    except jwt.ExpiredSignatureError:
        log_event("token_expired", "WARNING", ip=ip, path=request.url.path)
        raise HTTPException(status_code=401, detail="Token expired", headers={"WWW-Authenticate": "Bearer"})
    except security.TokenRevoked:
        log_event("token_revoked", "WARNING", ip=ip, path=request.url.path)
        raise HTTPException(status_code=401, detail="Token revoked", headers={"WWW-Authenticate": "Bearer"})
    except jwt.InvalidTokenError:
        log_event("token_invalid", "WARNING", ip=ip, path=request.url.path)
        raise HTTPException(status_code=401, detail="Invalid token", headers={"WWW-Authenticate": "Bearer"})
    user = security.get_user(payload["sub"])
    if user is None:
        log_event("token_invalid", "WARNING", ip=ip, user=payload["sub"], reason="user_deleted")
        raise HTTPException(status_code=401, detail="Invalid token")
    request.state.user = payload["sub"]
    payload["role"] = user.get("role", "user")        # актуальна роль із бази, а не з токена
    return payload


def require_admin(request: Request, payload=Depends(current_user)):
    if payload["role"] != "admin":
        log_event("access_denied", "WARNING", ip=client_ip(request), user=payload["sub"], path=request.url.path)
        raise HTTPException(status_code=403, detail="Admin role required")
    return payload


@app.get("/me")
def me(payload=Depends(current_user)):
    return {"user": payload["sub"], "role": payload["role"], "exp": payload["exp"]}


@app.get("/admin/users")
def admin_users(request: Request, payload=Depends(require_admin)):
    log_event("admin_action", ip=client_ip(request), user=payload["sub"], action="list_users")
    return [{"username": name, "role": rec.get("role", "user"), "mfa_enabled": bool(rec.get("mfa_enabled"))}
            for name, rec in security.load_users().items()]


@app.post("/refresh", response_model=TokenOut)
def refresh(request: Request, payload=Depends(current_user)):
    security.revoke_token(payload)
    log_event("token_refreshed", ip=client_ip(request), user=payload["sub"])
    return TokenOut(access_token=security.create_token(payload["sub"], payload["role"]), expires_in=security.jwt_ttl())


@app.post("/logout")
def logout(request: Request, payload=Depends(current_user)):
    security.revoke_token(payload)
    log_event("logout", ip=client_ip(request), user=payload["sub"])
    return {"detail": "Logged out"}


# ---------- MFA (TOTP) ----------

@app.post("/mfa/setup")
def mfa_setup(request: Request, payload=Depends(current_user)):
    user = security.get_user(payload["sub"])
    if user.get("mfa_enabled"):
        raise HTTPException(status_code=409, detail="MFA already enabled")
    secret = security.new_totp_secret()
    security.set_pending_totp(payload["sub"], secret)
    log_event("mfa_setup_started", ip=client_ip(request), user=payload["sub"])
    return {"secret": secret, "otpauth_uri": security.totp_uri(secret, payload["sub"])}


@app.post("/mfa/enable")
def mfa_enable(request: Request, data: OtpIn, payload=Depends(current_user)):
    ip, name = client_ip(request), payload["sub"]
    pending = security.get_user(name).get("totp_pending")
    if not pending:
        raise HTTPException(status_code=409, detail="Call /mfa/setup first")
    if not security.verify_totp(name, pending, data.code, purpose="enable"):
        log_event("mfa_enable_failed", "WARNING", ip=ip, user=name)
        raise HTTPException(status_code=401, detail="Invalid OTP")
    security.enable_totp(name, pending)
    log_event("mfa_enabled", ip=ip, user=name)
    return {"detail": "MFA enabled"}
