"""CLI-клієнт: echo HTTP/HTTPS, TLS-інформація, вхід, JWT-запити, MFA (TOTP), тести brute force і flood."""
import argparse
import base64
import getpass
import json
import os
import socket
import ssl
import sys
import time
from collections import Counter

import pyotp
import requests

TOKEN_FILE = os.environ.get("TOKEN_FILE", ".token")


def base_url(args):
    if args.http:
        return f"http://{args.host}:{args.http_port}"
    return f"https://{args.host}:{args.https_port}"


def verify_arg(args):
    """Перевірка сертифіката ЗАВЖДИ ввімкнена: власний CA або системне сховище."""
    if args.http:
        return True
    return args.ca if args.ca else True


def call(args, method, path, **kw):
    url = base_url(args) + path
    try:
        resp = requests.request(method, url, verify=verify_arg(args), timeout=10, **kw)
    except requests.exceptions.SSLError as exc:
        print(f"TLS ERROR: {exc}")
        sys.exit(2)
    except requests.exceptions.RequestException as exc:
        print(f"CONNECTION ERROR: {exc}")
        sys.exit(2)
    return resp


def show(resp):
    try:
        body = json.dumps(resp.json(), ensure_ascii=False)
    except ValueError:
        body = resp.text
    extra = f"  Retry-After: {resp.headers['Retry-After']}" if "Retry-After" in resp.headers else ""
    print(f"HTTP {resp.status_code}  {body}{extra}")


def load_token():
    if not os.path.exists(TOKEN_FILE):
        return None
    with open(TOKEN_FILE, "r", encoding="utf-8") as f:
        return f.read().strip()


def auth_headers(args):
    token = args.token or load_token()
    return {"Authorization": f"Bearer {token}"} if token else {}


def ask_password(args):
    return args.password or getpass.getpass("Password: ")


def save_token(resp):
    if resp.status_code == 200:
        with open(TOKEN_FILE, "w", encoding="utf-8") as f:
            f.write(resp.json()["access_token"])
        print(f"(token saved to {TOKEN_FILE})")


# ---------- команди ----------

def cmd_echo(args):
    resp = call(args, "GET", "/echo", params={"msg": args.msg})
    show(resp)


def cmd_tls_info(args):
    """Показує параметри TLS-з'єднання: версія, набір шифрів, сертифікат, SAN, результат перевірки."""
    ctx = ssl.create_default_context(cafile=args.ca) if args.ca else ssl.create_default_context()
    try:
        with socket.create_connection((args.host, args.https_port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=args.host) as tls:
                cert = tls.getpeercert()
                name, proto, bits = tls.cipher()
                print(f"TLS version  : {tls.version()}")
                print(f"Cipher suite : {name} ({bits} bit)")
                print(f"Subject      : {dict(x[0] for x in cert['subject'])}")
                print(f"Issuer       : {dict(x[0] for x in cert['issuer'])}")
                print(f"SAN          : {', '.join(v for _, v in cert.get('subjectAltName', []))}")
                print(f"Valid        : {cert['notBefore']}  ->  {cert['notAfter']}")
                print("Verification : OK (chain and hostname verified)")
    except ssl.SSLCertVerificationError as exc:
        print(f"Verification : FAILED - {exc.verify_message} (code {exc.verify_code})")
        sys.exit(2)
    except OSError as exc:
        print(f"CONNECTION ERROR: {exc}")
        sys.exit(2)


def cmd_login(args):
    body = {"username": args.user, "password": ask_password(args)}
    if args.otp:
        body["otp"] = args.otp
    resp = call(args, "POST", "/login", json=body)
    if resp.status_code == 200:
        data = resp.json()
        print(f"HTTP 200  login ok, token type {data['token_type']}, expires in {data['expires_in']} s")
        save_token(resp)
    else:
        show(resp)


def decode_part(part):
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def cmd_token_info(args):
    token = args.token or load_token()
    if not token:
        print("No token (run login first)")
        sys.exit(1)
    header, payload, _ = token.split(".")
    h, p = decode_part(header), decode_part(payload)
    print("Header :", h)
    print("Claims :", p)
    print("Issued :", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(p["iat"])))
    print("Expires:", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(p["exp"])), f"(lifetime {p['exp'] - p['iat']} s)")


def cmd_me(args):
    show(call(args, "GET", "/me", headers=auth_headers(args)))


def cmd_admin_users(args):
    show(call(args, "GET", "/admin/users", headers=auth_headers(args)))


def cmd_refresh(args):
    resp = call(args, "POST", "/refresh", headers=auth_headers(args))
    show(resp) if resp.status_code != 200 else print("HTTP 200  token refreshed")
    save_token(resp)


def cmd_logout(args):
    show(call(args, "POST", "/logout", headers=auth_headers(args)))


def cmd_mfa_setup(args):
    resp = call(args, "POST", "/mfa/setup", headers=auth_headers(args))
    if resp.status_code == 200:
        data = resp.json()
        print("HTTP 200  MFA setup started")
        print("Secret      :", data["secret"])
        print("otpauth URI :", data["otpauth_uri"])
    else:
        show(resp)


def cmd_mfa_enable(args):
    show(call(args, "POST", "/mfa/enable", headers=auth_headers(args), json={"code": args.code}))


def cmd_totp(args):
    """Імітація застосунку-автентифікатора: поточний код TOTP за секретом."""
    print(pyotp.TOTP(args.secret).now())


def cmd_brute(args):
    """Перебір пароля: N спроб із неправильним паролем."""
    for i in range(1, args.wrong + 1):
        resp = call(args, "POST", "/login", json={"username": args.user, "password": f"wrong-{i}"})
        retry = f"  Retry-After: {resp.headers['Retry-After']}" if "Retry-After" in resp.headers else ""
        print(f"attempt {i:>2}: HTTP {resp.status_code}  {resp.json().get('detail')}{retry}")


def cmd_flood(args):
    """Швидкі запити на /echo: підрахунок кодів відповіді."""
    codes = Counter()
    for _ in range(args.n):
        codes[call(args, "GET", "/echo", params={"msg": "flood"}).status_code] += 1
    print(f"{args.n} requests: " + ", ".join(f"HTTP {c} x {n}" for c, n in sorted(codes.items())))


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--host", default=os.environ.get("SERVER_HOST", "127.0.0.1"))
    common.add_argument("--http", action="store_true", help="використати HTTP без шифрування")
    common.add_argument("--http-port", type=int, default=8000)
    common.add_argument("--https-port", type=int, default=8443)
    common.add_argument("--ca", help="файл сертифіката CA для перевірки сервера")
    common.add_argument("--token", help="JWT (інакше береться з файлу .token)")
    p = argparse.ArgumentParser(prog="client.py", description="Клієнт secure-net-app")
    sp = p.add_subparsers(dest="cmd", required=True)

    def add(name, func, help_):
        s = sp.add_parser(name, parents=[common], help=help_)
        s.set_defaults(func=func)
        return s

    s = add("echo", cmd_echo, "запит-відповідь"); s.add_argument("--msg", default="hi")
    add("tls-info", cmd_tls_info, "параметри TLS і сертифіката")
    s = add("login", cmd_login, "вхід, отримання JWT")
    s.add_argument("--user", required=True); s.add_argument("--password"); s.add_argument("--otp")
    add("token-info", cmd_token_info, "вміст JWT")
    add("me", cmd_me, "GET /me")
    add("admin-users", cmd_admin_users, "GET /admin/users (лише admin)")
    add("refresh", cmd_refresh, "оновити токен")
    add("logout", cmd_logout, "вихід (відкликання токена)")
    add("mfa-setup", cmd_mfa_setup, "почати підключення TOTP")
    s = add("mfa-enable", cmd_mfa_enable, "підтвердити TOTP кодом"); s.add_argument("--code", required=True)
    s = add("totp", cmd_totp, "обчислити код TOTP за секретом"); s.add_argument("--secret", required=True)
    s = add("brute", cmd_brute, "тест перебору пароля")
    s.add_argument("--user", required=True); s.add_argument("--wrong", type=int, default=8)
    s = add("flood", cmd_flood, "тест навантаження на /echo"); s.add_argument("--n", type=int, default=60)
    return p


if __name__ == "__main__":
    args = build_parser().parse_args()
    args.func(args)
