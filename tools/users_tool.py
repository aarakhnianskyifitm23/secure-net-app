"""Створення облікових записів: пароль хешується bcrypt (cost 12), записується в server/users.json."""
import argparse
import getpass
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from server import security  # noqa: E402


def main():
    p = argparse.ArgumentParser(description="Керування користувачами")
    sp = p.add_subparsers(dest="cmd", required=True)
    a = sp.add_parser("add", help="додати/оновити користувача")
    a.add_argument("username")
    a.add_argument("--role", choices=["admin", "user"], default="user")
    a.add_argument("--password", help="пароль (інакше буде запит)")
    sp.add_parser("list", help="список користувачів")
    args = p.parse_args()

    users = security.load_users()
    if args.cmd == "add":
        pwd = args.password or getpass.getpass("Password: ")
        users[args.username] = {"pwd": security.hash_password(pwd), "role": args.role,
                                "mfa_enabled": False, "totp_secret": None}
        security.save_users(users)
        print(f"Користувача {args.username} ({args.role}) збережено, пароль захешовано bcrypt.")
    else:
        for name, u in users.items():
            print(f"{name:<10} role={u['role']:<6} mfa={'on' if u.get('mfa_enabled') else 'off'}  hash={u['pwd'][:7]}...")


if __name__ == "__main__":
    main()
