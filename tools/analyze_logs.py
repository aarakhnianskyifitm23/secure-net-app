"""Аналіз JSON-логів: фільтри за типом/користувачем/часом, зведення, виявлення підозрілої активності."""
import argparse
import json
import os
import sys
from collections import Counter

DEFAULT_LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server", "logs", "app.jsonl")
SUSPICIOUS = {"login_failed", "account_locked", "login_blocked", "rate_limited", "token_invalid",
              "token_expired", "token_revoked", "access_denied", "auth_missing_token", "mfa_enable_failed"}


def read_events(path):
    events = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return events


def main():
    p = argparse.ArgumentParser(description="Аналіз логів secure-net-app")
    p.add_argument("--log", default=DEFAULT_LOG)
    p.add_argument("--event", help="тип події (кілька через кому)")
    p.add_argument("--user", help="ім'я користувача")
    p.add_argument("--ip", help="IP-адреса клієнта")
    p.add_argument("--since", help="початок інтервалу, напр. 2026-12-03T10:00:00Z")
    p.add_argument("--until", help="кінець інтервалу")
    p.add_argument("--summary", action="store_true", help="зведення за типами подій")
    p.add_argument("--suspicious", action="store_true", help="лише підозрілі події і топ джерел")
    p.add_argument("--limit", type=int, default=0, help="показати не більше N записів")
    args = p.parse_args()

    if not os.path.exists(args.log):
        print(f"Лог не знайдено: {args.log}")
        sys.exit(1)
    ev = read_events(args.log)
    if args.event:
        wanted = set(args.event.split(","))
        ev = [e for e in ev if e.get("event") in wanted]
    if args.suspicious:
        ev = [e for e in ev if e.get("event") in SUSPICIOUS]
    if args.user:
        ev = [e for e in ev if e.get("user") == args.user or e.get("username") == args.user]
    if args.ip:
        ev = [e for e in ev if e.get("ip") == args.ip]
    if args.since:
        ev = [e for e in ev if e.get("ts", "") >= args.since]
    if args.until:
        ev = [e for e in ev if e.get("ts", "") <= args.until]

    if args.summary or args.suspicious:
        print(f"Записів після фільтрації: {len(ev)}")
        print("\nЗа типами подій:")
        for name, n in Counter(e.get("event", "?") for e in ev).most_common():
            print(f"  {name:<20} {n}")
        ips = Counter(e.get("ip") for e in ev if e.get("event") in SUSPICIOUS and e.get("ip"))
        if ips:
            print("\nДжерела підозрілих подій (IP):")
            for ip, n in ips.most_common(5):
                print(f"  {ip:<20} {n}")
        users = Counter(e.get("username") or e.get("user") for e in ev
                        if e.get("event") in ("login_failed", "account_locked") and (e.get("username") or e.get("user")))
        if users:
            print("\nАкаунти з невдалими входами:")
            for u, n in users.most_common(5):
                print(f"  {u:<20} {n}")
        return
    shown = ev[-args.limit:] if args.limit else ev
    for e in shown:
        print(json.dumps(e, ensure_ascii=False))
    print(f"-- {len(shown)} із {len(ev)} записів", file=sys.stderr)


if __name__ == "__main__":
    main()
