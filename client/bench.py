"""Порівняння продуктивності HTTP і HTTPS: затримка p50/p95 та пропускна здатність."""
import argparse
import statistics
import time

import requests


def measure(url, n, keepalive, verify):
    session = requests.Session() if keepalive else None
    get = session.get if keepalive else requests.get
    for _ in range(5):                               # прогрів
        get(url, params={"msg": "bench"}, verify=verify, timeout=10)
    times = []
    started = time.perf_counter()
    for _ in range(n):
        t = time.perf_counter()
        resp = get(url, params={"msg": "bench"}, verify=verify, timeout=10)
        resp.raise_for_status()
        times.append((time.perf_counter() - t) * 1000)
    total = time.perf_counter() - started
    times.sort()
    return statistics.median(times), times[int(0.95 * (len(times) - 1))], n / total


def main():
    p = argparse.ArgumentParser(description="Бенчмарк HTTP vs HTTPS (на сервері задайте RL_MAX=100000)")
    p.add_argument("--n", type=int, default=200)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--http-port", type=int, default=8000)
    p.add_argument("--https-port", type=int, default=8443)
    p.add_argument("--ca", help="сертифікат CA (потрібен для HTTPS)")
    p.add_argument("--proto", choices=["http", "https", "both"], default="both")
    args = p.parse_args()
    runs = []
    if args.proto in ("http", "both"):
        runs.append(("HTTP", f"http://{args.host}:{args.http_port}/echo", True))
    if args.proto in ("https", "both"):
        runs.append(("HTTPS", f"https://{args.host}:{args.https_port}/echo", args.ca or True))
    print(f"| Режим | Протокол | p50, мс | p95, мс | Запитів/с |   (n = {args.n})")
    print("|---|---|---|---|---|")
    for keepalive in (False, True):
        for name, url, verify in runs:
            p50, p95, rps = measure(url, args.n, keepalive, verify)
            mode = "keep-alive" if keepalive else "нове з'єднання"
            print(f"| {mode} | {name} | {p50:.2f} | {p95:.2f} | {rps:.1f} |")


if __name__ == "__main__":
    main()
