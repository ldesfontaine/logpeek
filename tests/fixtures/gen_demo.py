#!/usr/bin/env python3
"""Fixture réaliste : 3 nœuds web derrière un répartiteur, 8 vhosts, format vhost_combined.

Rotation logrotate quotidienne à 06:25 (access.log, access.log.1, access.log.2.gz).
Incidents simulés (heure des logs, UTC+01:00) :
- 18/12 21:40–21:50 : scan de chemins sensibles depuis 198.51.100.23 (404) ;
- 19/12 03:10–03:30 : crawler « ExampleBot » depuis 192.0.2.77 ;
- 19/12 14:02–14:20 : brute-force POST /wp-login.php depuis 203.0.113.66 sur blog,
  et 14:08–14:22 : api en panne d'amont (502/504).
Adresses et domaines réservés à la documentation uniquement (RFC 5737 / 3849 / 2606).

Usage : python3 tests/fixtures/gen_demo.py DOSSIER [--hours 60] [--rate 1.0]
"""

from __future__ import annotations

import argparse
import calendar
import gzip
import os
import random
import time

TZ = 3600
END = calendar.timegm((2026, 12, 19, 18, 0, 0)) - TZ
NODES = ("web1", "web2", "web3")
VHOSTS = {
    "www.example.com": (25, ["/", "/contact", "/a-propos", "/assets/app.css", "/assets/app.js", "/favicon.ico"]),
    "boutique.example.com": (20, ["/", "/panier", "/produit/42", "/produit/17", "/search?q=chaise", "/commande"]),
    "blog.example.com": (12, ["/", "/2026/12/noel", "/feed", "/wp-content/uploads/a.jpg", "/tag/linux"]),
    "api.example.com": (15, ["/v1/orders", "/v1/stock", "/v1/health", "/v1/users/me"]),
    "docs.example.org": (8, ["/", "/guide/install", "/guide/ssh", "/api/reference", "/search?q=nginx"]),
    "media.example.net": (12, ["/img/1.webp", "/img/2.webp", "/video/intro.mp4", "/img/logo.svg"]),
    "status.example.org": (3, ["/", "/api/status.json"]),
    "compte.example.com": (5, ["/login", "/profil", "/factures", "/logout"]),
}
BROWSERS = [
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
    "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36",
]
ATTACKER, CRAWLER, SCANNER = "203.0.113.66", "192.0.2.77", "198.51.100.23"


def at(day: int, hour: int, minute: int) -> int:
    return calendar.timegm((2026, 12, day, hour, minute, 0)) - TZ


def clients(rng: random.Random) -> list[str]:
    pool = [f"198.51.100.{i}" for i in range(1, 255) if i != 23]
    pool += [f"203.0.113.{i}" for i in range(1, 255) if i != 66]
    pool += [f"192.0.2.{i}" for i in range(1, 255) if i != 77]
    pool += [f"2001:db8::{i:x}" for i in range(1, 120)]
    rng.shuffle(pool)
    return pool


def line(ts: int, vhost: str, ip: str, method: str, path: str, status: int, ua: str, rng: random.Random) -> str:
    when = time.strftime("%d/%b/%Y:%H:%M:%S +0100", time.gmtime(ts + TZ))
    size = 0 if status in (304, 502, 504) else rng.randint(180, 48000)
    ref = "-" if rng.random() < 0.6 else f"https://{vhost}/"
    return f'{vhost}:443 {ip} - - [{when}] "{method} {path} HTTP/1.1" {status} {size} "{ref}" "{ua}"'


def normal_status(rng: random.Random, vhost: str) -> int:
    x = rng.random()
    if x < 0.80:
        return 200
    if x < 0.89:
        return 304
    if x < 0.93:
        return 301
    if x < 0.985:
        return 404
    if x < 0.995:
        return 403
    return 500 if vhost == "api.example.com" else 404


def events(start: int, end: int, rate: float, rng: random.Random):
    pool = clients(rng)
    weights = [w for w, _ in VHOSTS.values()]
    names = list(VHOSTS)
    for minute in range(start - start % 60, end, 60):
        hour = time.gmtime(minute + TZ).tm_hour + time.gmtime(minute + TZ).tm_min / 60
        diurnal = 0.35 + 0.65 * max(0.0, 1 - abs(hour - 14.5) / 10)
        count = max(1, int(rng.gauss(70 * diurnal, 6) * rate))
        api_down = at(19, 14, 8) <= minute < at(19, 14, 22)
        for _ in range(count):
            vhost = rng.choices(names, weights)[0]
            ip = pool[int((rng.paretovariate(1.15) - 1) * 30) % len(pool)]
            path = rng.choice(VHOSTS[vhost][1])
            status = normal_status(rng, vhost)
            method = "POST" if path in ("/commande", "/login") and rng.random() < 0.5 else "GET"
            if api_down and vhost == "api.example.com":
                status = 502 if rng.random() < 0.7 else 504
            yield minute + rng.randint(0, 59), vhost, ip, method, path, status, rng.choice(BROWSERS)
        if api_down:  # les clients de l'API réessaient
            for _ in range(int(160 * rate)):
                yield (minute + rng.randint(0, 59), "api.example.com", pool[rng.randint(0, 40)], "GET",
                       rng.choice(VHOSTS["api.example.com"][1]), 502 if rng.random() < 0.7 else 504,
                       "okhttp/4.12.0")
        if at(19, 14, 2) <= minute < at(19, 14, 20):
            for _ in range(int(rng.gauss(560, 30) * rate)):
                status = 200 if minute < at(19, 14, 15) else 403
                yield (minute + rng.randint(0, 59), "blog.example.com", ATTACKER, "POST", "/wp-login.php", status,
                       "python-requests/2.31.0")
        if at(19, 3, 10) <= minute < at(19, 3, 30):
            for _ in range(int(rng.gauss(240, 20) * rate)):
                vhost = rng.choice(["docs.example.org", "media.example.net"])
                yield (minute + rng.randint(0, 59), vhost, CRAWLER, "GET", rng.choice(VHOSTS[vhost][1]), 200,
                       "Mozilla/5.0 (compatible; ExampleBot/2.1; +https://bot.example.org/)")
        if at(18, 21, 40) <= minute < at(18, 21, 50):
            probes = ["/.env", "/.git/config", "/phpmyadmin/", "/wp-admin/setup-config.php", "/server-status",
                      "/backup.zip", "/config.php.bak", "/<svg/onload=alert(1)>",
                      "/%22%3E%3Cimg%20src=x%20onerror=alert(1)%3E"]
            for _ in range(int(rng.gauss(300, 20) * rate)):
                yield (minute + rng.randint(0, 59), rng.choice(names), SCANNER, "GET", rng.choice(probes), 404,
                       rng.choice(["<script>alert(1)</script>", "Mozilla/5.0 zgrab/0.x", "-"]))


def generate(outdir: str, hours: float = 60, rate: float = 1.0, seed: int = 7) -> list[str]:
    rng = random.Random(seed)
    start = END - int(hours * 3600)
    per_node: dict[str, list] = {node: [] for node in NODES}
    for k, ev in enumerate(events(start, END, rate, rng)):
        per_node[NODES[k % len(NODES)]].append(ev)
    rot1, rot2 = at(19, 6, 25), at(18, 6, 25)
    dirs = []
    for node, evs in per_node.items():
        evs.sort(key=lambda e: e[0])
        folder = os.path.join(outdir, node)
        os.makedirs(folder, exist_ok=True)
        files = {"access.log": [], "access.log.1": [], "access.log.2.gz": []}
        for ev in evs:
            name = "access.log" if ev[0] >= rot1 else "access.log.1" if ev[0] >= rot2 else "access.log.2.gz"
            files[name].append(line(*ev, rng))
        for name, lines in files.items():
            data = ("\n".join(lines) + "\n").encode() if lines else b""
            path = os.path.join(folder, name)
            if name.endswith(".gz"):
                with gzip.open(path, "wb") as fh:
                    fh.write(data)
            else:
                with open(path, "wb") as fh:
                    fh.write(data)
        dirs.append(folder)
    return dirs


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("outdir")
    parser.add_argument("--hours", type=float, default=60)
    parser.add_argument("--rate", type=float, default=1.0)
    args = parser.parse_args()
    for folder in generate(args.outdir, args.hours, args.rate):
        print(folder)
