"""Incident de démonstration : un orage ``meta-externalagent`` qui fait tomber une boutique en 502 / 499.

Jeu **synthétique et déterministe** (graine fixe), généré à la demande dans un dossier temporaire privé :
aucun log réel, aucune donnée du poste. Adresses de documentation uniquement (``192.0.2.0/24``,
``198.51.100.0/24``, ``203.0.113.0/24``, ``2001:db8::/32``) et domaines réservés ``example.com``.

Scénario (19/12/2026, 08:00–17:00, UTC+01:00, 3 vhosts) :
- trafic humain normal (courbe de journée) sur ``www``, ``boutique`` et ``blog`` ;
- bots habituels : Googlebot, Bingbot, UptimeRobot, quelques aperçus ``facebookexternalhit`` ;
- 14:05–14:25 : ``meta-externalagent`` (bot d'IA de Meta) aspire le catalogue de ``boutique.example.com``
  depuis 48 IP : le backend sature, 502 et 499 pour tout le monde ;
- en fond : sondes ``/.env``, ``/.git/config``, ``/wp-login.php`` d'un scanner (404).
"""

from __future__ import annotations

import calendar
import ipaddress
import os
import random
import shutil
import tempfile
import time

DAY = (2026, 12, 19)
TZ = 3600
START_H, END_H = 8, 17
STORM = (14 * 60 + 5, 14 * 60 + 25)  # minutes depuis minuit, heure locale
VHOSTS = ("www.example.com", "boutique.example.com", "blog.example.com")
FILENAME = "demo-access.log"

BROWSERS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.85 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.85 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.85 Safari/537.36 Edg/131.0.2903.70",
)
META_AI = "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)"
META_HIT = "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"
GOOGLE = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
BING = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"
UPTIME = "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)"
SCANNER = "Mozilla/5.0 (compatible; zgrab/0.x)"

PAGES = {
    "www.example.com": ("/", "/", "/a-propos", "/contact", "/tarifs", "/assets/app.css", "/assets/app.js", "/favicon.ico"),
    "boutique.example.com": ("/", "/panier", "/produit/{p}", "/produit/{p}", "/categorie/{c}", "/recherche?q={q}",
                             "/assets/shop.js", "/commande"),
    "blog.example.com": ("/", "/articles/{s}", "/articles/{s}", "/feed.xml", "/tag/{t}", "/assets/blog.css"),
}
SLUGS = ("nginx-499-explique", "bots-ia-robots-txt", "migrer-vers-http3", "logrotate-sans-douleur", "ssh-jump-host",
         "fail2ban-en-10-min", "caddy-vs-nginx", "postgres-vacuum")
CATS = ("chaussures", "vestes", "sacs", "accessoires", "soldes")
SEARCH = ("veste+pluie", "sac+cuir", "taille+42", "cadeau")
PROBES = ("/.env", "/.env", "/.git/config", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin/", "/.aws/credentials",
          "/server-status", "/config.php.bak")


def _ts(minute: int, second: int) -> str:
    stamp = time.gmtime(_epoch(minute, second) + TZ)
    return time.strftime("%d/%b/%Y:%H:%M:%S", stamp) + " +0100"


def _epoch(minute: int, second: int) -> int:
    return calendar.timegm((*DAY, 0, 0, 0)) + minute * 60 + second - TZ


def _line(vhost: str, ip: str, minute: int, second: int, method: str, path: str, status: int, size: int,
          ua: str, referer: str = "-") -> tuple:
    text = (f'{vhost}:443 {ip} - - [{_ts(minute, second)}] "{method} {path} HTTP/1.1" {status} {size} '
            f'"{referer}" "{ua}"')
    return (minute * 60 + second, text)


def _human_ip(rng: random.Random) -> str:
    if rng.random() < 0.18:
        return f"2001:db8:{rng.randint(1, 40):x}::{rng.randint(1, 250):x}"
    return f"198.51.100.{rng.randint(1, 254)}"


def _page(rng: random.Random, vhost: str) -> str:
    tpl = rng.choice(PAGES[vhost])
    return tpl.format(p=rng.randint(100, 480), c=rng.choice(CATS), q=rng.choice(SEARCH), s=rng.choice(SLUGS),
                      t=rng.choice(("ops", "web", "linux", "securite")))


def _load(minute: int) -> float:
    """Courbe de journée : creux à 8 h, plateau 10–12 h et 14–16 h."""
    hour = minute / 60
    return 0.55 + 0.45 * max(0.0, 1 - abs(hour - 11.5) / 4) + 0.35 * max(0.0, 1 - abs(hour - 15) / 2.5)


def generate(seed: int = 1219) -> list[str]:
    """Lignes ``vhost_combined`` triées par date (≈ 11 000)."""
    rng = random.Random(seed)
    out: list[tuple] = []
    storm_a, storm_b = STORM
    meta_ips = [f"203.0.113.{10 + k}" for k in range(40)] + [f"2001:db8:fb::{k + 1:x}" for k in range(8)]
    for minute in range(START_H * 60, END_H * 60):
        storm = storm_a <= minute < storm_b
        # --- humains
        for _ in range(int(rng.gauss(11 * _load(minute), 1.6))):
            vhost = rng.choices(VHOSTS, weights=(4, 5, 3))[0]
            path = _page(rng, vhost)
            status = rng.choices((200, 304, 301, 404), weights=(86, 9, 3, 2))[0]
            if storm and vhost == "boutique.example.com":
                status = rng.choices((200, 502, 499), weights=(35, 45, 20))[0]
            elif vhost == "boutique.example.com" and rng.random() < 0.002:
                status = 502
            method = "POST" if path == "/commande" else "GET"
            size = 0 if status in (304, 499) else rng.randint(900, 48000)
            out.append(_line(vhost, _human_ip(rng), minute, rng.randint(0, 59), method, path, status, size,
                             rng.choice(BROWSERS), f"https://{vhost}/"))
        # --- bots réguliers
        if minute % 3 == 0:
            vhost = rng.choice(VHOSTS)
            out.append(_line(vhost, f"192.0.2.{rng.randint(10, 19)}", minute, rng.randint(0, 59), "GET",
                             _page(rng, vhost) if rng.random() < 0.8 else "/sitemap.xml", 200, rng.randint(800, 30000),
                             GOOGLE))
        if minute % 7 == 0:
            vhost = rng.choice(VHOSTS)
            out.append(_line(vhost, f"192.0.2.{rng.randint(30, 34)}", minute, rng.randint(0, 59), "GET",
                             _page(rng, vhost), 200, rng.randint(800, 30000), BING))
        out.append(_line("www.example.com", "192.0.2.50", minute, 2, "HEAD", "/health", 200, 0, UPTIME))
        if rng.random() < 0.35 or (11 * 60 <= minute < 11 * 60 + 20 and rng.random() < 0.9):
            out.append(_line("boutique.example.com", f"192.0.2.{rng.randint(60, 69)}", minute, rng.randint(0, 59), "GET",
                             f"/produit/{rng.randint(100, 480)}", 200, rng.randint(4000, 20000), META_HIT))
        if minute % 15 == 0:
            out.append(_line("boutique.example.com", rng.choice(meta_ips[:4]), minute, rng.randint(0, 59), "GET",
                             f"/produit/{rng.randint(100, 480)}", 200, rng.randint(4000, 20000), META_AI))
        # --- orage meta-externalagent
        if storm:
            ramp = min(1.0, (minute - storm_a + 1) / 4)
            for _ in range(int(190 * ramp + rng.randint(-15, 15))):
                p = rng.randint(1000, 9999)
                path = rng.choice((f"/produit/{p}", f"/produit/{p}?variant={rng.randint(1, 9)}",
                                   f"/categorie/{rng.choice(CATS)}?page={rng.randint(2, 60)}&sort=prix",
                                   f"/recherche?q=ref-{p}"))
                status = rng.choices((200, 502, 499, 504), weights=(38, 40, 17, 5))[0]
                size = rng.randint(6000, 40000) if status == 200 else 0 if status == 499 else 166
                out.append(_line("boutique.example.com", rng.choice(meta_ips), minute, rng.randint(0, 59), "GET",
                                 path, status, size, META_AI))
        # --- scans opportunistes
        if minute % 23 == 0 or (9 * 60 + 30 <= minute < 9 * 60 + 33):
            vhost = rng.choice(VHOSTS)
            for path in rng.sample(PROBES, 4):
                out.append(_line(vhost, f"203.0.113.{200 + minute % 7}", minute, rng.randint(0, 59), "GET", path,
                                 404, 162, SCANNER))
    out.sort(key=lambda item: item[0])
    return [text for _, text in out]


_PROVIDER = ("Fournisseur d'accès (exemple)", "FR", "AS64496")
_WHOIS = (  # plage d'IP de documentation → titulaire fictif cohérent avec le rôle joué dans l'incident
    ("192.0.2.10", "192.0.2.19", "Google LLC", "US", "AS64500"),
    ("192.0.2.30", "192.0.2.34", "Microsoft Corporation", "US", "AS64501"),
    ("192.0.2.50", "192.0.2.50", "UptimeRobot", "US", "AS64502"),
    ("192.0.2.60", "192.0.2.69", "Meta Platforms, Inc.", "US", "AS64503"),
    ("203.0.113.0", "203.0.113.199", "Meta Platforms, Inc.", "US", "AS64503"),
    ("203.0.113.200", "203.0.113.206", "Hébergeur VPS (exemple)", "NL", "AS64510"),
    ("2001:db8:fb::", "2001:db8:fb::ffff", "Meta Platforms, Inc.", "US", "AS64503"),
    ("198.51.100.0", "198.51.100.255", *_PROVIDER),
    ("2001:db8:1::", "2001:db8:28::ffff", *_PROVIDER),
)


def whois(ip) -> dict | None:
    """Réponse « Qui possède cette IP ? » du jeu démo, sans réseau (ASN de documentation, RFC 5398)."""
    for first, last, org, country, asn in _WHOIS:
        a, b = ipaddress.ip_address(first), ipaddress.ip_address(last)
        if a.version == ip.version and int(a) <= int(ip) <= int(b):
            net = ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False)
            return {"state": "demo", "org": org, "country": country, "range": str(net), "asn": asn,
                    "detail": "démo : réponse fictive"}
    return None


def write(directory: str | None = None) -> str:
    """Écrit le jeu dans un dossier privé (0700) ; retourne ce dossier (à supprimer avec :func:`cleanup`).

    Les logs sont dans le sous-dossier ``demo`` (:func:`source_path`) : le nœud s'appelle donc « demo » et aucun
    nom de dossier temporaire du poste n'apparaît dans le rapport.
    """
    directory = directory or tempfile.mkdtemp(prefix="logpeek-demo-")
    os.chmod(directory, 0o700)
    os.makedirs(source_path(directory), mode=0o700, exist_ok=True)
    path = os.path.join(source_path(directory), FILENAME)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(generate()) + "\n")
    return directory


def source_path(directory: str) -> str:
    return os.path.join(directory, "demo")


def cleanup(directory: str | None) -> None:
    if directory and os.path.basename(directory).startswith("logpeek-demo-"):
        shutil.rmtree(directory, ignore_errors=True)
