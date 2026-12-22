import gzip
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures"))

UA = "Mozilla/5.0 (X11; Linux x86_64)"


def clf(ip, minute, second=0, method="GET", path="/", status=200, ua=UA, vhost=None, day=19, hour=14):
    when = f"{day:02d}/Dec/2026:{hour:02d}:{minute:02d}:{second:02d} +0100"
    prefix = f"{vhost}:443 " if vhost else ""
    return f'{prefix}{ip} - - [{when}] "{method} {path} HTTP/1.1" {status} 512 "-" "{ua}"'


def write(path, lines, gz=False):
    data = ("\n".join(lines) + "\n").encode()
    if gz:
        with gzip.open(path, "wb") as fh:
            fh.write(data)
    else:
        with open(path, "wb") as fh:
            fh.write(data)
    return path


def spike_lines(vhost=None):
    """60 min calmes (10 req/min) puis 5 min d'attaque d'une IP sur wp-login + 502 sur api."""
    lines = []
    for hour, minute in [(13, m) for m in range(60)] + [(14, m) for m in range(10)]:
        for k in range(10):
            lines.append(clf(f"198.51.100.{k + 1}", minute, k, path=f"/page/{k}", vhost=vhost and "www.example.com",
                             hour=hour))
        if hour == 14 and 3 <= minute < 8:
            for k in range(120):
                lines.append(clf("203.0.113.66", minute, k % 60, method="POST", path="/wp-login.php",
                                 ua="python-requests/2.31.0", vhost=vhost and "blog.example.com", hour=hour))
            for k in range(30):
                lines.append(clf(f"192.0.2.{k + 1}", minute, k, path="/v1/orders", status=502,
                                 vhost=vhost and "api.example.com", hour=hour))
    return lines


META_UA = "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)"
FBHIT_UA = "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"
GOOGLE_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
FIREFOX_UA = "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"
SOURCES = [{"node": "web1", "spec": "x", "files": [], "error": None}]


def meta_incident_lines():
    """2 h, 3 vhosts : trafic humain + bots réguliers, puis 14:30–14:39 un flood meta-externalagent sur
    shop.example.com depuis 60 IP (≥ 50), avec des 502 ; quelques sondes /.env d'un scanner."""
    lines = []
    for hour in (13, 14):
        for minute in range(60):
            for k in range(4):
                for vh in ("www.example.com", "shop.example.com", "blog.example.com"):
                    status = 304 if k == 3 else 200
                    path = f"/page/{k}" if vh != "shop.example.com" else f"/shop/?color=red&fbclid=x{k}&page={k}"
                    lines.append(clf(f"198.51.100.{(minute + k) % 40 + 1}", minute, k * 10, path=path, status=status,
                                     ua=UA if k % 2 else FIREFOX_UA, vhost=vh, hour=hour))
            lines.append(clf("192.0.2.10", minute, 5, path="/sitemap.xml", ua=GOOGLE_UA, vhost="www.example.com", hour=hour))
            lines.append(clf("192.0.2.20", minute, 7, path="/produit/42", ua=FBHIT_UA, vhost="shop.example.com", hour=hour))
            lines.append(clf("192.0.2.30", minute, 9, path="/health", ua="Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)",
                             vhost="www.example.com", hour=hour))
            if minute % 10 == 0:
                lines.append(clf("192.0.2.40", minute, 11, path="/produit/7", ua=META_UA, vhost="shop.example.com", hour=hour))
            if hour == 14 and 30 <= minute < 40:
                for k in range(60):
                    lines.append(clf(f"203.0.113.{k + 1}", minute, k % 60, path=f"/produit/{1000 + k}?ref={k}",
                                     status=502 if k % 3 == 0 else 200, ua=META_UA, vhost="shop.example.com", hour=hour))
                for k in range(4):
                    lines.append(clf(f"198.51.100.{k + 1}", minute, 50 + k, path="/panier", status=502, ua=FIREFOX_UA,
                                     vhost="shop.example.com", hour=hour))
            if hour == 13 and minute < 5:
                lines.append(clf("192.0.2.99", minute, 30, path="/.env", status=404, ua="Mozilla/5.0 zgrab/0.x",
                                 vhost="blog.example.com", hour=hour))
    return lines


def build_store(lines, tz=3600, fmt="vhost_combined", keep_rollups=False):
    """(enregistrements, rapport, FacetStore prêt) depuis des lignes vhost_combined."""
    from logpeek.analyzer import Aggregator, analyze
    from logpeek.facets import FacetStore
    from logpeek.formats import parse_vhost_combined
    from logpeek.sources import Tee
    records = [parse_vhost_combined(line, "web1")[0] for line in lines]
    agg = Aggregator(tz=tz)
    store = FacetStore()
    tee = Tee(agg, store)
    for i in range(0, len(records), 997):
        tee.add_many(records[i:i + 997])
    store.finish()
    report = analyze(agg, sources=SOURCES, window={"last": None}, fmt=fmt, tz=tz,
                     logs_hint="/var/log/nginx/access.log*")
    store.set_view(report)
    store.logs_hint, store.fmt = report["logs_hint"], fmt
    if keep_rollups:
        store.rollup_ratio = 0
    store.build()
    return records, report, store
