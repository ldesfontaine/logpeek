"""Banc d'essai FacetStore : 1 M lignes réalistes (24 h, 20 vhosts, ~65 k IP, ~4 k UA, orage Meta d'1 h).

Usage : python3 tests/fixtures/bench_facets.py [lignes] [--adversarial]
Mesure : ingestion (Tee Aggregator + FacetStore), construction (index, rollups), RAM (maxrss), disque, latence
des vues ``/api/query`` (moteur seul, cache LRU vidé) p50 / p95.
"""

import os
import random
import resource
import statistics
import sys
import time
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from logpeek.analyzer import Aggregator, analyze  # noqa: E402
from logpeek.facets import FacetStore, parse_query  # noqa: E402
from logpeek.parser import normalize_uri  # noqa: E402
from logpeek.sources import Tee  # noqa: E402


def rss_mb() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


ADVERSARIAL = "--adversarial" in sys.argv  # ~700 k IPv6 distinctes : rollup IP abandonné, pire cas


def records(n: int, seed: int = 7):
    rnd = random.Random(seed)
    v6 = 65536 if ADVERSARIAL else 256
    t0 = 1_797_600_000 // 3600 * 3600
    vhosts = [f"site{i}.example.com" for i in range(20)]
    browsers = [f"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{100 + i % 30}.0.{i}.0 "
                f"Safari/537.36" for i in range(4000)]
    bots = ["meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
            "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
            "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", "curl/8.5.0",
            "python-requests/2.31.0", "Mozilla/5.0 zgrab/0.x"]
    paths = ["/", "/produit/{}", "/categorie/{}?page={}", "/search?q={}", "/blog/{}", "/api/v1/items/{}",
             "/static/app.{}.js", "/shop/?filter_color={}&orderby=price&fbclid=x{}"]
    storm = (t0 + 14 * 3600, t0 + 15 * 3600)
    for i in range(n):
        ts = t0 + int(i * 86400 / n)
        if storm[0] <= ts < storm[1] and rnd.random() < 0.6:
            ua = bots[0]
            ip = f"203.0.113.{rnd.randrange(1, 255)}" if rnd.random() < 0.5 else f"2001:db8:{rnd.randrange(16):x}::{rnd.randrange(4096):x}"
            vh = vhosts[3]
            status = 502 if rnd.random() < 0.3 else 200
        else:
            ip = (f"{rnd.choice(('192.0.2', '198.51.100'))}.{rnd.randrange(1, 255)}" if rnd.random() < 0.3 else
                  f"2001:db8:{rnd.randrange(v6):x}::{rnd.randrange(v6):x}")  # plages de documentation
            client = zlib.crc32(ip.encode())  # un client : une IP, un navigateur, un site dominant
            ua = rnd.choice(bots) if rnd.random() < 0.15 else browsers[client % len(browsers)]
            vh = vhosts[(client >> 8) % 20] if rnd.random() < 0.9 else vhosts[int(rnd.paretovariate(1.0)) % 20]
            status = rnd.choices((200, 304, 301, 404, 500, 503), (80, 8, 4, 6, 1, 1))[0]
        raw = rnd.choice(paths).format(rnd.randrange(5000), rnd.randrange(50))
        path, var = normalize_uri(raw)
        yield (ts, "web1", vh, ip, "GET" if rnd.random() < 0.95 else "POST", path, status, ua, var)


def main(n: int) -> None:
    base_rss = rss_mb()
    agg = Aggregator(tz=0)
    store = FacetStore()
    tee = Tee(agg, store)
    batch = []
    t = time.perf_counter()
    for rec in records(n):
        batch.append(rec)
        if len(batch) >= 4096:
            tee.add_many(batch)
            batch = []
    tee.add_many(batch)
    store.finish()
    ingest = time.perf_counter() - t
    report = analyze(agg, sources=[{"node": "web1", "spec": "x", "files": [], "error": None}], window={"last": None})
    store.set_view(report)
    t = time.perf_counter()
    store.build()
    build = time.perf_counter() - t
    disk = os.path.getsize(store.path) / 1e6
    peak = report["peaks"][0] if report["peaks"] else None
    win = f"from={peak['start']}&to={peak['end']}" if peak else ""
    queries = ["", win, win + "&vhost=site3.example.com", win + "&vhost=site3.example.com&fam=Meta",
               win + "&vhost=site3.example.com&fam=Meta&status=5xx", "cls=bot-*", "no_cls=bot-search&status=404",
               "ip=203.0.113.0/24", "uri=/produit/{n}", "q=site1", "net=24", win + "&agent=meta-externalagent&net=16",
               "fam=Meta&no_agent=facebookexternalhit", "status=5xx&vhost=site0.example.com"]
    times = []
    for _ in range(3):
        for qs in queries:
            store._cache.clear()
            r = store.query(parse_query(qs))
            times.append(r["took_ms"])
    times.sort()
    print(f"lignes {n:,} · f {store.rows:,} lignes · rollups {sorted(store.rollups)} · collisions {store.collisions}")
    print(f"ingestion {ingest:.1f} s · construction {build:.1f} s · disque {disk:.0f} Mo")
    print(f"maxrss {rss_mb():.0f} Mo (départ {base_rss:.0f} Mo)")
    print(f"vue /api/query (moteur, cache vidé, {len(times)} requêtes) : p50 {statistics.median(times):.0f} ms · "
          f"p95 {times[int(len(times) * 0.95) - 1]:.0f} ms · max {times[-1]:.0f} ms")
    store.close()


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    main(int(args[0]) if args else 1_000_000)
