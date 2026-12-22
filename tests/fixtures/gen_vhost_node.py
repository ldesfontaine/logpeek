"""Lignes ``vhost_node`` **fictives** : aucun log réel, adresses de documentation, sites en ``example.com``.

Usage : python3 tests/fixtures/gen_vhost_node.py DOSSIER [Mo par nœud] [nœuds] [vhost_node|combined] [sites]
        puis : ./bin/logpeek DOSSIER --check
"""

import os
import random
import sys
import time

T0 = 1_797_807_600  # 21/12/2026 00:00 +0100
AGENTS = ("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.0.0 Safari/537.36",
          "Mozilla/5.0 (compatible; bingbot/2.0)")
# (page, durée médiane en ms) : la recherche et l'export sont les pages lentes
PAGES = (("/", 40), ("/contact/?a={}", 60), ("/produit/{}", 90), ("/actualites/{}?page={}", 70), ("/recherche/?q={}", 900),
         ("/export/catalogue.csv", 4200), ("/assets/app.js", 2))
BROKEN = ('node [21/Dec/2026:', "ligne sans aucun champ", '{node} www.example.com - 203.0.113.9 - "www.example.com"- '
          '[32/Foo/2026:08:18:06 +0100] "GET / HTTP/1.1" StatusCode:200 12 "serve_time: 5" "-" "x"')


def stamp(ts: int) -> str:
    return time.strftime("%d/%b/%Y:%H:%M:%S +0100", time.gmtime(ts + 3600))


def line(node="node1", site="www.example.com", ip="203.0.113.10", ts=T0, request="GET / HTTP/1.1", status="200", size="512",
         micros="609477", referer="-", ua=AGENTS[0], host=None, user="- ") -> str:
    """``user`` : ce qui suit le host, espace comprise (``- ``, ``"" ``, ``alice ``…)."""
    return (f'{node} {site} - {ip} - "{host or site}"{user}[{stamp(ts)}] "{request}" StatusCode:{status} {size} '
            f'"serve_time: {micros}" "{referer}" "{ua}"')


def lines(node: str = "node1", seed: int = 1, per_s: float = 3.0, sites: int = 12, broken: int = 0):
    """Flux sans fin (24 h à ``per_s`` requêtes par seconde, puis le jour suivant) ; ``broken`` : 1 ligne cassée sur N."""
    rnd = random.Random(f"{node}-{seed}")
    i = 0
    while True:
        i += 1
        if broken and i % broken == 0:
            yield BROKEN[i // broken % len(BROKEN)].replace("{node}", node)
            continue
        site = f"site{int(rnd.paretovariate(0.8)) % sites}.example.com"
        page, ms = rnd.choices(PAGES, (20, 10, 30, 15, 8, 1, 25))[0]
        slow = 3 if site == "site4.example.com" else 1
        status = rnd.choices(("200", "304", "301", "404", "500", "-"), (850, 60, 30, 50, 8, 2))[0]
        ip = f"{rnd.choice(('192.0.2', '198.51.100', '203.0.113'))}.{rnd.randrange(1, 255)}" if rnd.random() < 0.6 else \
            f"2001:db8:{rnd.randrange(64):x}::{rnd.randrange(256):x}"
        yield line(node, site, ip, T0 + int(i / per_s), f"GET {page.format(rnd.randrange(9000), rnd.randrange(40))} HTTP/1.1",
                   status, str(rnd.randrange(200, 90000)), str(int(rnd.lognormvariate(0, 0.6) * ms * slow * 1000)),
                   f"https://{site}/", rnd.choices(AGENTS, (5, 4, 1))[0].format(rnd.randrange(90, 132)),
                   host="example.com" if rnd.random() < 0.1 else None)


def as_combined(text: str) -> str:
    """La même requête au format ``combined`` (comparaison de vitesse à contenu égal)."""
    head, _, rest = text.partition('"- [')
    when, _, rest = rest.partition("] ")
    request, _, rest = rest.partition(" StatusCode:")
    status, size, _, _, tail = rest.split(" ", 4)
    return f'{head.split(" ")[3]} - - [{when}] {request} {status.replace("-", "499")} {size} {tail}'


def write(path: str, megabytes: float, node: str, fmt: str = "vhost_node", sites: int = 12) -> int:
    limit, size, count = megabytes * 1024 * 1024, 0, 0
    with open(path, "w", encoding="utf-8") as fh:
        for text in lines(node, sites=sites, broken=0 if fmt == "combined" else 5000):
            text = (as_combined(text) if fmt == "combined" else text) + "\n"
            fh.write(text)
            size += len(text)
            count += 1
            if size >= limit:
                return count


if __name__ == "__main__":
    folder, mb, nodes = sys.argv[1], float((sys.argv[2:] or ["90"])[0]), int((sys.argv[3:] or ["4"])[0])
    kind, count = (sys.argv[4:] or ["vhost_node"])[0], int((sys.argv[5:] or ["12"])[0])
    os.makedirs(folder, exist_ok=True)
    for k in range(1, nodes + 1):
        print(f"node{k}.log", write(os.path.join(folder, f"node{k}.log"), mb, f"node{k}", kind, count), "lignes fictives")
