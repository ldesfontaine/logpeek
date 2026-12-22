"""Bloc « À regarder » : les sites et les IP qui dépassent un seuil de ``thresholds.py`` (fonctions pures, sans SQL).

Le bloc porte sur **tous les logs chargés** : ``FacetStore`` le calcule une fois, à la fin de la construction de la base,
et il ne change plus quand on filtre. Le titre de la page est sa première ligne. C'est le seul système d'alerte de la
page : la gravité du chiffre « Erreurs » d'une vue filtrée vient de la même fonction (``error_level``).

Ce qui n'est jamais une alerte :
- un 301, un 302 ou un 304, quelle qu'en soit la part, même sur un fichier sensible ;
- une ligne sans code HTTP (comptée dans les requêtes du site, jamais dans ses erreurs) ;
- une ligne sans durée (ni 0, ni comptée dans le minimum de requêtes) ;
- une ligne sans IP lisible (jamais regroupée avec les autres comme une seule IP).

Une ligne par site et par mesure. Les 5xx sont une mesure, le temps de réponse une autre : un site rouge pour son p95
n'a pas de seconde ligne pour sa médiane, qui est alors écrite à côté du p95.

Ordre, du plus grave au moins grave : le rouge avant l'orange ; à couleur égale, l'ordre de ``RULES`` ; dans une même
règle, le plus de fichiers servis ou de 5xx, le temps le plus long, le plus de requêtes de l'IP ou le plus de réponses 401, 403, 404 ; à
égalité, le plus de requêtes, puis le nom du site et l'IP. Au-delà de ``MAX_LINES`` alertes, une règle bavarde ne cache pas
les autres : voir ``_select``. Deux lectures des mêmes logs donnent donc le même bloc.
"""

from __future__ import annotations

from . import thresholds as T
from .analyzer import fmt_int, fmt_pct, is_ip
from .latency import fmt_ms, quantile, reaches
from .parser import NO_VHOST

_CODES = ", ".join(map(str, T.SCAN_CODES))
_SERVED = " ou ".join(map(str, T.LEAK_CODES))
PATH_MAX = 60  # caractères d'un chemin dans la phrase ; entier dans la facette Pages une fois filtré


def _limit(share: float) -> str:
    return f"{share * 100:g}\u00a0%".replace(".", ",")


# (règle, gravité, énoncé) : l'ordre départage deux alertes de même couleur
RULES = (
    ("leak", "crit", f"fichier sensible servi, {T.LEAK_MIN} réponse{'s' if T.LEAK_MIN > 1 else ''} {_SERVED} au moins"),
    ("err-crit", "crit", f"5xx, {_limit(T.ERR_CRIT_SHARE)} et {T.ERR_CRIT_MIN} erreurs au moins"),
    ("p95", "crit", f"p95, {fmt_ms(T.P95_CRIT_MS)} au moins"),
    ("err-warn", "warn", f"5xx, {_limit(T.ERR_WARN_SHARE)} et {T.ERR_WARN_MIN} erreurs au moins"),
    ("median", "warn", f"médiane, {fmt_ms(T.MEDIAN_WARN_MS)} au moins"),
    ("ip", "warn", f"une IP, plus de {_limit(T.IP_SHARE)} d'un site"),
    ("scan", "warn", f"une IP, {T.SCAN_MIN} réponses {_CODES} au moins"),
)
_RANK = {rule: i for i, (rule, _, _) in enumerate(RULES)}
_LEVEL = {rule: level for rule, level, _ in RULES}


def error_level(errors: int, n: int) -> str:
    """Gravité d'une part de 5xx : ``crit``, ``warn`` ou ``ok``."""
    share = errors / n if n else 0
    if share >= T.ERR_CRIT_SHARE and errors >= T.ERR_CRIT_MIN:
        return "crit"
    return "warn" if share >= T.ERR_WARN_SHARE and errors >= T.ERR_WARN_MIN else "ok"


def _requests(n: int) -> str:
    return f"{fmt_int(n)} requête{'s' if n > 1 else ''}"


def _site(name: str, alone: bool) -> str:
    if name != NO_VHOST:
        return name
    return "Ce log" if alone else "Le trafic sans vhost"


def _alert(rule: str, weight: float, n: int, phrase: str, figure: str, basis: str, filters: dict, **fields) -> dict:
    return {"rule": rule, "level": _LEVEL[rule], "weight": weight, "n": n, "phrase": phrase, "figure": figure,
            "basis": basis, "filter": filters, "ip": None, **fields}


def _errors(site: dict) -> dict | None:
    level = error_level(site["c5"], site["n"])
    if level == "ok":
        return None
    return _alert("err-crit" if level == "crit" else "err-warn", site["c5"], site["n"],
                  "répond souvent en erreur" if level == "crit" else "renvoie des erreurs",
                  f"{fmt_pct(site['c5'] / site['n'])} de 5xx", f"{fmt_int(site['c5'])} sur {_requests(site['n'])}",
                  {"vhost": [site["v"]], "status": ["5xx"]}, site=site["v"])


def _times(site: dict) -> dict | None:
    hist = site.get("rt") or {}
    n = sum(hist.values())
    slow = n >= T.MEDIAN_MIN and reaches(hist, 50, T.MEDIAN_WARN_MS)
    basis = _requests(n) + ("" if n == site["n"] else " avec une durée")
    median = f"médiane ≈ {fmt_ms(quantile(hist, 0.5))}"
    if n >= T.P95_MIN and reaches(hist, 95, T.P95_CRIT_MS):
        p95 = quantile(hist, 0.95)
        return _alert("p95", p95, n, "a des réponses très lentes", f"p95 ≈ {fmt_ms(p95)}" + (f", {median}" if slow else ""),
                      basis, {"vhost": [site["v"]]}, site=site["v"])
    if slow:
        return _alert("median", quantile(hist, 0.5), n, "est lent", median, basis, {"vhost": [site["v"]]}, site=site["v"])
    return None


def _dominant(site: str, ip: str, hits: int, n: int) -> dict | None:
    if n < T.IP_SITE_MIN or hits / n <= T.IP_SHARE or not is_ip(ip):
        return None
    return _alert("ip", hits, n, f"a une IP dominante, {ip}", f"{fmt_pct(hits / n)} du trafic",
                  f"{fmt_int(hits)} sur {_requests(n)}", {"vhost": [site], "ip": [ip]}, site=site, ip=ip)


def _leak(site: str, served: dict, asked: int, heads: bool = False) -> dict | None:
    """Une réponse 200 ne prouve pas que le contenu est sensible (certains sites renvoient l'accueil pour toute adresse) :
    la phrase dit ce qui a été répondu, et demande de vérifier."""
    hits = sum(served.values())
    if hits < T.LEAK_MIN:
        return None
    paths: dict = {}
    for (path, _), n in served.items():
        paths[path] = paths.get(path, 0) + n
    first = min(paths, key=lambda p: (-paths[p], p))
    codes = " ou ".join(str(c) for c in sorted({c for _, c in served}))
    more = len(paths) - 1
    return _alert("leak", hits, asked, f"a répondu {codes} sur {first if len(first) <= PATH_MAX else first[:PATH_MAX - 1] + '…'}"
                  + (f" et {fmt_int(more)} autre{'s' if more > 1 else ''} chemin{'s' if more > 1 else ''}" if more else "") + ", à vérifier",
                  f"{fmt_int(hits)} réponse{'s' if hits > 1 else ''} {codes}",
                  f"sur {_requests(asked)} de fichiers sensibles",
                  {"vhost": [site], "probe": ["leak"], "status": [str(c) for c in T.LEAK_CODES],
                   **({"no_method": ["HEAD"]} if heads else {})}, site=site)


def _scan(ip: str, hits: int, n: int, sites: list) -> dict | None:
    if hits < T.SCAN_MIN or not is_ip(ip):
        return None
    many = len(sites) > 1
    return _alert("scan", hits, n, f"{'subissent' if many else 'subit'} un scan possible depuis {ip}",
                  f"{fmt_int(hits)} réponses {_CODES}", f"sur {_requests(n)} de cette IP",
                  {"ip": [ip], "status": [str(c) for c in T.SCAN_CODES]}, site=None if many else sites[0],
                  sites=len(sites), ip=ip)


def _select(found: list) -> list:
    """Les ``MAX_LINES`` lignes affichées, dans l'ordre de ``found`` (déjà trié, du plus grave au moins grave).

    Le rouge se sert d'abord : il ne cède jamais une ligne à l'orange. À gravité égale, une ligne par règle, puis une
    deuxième, jusqu'à ``MAX_PER_RULE`` ; la place qui reste va aux alertes écartées, dans l'ordre.
    """
    seen: dict = {}
    turns = []
    for i, a in enumerate(found):
        turn = seen[a["rule"]] = seen.get(a["rule"], -1) + 1
        turns.append((a["level"] != "crit", min(turn, T.MAX_PER_RULE), i))
    return [found[i] for i in sorted(i for _, _, i in sorted(turns)[:T.MAX_LINES])]


def evaluate(sites: list, shares=(), scans=(), leaks=(), *, timed: bool = False) -> dict:
    """Les alertes affichées (voir ``_select``), et le compte de toutes.

    ``sites`` : ``{v, n, c5, rt}``, ``rt`` étant l'histogramme des durées du site (absent si aucune n'est loggée) ;
    ``shares`` : ``(site, ip, requêtes de l'IP, requêtes du site)`` ; ``scans`` : ``(ip, réponses 401, 403 ou 404,
    requêtes de l'IP, sites où elles tombent)`` ; ``leaks`` : ``(site, {(chemin, code): réponses servies}, demandes de
    fichiers sensibles, HEAD parmi elles)``. ``filter`` : dimensions de ``parse_query``, ``no_`` pour exclure.
    """
    found = [a for s in sites for a in (_errors(s), _times(s)) if a]
    found += [a for a in (_dominant(*row) for row in shares) if a]
    found += [a for a in (_scan(*row) for row in scans) if a]
    found += [a for a in (_leak(*row) for row in leaks) if a]
    found.sort(key=lambda a: (_LEVEL[a["rule"]] != "crit", _RANK[a["rule"]], -a["weight"], -a["n"], a["site"] or "", a["ip"] or ""))
    alone = len(sites) == 1
    rows = _select(found)
    for a in rows:
        a["label"] = f"{fmt_int(a['sites'])} sites" if a["site"] is None else _site(a["site"], alone)
        a["title"] = f"{a['label']} {a['phrase']}"
    counts = {rule: 0 for rule in _RANK}
    for a in found:
        counts[a["rule"]] += 1
    return {"rows": rows, "total": len(found), "crit": sum(a["level"] == "crit" for a in found), "rules": counts,
            "sites": len(sites), "n": sum(s["n"] for s in sites), "timed": timed}
