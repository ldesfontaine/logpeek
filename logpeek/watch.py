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

Un fichier servi dont le **nom** est ambigu (``fr.key``, ``server.pem``) est orange, « à vérifier », avec les deux indices que le
log donne : la taille de la réponse et ses visiteurs. Reçu par une IP qui sonde, il passe en rouge. Trop gros pour une clé, ou reçu
par beaucoup d'IP qui ne sondent pas, il passe après les autres orange. Deux indices contraires s'annulent. Aucun ne supprime l'alerte.

Ordre, du plus grave au moins grave : le rouge avant l'orange ; à couleur égale, l'ordre de ``RULES`` (sauf l'orange abaissé ci-dessus) ; dans une même
règle, le plus de fichiers servis ou de 5xx, le temps le plus long, le plus de requêtes de l'IP ou le plus de réponses 401, 403, 404 ; à
égalité, le plus de requêtes, puis le nom du site et l'IP. Au-delà de ``MAX_LINES`` alertes, une règle bavarde ne cache pas
les autres : voir ``_select``. Deux lectures des mêmes logs donnent donc le même bloc.
"""

from __future__ import annotations

from urllib.parse import quote

from . import thresholds as T
from .analyzer import fmt_int, fmt_pct, is_ip
from .latency import fmt_ms, quantile, reaches
from .parser import NO_VHOST

_CODES = ", ".join(map(str, T.SCAN_CODES))
_SERVED = " ou ".join(map(str, T.LEAK_CODES))
APART = 5, 1500  # chemins, et caractères une fois encodés : au-delà, le filtre au clic ne les nomme plus un par un
PATH_MAX = 60  # caractères d'un chemin dans la phrase ; entier dans la facette Pages une fois filtré


def _limit(share: float) -> str:
    return f"{share * 100:g}\u00a0%".replace(".", ",")


# (règle, gravité, énoncé) : l'ordre départage deux alertes de même couleur
RULES = (
    ("leak", "crit", f"fichier sensible servi, {T.LEAK_MIN} réponse{'s' if T.LEAK_MIN > 1 else ''} {_SERVED} au moins"),
    ("suspect", "crit", "nom ambigu (*.key, *.pem…) servi à une IP qui sonde"),
    ("err-crit", "crit", f"5xx, {_limit(T.ERR_CRIT_SHARE)} et {T.ERR_CRIT_MIN} erreurs au moins"),
    ("p95", "crit", f"p95, {fmt_ms(T.P95_CRIT_MS)} au moins"),
    ("doubt", "warn", f"nom ambigu (*.key, *.pem…) servi, {T.LEAK_MIN} réponse{'s' if T.LEAK_MIN > 1 else ''} {_SERVED} au moins"),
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
            "basis": basis, "filter": filters, "ip": None, "low": False, **fields}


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
    phrase, figure = _answered(min(paths, key=lambda p: (-paths[p], p)), len(paths) - 1, hits, {c for _, c in served})
    return _alert("leak", hits, asked, phrase + ", à vérifier", figure, f"sur {_requests(asked)} de fichiers sensibles",
                  _served_filter(site, {"probe": ["leak"]}, heads), site=site)


def _answered(path: str, more: int, hits: int, codes: set) -> tuple[str, str]:
    """« a répondu 200 sur /.env et 2 autres chemins », « 6 réponses 200 »."""
    codes = " ou ".join(map(str, sorted(codes)))
    return (f"a répondu {codes} sur {path if len(path) <= PATH_MAX else path[:PATH_MAX - 1] + '…'}"
            + (f" et {fmt_int(more)} autre{'s' if more > 1 else ''} chemin{'s' if more > 1 else ''}" if more else ""),
            f"{fmt_int(hits)} réponse{'s' if hits > 1 else ''} {codes}")


def _served_filter(site: str, paths: dict, heads: bool) -> dict:
    return {"vhost": [site], **paths, "status": [str(c) for c in T.LEAK_CODES], **({"no_method": ["HEAD"]} if heads else {})}


def fmt_bytes(n: int) -> str:
    """« 512 o », « 1,7 Ko », « 2,4 Mo » ; arrondi vers le bas."""
    if n < 1000:
        return f"{n}\u00a0o"
    for unit in ("Ko", "Mo", "Go"):
        n /= 1000
        if n < 1000 or unit == "Go":
            return (f"{int(n * 10) / 10:.1f}".replace(".", ",") if n < 10 else str(int(n))) + f"\u00a0{unit}"


def _suspicion(f: dict) -> int:
    """1 : passe en rouge ; -1 : passe après les autres orange ; 0 : les indices manquent ou se contredisent."""
    lo, _, known = f["size"] or (0, 0, 0)
    public = (known == sum(f["hits"].values()) and lo > T.KEY_MAX_BYTES) or f["ips"] - f["probing"] >= T.KEY_PUBLIC_IPS  # des robots ne font pas un fichier public
    return (f["probing"] > 0) - public


def _clues(f: dict) -> str:
    """Les deux indices en clair. Une taille absente, ou que le format ne lit pas, est dite, jamais remplacée."""
    n = sum(f["hits"].values())
    if not f["size"]:
        size = "taille inconnue, réponse partielle" if set(f["hits"]) == {206} else "taille non lue par ce format" if f.get("unread") else "taille absente du log"
    else:
        lo, hi, known = f["size"]
        size = fmt_bytes(lo) if fmt_bytes(lo) == fmt_bytes(hi) else f"de {fmt_bytes(lo)} à {fmt_bytes(hi)}"
        if known < n:
            size += f" pour {fmt_int(known)} réponse{'s' if known > 1 else ''}, taille inconnue pour {fmt_int(n - known)}"
        elif lo > T.KEY_MAX_BYTES:
            size += ", trop gros pour une clé"
    ips, probing = f["ips"], f["probing"]
    if not ips:
        return size + ", IP illisible"
    return f"{size}, reçu par {fmt_int(ips)} IP" + ("" if not probing else " qui sonde" if ips == 1 else f", dont {fmt_int(probing)} qui sonde{'nt' if probing > 1 else ''}")


def _doubts(site: str, files: list, heads: bool = False) -> list:
    """Fichiers au nom ambigu servis par un site : une ligne rouge pour ceux qu'une IP qui sonde a reçus, une orange pour les
    autres. La phrase cite le plus suspect ; ses indices sont les siens, et le clic montre exactement les réponses comptées."""
    raised = [f for f in files if _suspicion(f) > 0]
    names = [f["path"] for f in raised]
    apart = len(names) <= APART[0] and sum(len(quote(p)) for p in names) <= APART[1]
    groups = [("suspect", raised, {"uri": names}), ("doubt", [f for f in files if _suspicion(f) <= 0], {"probe": ["doubt"], **({"no_uri": names} if names else {})})] \
        if apart else [("suspect", files, {"probe": ["doubt"]})]
    out = []
    for rule, group, paths in groups:
        hits = sum(sum(f["hits"].values()) for f in group)
        if not group or hits < T.LEAK_MIN:
            continue
        group = sorted(group, key=lambda f: (-_suspicion(f), -sum(f["hits"].values()), f["path"]))
        phrase, figure = _answered(group[0]["path"], len(group) - 1, hits, {c for f in group for c in f["hits"]})
        out.append(_alert(rule, hits, sum(f["asked"] for f in group), phrase + ", nom ambigu, à vérifier", figure,
                          ("le plus suspect : " if len(group) > 1 else "") + _clues(group[0]), _served_filter(site, paths, heads),
                          site=site, low=_suspicion(group[0]) < 0))
    return out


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


def evaluate(sites: list, shares=(), scans=(), leaks=(), doubts=(), *, timed: bool = False) -> dict:
    """Les alertes affichées (voir ``_select``), et le compte de toutes.

    ``sites`` : ``{v, n, c5, rt}``, ``rt`` étant l'histogramme des durées du site (absent si aucune n'est loggée) ;
    ``shares`` : ``(site, ip, requêtes de l'IP, requêtes du site)`` ; ``scans`` : ``(ip, réponses 401, 403 ou 404,
    requêtes de l'IP, sites où elles tombent)`` ; ``leaks`` : ``(site, {(chemin, code): réponses servies}, demandes de
    fichiers sensibles, HEAD parmi elles)`` ; ``doubts`` : ``(site, [{path, hits: {code: n}, asked, size: (min, max, réponses de
    taille connue) ou None, ips, probing}], HEAD parmi elles)``. ``filter`` : dimensions de ``parse_query``, ``no_`` pour exclure.
    """
    found = [a for s in sites for a in (_errors(s), _times(s)) if a]
    found += [a for a in (_dominant(*row) for row in shares) if a]
    found += [a for a in (_scan(*row) for row in scans) if a]
    found += [a for a in (_leak(*row) for row in leaks) if a]
    found += [a for row in doubts for a in _doubts(*row)]
    found.sort(key=lambda a: (_LEVEL[a["rule"]] != "crit", a["low"], _RANK[a["rule"]], -a["weight"], -a["n"], a["site"] or "", a["ip"] or ""))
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
