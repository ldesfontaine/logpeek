"""Causes probables et chiffres d'une vue filtrée (fonctions pures, sans SQL).

Entrée : un contexte ``ctx`` calculé par le moteur de facettes pour la vue filtrée courante :
``w`` (totaux de la fenêtre W), ``b`` (baseline B ou ``None``), ``facets`` (lignes ``{v, n, b, share…}``),
``sensitive`` (URI sensibles par code), ``base_label`` (libellé explicite de la baseline, décision D11).

Ce ne sont pas des alertes : la gravité, le titre et l'ordre des urgences appartiennent au bloc « À regarder »
(``watch.py``). ``causes`` dit seulement ce qui explique la vue affichée : une force brute, un crawl, une
rafale sur une page, des sondes. Chaque cause porte une phrase lisible (``headline``) et ses chiffres (``detail``), jamais
plus que le calcul : « met X en erreur » exige au moins 1 % de 5xx dans la même vue.

La latence n'existe que si les logs la portent (``request_time``) ; sans elle, et pour la bande passante, rien n'est
affiché à 0 (D15).
"""

from __future__ import annotations

from .analyzer import fmt_factor, fmt_int, fmt_pct, fmt_rpm, fmt_share
from .parser import NO_VALUE, NO_VHOST
from .classify import NON_HUMAN, UNVERIFIED
from .latency import fmt_ms
from .thresholds import ERR_WARN_SHARE
from .watch import error_level

NOT_LOGGED = "non loggé → ajoute $body_bytes_sent / $request_time"


def ratio(w_n: float, w_min: float, b_n: float | None, b_min: float | None) -> float | None:
    """Débit W / débit B (par minute) ; ``None`` sans baseline ; absent de B → ``inf`` (« nouveau »)."""
    if b_n is None or not b_min or not w_min:
        return None
    rate_b = (b_n or 0) / b_min
    rate_w = w_n / w_min
    if rate_b == 0:
        return INF if w_n else None
    return round(rate_w / rate_b, 2)


INF = float("inf")
MIN_STORM = 100  # requêtes : en dessous, ni crawl ni rafale ne menacent un serveur


def _x(value: float | None) -> str:
    if value is None:
        return "—"
    if value == INF:
        return "nouveau"
    return fmt_factor(value) if value < 1000 else "≈ absent avant"


def _before(value: float | None) -> str:
    """« ×42 », « absent avant » ou « quasi absent avant », en incise."""
    if value is None:
        return ""
    return ", absent avant" if value == INF else ", quasi absent avant" if value >= 1000 else f", {fmt_factor(value)} vs avant"


def _plural(n: float, word: str) -> str:
    return f"{fmt_int(n)} {word}{'s' if n > 1 else ''}"


def _json_ratio(value: float | None) -> float | None:
    return None if value is None or value == INF else value


def _rows(ctx: dict, name: str) -> list:
    return ((ctx.get("facets") or {}).get(name) or {}).get("rows") or []


def _total(ctx: dict, name: str) -> int:
    return ((ctx.get("facets") or {}).get(name) or {}).get("total") or 0


def causes(ctx: dict) -> list[dict]:
    """Ce qui explique la vue, le plus urgent d'abord : ``{name, cause, effects, facts, filter, headline, detail}``."""
    w, b = ctx["w"], ctx.get("b")
    n = w.get("n") or 0
    if not n:
        return []
    w_min = w.get("minutes") or 1
    b_min = (b or {}).get("minutes")
    query = ctx.get("query") or {}
    sensitive = ctx.get("sensitive") or {}
    share5 = w["cls"][3] / n
    vh_rows = _rows(ctx, "vhost")
    vh5 = sum(1 for r in vh_rows if r["c5"])
    vh_total = w.get("vhosts_total") or len(vh_rows)
    hurt = [r for r in vh_rows if r["c5"] / max(r["n"], 1) >= ERR_WARN_SHARE]
    target = (hurt[0]["v"] if len(hurt) == 1 and hurt[0]["v"] != NO_VHOST else f"{len(hurt)} sites sur {vh_total}"
              if len(hurt) > 1 else "le site") if share5 >= ERR_WARN_SHARE else ""
    effects = f"5xx {fmt_share(w['cls'][3], n)} · {vh5}/{vh_total} vhosts" if w["cls"][3] else ""

    hits = sensitive.get("hits") or []
    # force brute : POST d'authentification d'une même IP, ou de plusieurs
    brute = []
    single = sensitive.get("bf")
    single = single if single and single["per_min"] >= 10 else None  # minutes actives : visible même sur 24 h
    bf = sensitive.get("post_bf", 0) / w_min
    if single:
        brute.append({"name": "bruteforce",
                      "cause": f"brute-force {single['uri']} {fmt_int(single['per_min'])}/min depuis {single['ip']}",
                      "effects": effects, "facts": [f"{fmt_int(single['n'])} POST"],
                      "filter": {"ip": single["ip"], "uri": single["uri"]},
                      "headline": f"Une attaque par force brute vise {single['uri']}",
                      "detail": f"{single['ip']} envoie {fmt_int(single['per_min'])} POST par minute, "
                                f"{fmt_int(single['n'])} au total."})
    elif bf >= 100:
        brute.append({"name": "bruteforce", "cause": f"brute-force POST wp-login / xmlrpc {fmt_int(bf)}/min",
                      "effects": effects, "facts": [], "filter": {"uri": "/wp-login.php", "method": "POST"},
                      "headline": "Une attaque par force brute vise la connexion",
                      "detail": f"{fmt_int(bf)} POST par minute sur wp-login.php et xmlrpc.php, depuis plusieurs IP."})

    # crawl : un acteur bot ≥ 30 % de W et ≥ ×5 vs B
    crawl = []
    bot_total = _total(ctx, "bot") or n
    by_agent: dict = {}
    for r in _rows(ctx, "bot"):
        if r["cls"] in NON_HUMAN and r["cls"] not in ("empty", "scanner"):
            by_agent[(r["cls"], r["fam"], r["v"])] = r
    for (cls, fam, agent), r in sorted(by_agent.items(), key=lambda kv: -kv[1]["n"]):
        share = r["n"] / bot_total
        x = ratio(r["n"], w_min, r.get("b") or 0, b_min) if b else None
        if share >= 0.30 and x is not None and x >= 5 and r["n"] >= MIN_STORM and cls.startswith(("bot-", "script")) \
                and not (query.get("inc") or {}).get("probe"):
            uniq = (w.get("uris") or 0) / n
            facts = [f"URI uniques / req {uniq:.2f}".replace(".", ",")] if uniq > 0.5 else []
            crawl.append({"name": "crawl", "cause": f"crawl {fam} · {agent} {_x(x)} · {fmt_share(r['n'], bot_total)}",
                          "effects": effects, "facts": facts,
                          "headline": f"Un crawl {fam} met {target} en erreur" if target else
                                      f"Un crawl {fam} prend {fmt_share(r['n'], bot_total)} du trafic",
                          "detail": f"{agent} envoie {fmt_share(r['n'], bot_total)} des requêtes{_before(x)}.",
                          "filter": {"agent": agent}, "unverified": UNVERIFIED})
            break

    # rafale : top URI ≥ 40 % et ≥ ×10, hors bot-search / bot-monitor
    flood = []
    uri_rows = _rows(ctx, "uri")
    uri_total = _total(ctx, "uri") or n
    top_bot = max(by_agent.values(), key=lambda r: r["n"], default=None)
    if uri_rows:
        top = uri_rows[0]
        x = ratio(top["n"], w_min, top.get("b") or 0, b_min) if b else None
        dominant = top_bot["cls"] if top_bot and top_bot["n"] / bot_total >= 0.5 else None
        if top["n"] / uri_total >= 0.40 and x is not None and x >= 10 and dominant not in ("bot-search", "bot-monitor") \
                and top["n"] >= MIN_STORM and (single or {}).get("uri") != top["v"]:
            ip_total = _total(ctx, "ip") or n
            source = next((r for r in _rows(ctx, "ip") if r["v"] != NO_VALUE), None)
            source = source if source and source["n"] / ip_total >= 0.20 else None
            flood.append({"name": "flood", "cause": f"flood {top['v']} {_x(x)} · {fmt_share(top['n'], uri_total)}",
                          "effects": effects, "filter": {"uri": top["v"]},
                          "facts": [f"mono-source {source['v']} {fmt_share(source['n'], ip_total)}"] if source else [],
                          "headline": f"Une rafale sur {top['v']}" + (f" met {target} en erreur" if target else
                                                                     f" prend {fmt_share(top['n'], uri_total)} du trafic"),
                          "detail": f"{fmt_share(top['n'], uri_total)} des requêtes{_before(x)}." + (
                              f" {source['v']} en envoie {fmt_share(source['n'], ip_total)}." if source else "")})

    # sondes : 30 % de la vue, ou 20 demandes de fichiers secrets
    probing = []
    probed = (sensitive.get("probes") or {}).get("n") or 0
    alone = {"leak", "doubt"} & set((query.get("inc") or {}).get("probe") or ())  # vue ouverte depuis « À regarder » : déjà dit là
    if not alone and (probed >= 0.30 * n or sum(h["n"] for h in hits if h.get("secret") or h.get("kind") == "doubt") >= 20):
        probing.append({"name": "scanner", "cause": f"scanner · {_plural(probed, 'sonde')} sur {fmt_int(n)} req · {fmt_pct(probed / n)}", "effects": "",
                        "facts": [h["v"] for h in hits[:3]], "filter": {"probe": "*"},
                        "headline": "Un scanner teste des chemins sensibles",
                        "detail": f"{fmt_share(probed, n)} des requêtes de la vue."})
    return brute + crawl + flood + probing


def kpis(ctx: dict) -> list[dict]:
    """4 cartes « valeur · % du global (même fenêtre) · ×baseline (même filtre) » (décision D10), et une 5e, la
    latence, seulement si les logs la portent."""
    w, b = ctx["w"], ctx.get("b")
    label = ctx.get("base_label") or "baseline"
    n = w.get("n") or 0
    g = w.get("global_n") or 0
    w_min = w.get("minutes") or 1
    b_min = (b or {}).get("minutes")
    x_vol = ratio(n, w_min, (b or {}).get("n"), b_min) if b else None
    share5 = w["cls"][3] / n if n else 0
    c4, s499 = w["cls"][2], (w.get("codes") or {}).get("499", 0)
    b5 = (b["cls"][3] / b["n"]) if b and b.get("n") else None
    x5 = (share5 / b5) if b5 else None
    rate_b = (b["n"] / b_min) if b and b_min else None
    x_rpm = (w.get("max_rpm", 0) / rate_b) if rate_b else (
        w.get("max_rpm", 0) / w["median_rpm"] if not b and w.get("median_rpm") else None)
    rpm_label = label if rate_b else "médiane"
    mitigated = sum((w.get("codes") or {}).get(c, 0) for c in ("444", "429"))
    level5 = error_level(w["cls"][3], n)
    bots = w.get("bots_n") or 0
    cards = [
        {"id": "volume", "title": "Volume", "value": f"{fmt_int(n)} req", "level": "info",
         "sub": f"{fmt_pct(n / g)} des {fmt_int(g)} req" if g and n < g else "", "ratio": _json_ratio(x_vol),
         "ratio_label": f"{_x(x_vol)} vs {label}" if x_vol is not None else f"— ({label})"},
        {"id": "rate", "title": "Débit", "value": f"{fmt_rpm(w.get('max_rpm', 0))} req/min", "level": "info",
         "sub": f"au pic, médiane {fmt_rpm(w.get('median_rpm', 0))}", "ratio": _json_ratio(x_rpm),
         "ratio_label": f"{_x(x_rpm)} vs {rpm_label}" if x_rpm is not None else "—"},
        {"id": "errors", "title": "Erreurs", "value": f"{fmt_pct(share5)} de 5xx", "level": level5, "click": {"status": "5xx"},
         "sub": f"{fmt_int(w['cls'][3])} sur {fmt_int(n)} req, "
                + (f"499 : {fmt_pct(s499 / n)} ({fmt_int(s499)}), autres 4xx : {fmt_pct((c4 - s499) / n)} ({fmt_int(c4 - s499)})" if s499 else
                   f"4xx : {fmt_pct(c4 / n if n else 0)} ({fmt_int(c4)})")
                + (f", {fmt_int(mitigated)} mitigées (444, 429)" if mitigated else ""),
         "ratio": _json_ratio(x5), "ratio_label": f"{_x(x5)} vs {label}" if x5 is not None else "—"},
        {"id": "origins", "title": "Origines", "value": f"{fmt_int(w.get('ips', 0))} IP" if w.get("ips") or not n else "IP non lues",
         "level": "info", "click": {"cls": "bot-*"}, "alt_click": {"cls": "human-*"},
         "sub": f"{'≥ ' if w.get('nets_capped') else ''}{fmt_int(w.get('nets', 0))} réseau{'x' if w.get('nets', 0) > 1 else ''}, "
                f"{fmt_pct(bots / n if n else 0)} bots ({fmt_int(bots)} req)",
         "ratio": None, "ratio_label": "", "note": "" if w.get("latency") else "bande passante : " + NOT_LOGGED},
    ]
    order = ("errors", "rate", "volume", "origins") if level5 != "ok" else ("rate", "errors", "volume", "origins")
    cards.sort(key=lambda c: order.index(c["id"]))  # l'urgence d'abord ; sans erreur notable, le débit
    lat, before = w.get("latency"), (b or {}).get("latency")
    if lat:
        x = lat["p95"] / before["p95"] if before and before["p95"] >= 1 else None
        cards.append({"id": "latency", "title": "Latence", "value": f"p95 {fmt_ms(lat['p95'])}",
                      "level": "info",
                      "sub": "latence" + (f", backend {fmt_ms(lat['up95'])}"
                                                               if lat["up95"] is not None else ""),
                      "ratio": round(x, 2) if x else None, "ratio_label": f"{_x(x)} vs {label}" if x else "",
                      "note": f"request_time, percentiles approchés (±12 %), p50 {fmt_ms(lat['p50'])}, p99 {fmt_ms(lat['p99'])}"})
    return cards
