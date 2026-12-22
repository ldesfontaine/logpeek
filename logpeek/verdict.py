"""Verdict « CAUSE → EFFETS » et 4 KPI dynamiques (fonctions pures, sans SQL).

Entrée : un contexte ``ctx`` calculé par le moteur de facettes pour la vue filtrée courante :
``w`` (totaux de la fenêtre W), ``b`` (baseline B ou ``None``), ``facets`` (lignes ``{v, n, b, share…}``),
``sensitive`` (URI sensibles par code), ``base_label`` (libellé explicite de la baseline, décision D11).

Scénarios P0 (cumulables) : 1 crawl storm · 2 flood L7 · 3 panne backend · 4 scanner · 5 latence · 6 redirections.
Chaque scénario porte aussi une phrase lisible (``headline``) et ses chiffres (``detail``) pour l'écran. Elle ne dit
jamais plus que le calcul : « met X en erreur » exige au moins 1 % de 5xx dans la même vue.

La latence n'existe que si les logs la portent (``request_time``) ; sans elle, et pour la bande passante, rien n'est
affiché à 0 (D15).
"""

from __future__ import annotations

from .analyzer import fmt_factor, fmt_int, fmt_pct
from .parser import NO_VALUE, NO_VHOST
from .classify import NON_HUMAN, UNVERIFIED
from .latency import fmt_ms

GLYPH = {"ok": "●", "info": "◆", "warn": "▲", "crit": "✕"}
LEVEL_ORDER = {"crit": 0, "warn": 1, "info": 2, "ok": 3}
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


def scenarios(ctx: dict) -> list[dict]:
    w, b = ctx["w"], ctx.get("b")
    n = w.get("n") or 0
    if not n:
        return []
    w_min = w.get("minutes") or 1
    b_min = (b or {}).get("minutes")
    found: list[dict] = []
    query = ctx.get("query") or {}
    status_filtered = bool((query.get("inc") or {}).get("status") or (query.get("exc") or {}).get("status"))
    share5 = w["cls"][3] / n
    vh_rows = _rows(ctx, "vhost")
    vh5 = sum(1 for r in vh_rows if r.get("cls") and r["cls"][3] > 0)
    vh_total = w.get("vhosts_total") or len(vh_rows)
    hurt = sorted((r for r in vh_rows if r.get("cls") and r["cls"][3] / max(r["n"], 1) >= 0.01), key=lambda r: -r["cls"][3])
    target = (hurt[0]["v"] if len(hurt) == 1 and hurt[0]["v"] != NO_VHOST else f"{len(hurt)} sites sur {vh_total}"
              if len(hurt) > 1 else "le site") if share5 >= 0.01 else ""
    effects_5xx = f"5xx {fmt_pct(share5)} · {vh5}/{vh_total} vhosts" if w["cls"][3] else ""

    # 1. crawl storm : un acteur bot ≥ 30 % de W et ≥ ×5 vs B
    bot_total = _total(ctx, "bot") or n
    by_agent: dict = {}
    for r in _rows(ctx, "bot"):
        if r["cls"] in NON_HUMAN and r["cls"] not in ("empty", "scanner"):
            by_agent[(r["cls"], r["fam"], r["v"])] = r
    for (cls, fam, agent), r in sorted(by_agent.items(), key=lambda kv: -kv[1]["n"]):
        share = r["n"] / bot_total
        x = ratio(r["n"], w_min, r.get("b") or 0, b_min) if b else None
        if share >= 0.30 and x is not None and x >= 5 and r["n"] >= MIN_STORM and not (query.get("inc") or {}).get("probe"):
            if cls.startswith("bot-") or cls.startswith("script"):
                uniq = (w.get("uris") or 0) / n
                facts = [f"URI uniques / req {uniq:.2f}".replace(".", ",")] if uniq > 0.5 else []
                found.append({"id": 1, "name": "crawl", "level": "warn",
                              "cause": f"crawl {fam} · {agent} {_x(x)} · {fmt_pct(share)}",
                              "effects": effects_5xx, "facts": facts,
                              "headline": f"Un crawl {fam} met {target} en erreur" if target else
                                          f"Un crawl {fam} prend {fmt_pct(share)} du trafic",
                              "detail": f"{agent} envoie {fmt_pct(share)} des requêtes{_before(x)}.",
                              "filter": {"agent": agent}, "cls": cls, "unverified": UNVERIFIED})
                break

    single = (ctx.get("sensitive") or {}).get("bf")
    single = single if single and single["per_min"] >= 10 else None  # minutes actives : visible même sur 24 h
    # 2. flood L7 : top URI ≥ 40 % et ≥ ×10, hors bot-search / bot-monitor
    uri_rows = _rows(ctx, "uri")
    uri_total = _total(ctx, "uri") or n
    top_bot = max(by_agent.values(), key=lambda r: r["n"], default=None)
    if uri_rows:
        top = uri_rows[0]
        share = top["n"] / uri_total
        x = ratio(top["n"], w_min, top.get("b") or 0, b_min) if b else None
        dominant = top_bot["cls"] if top_bot and top_bot["n"] / bot_total >= 0.5 else None
        if share >= 0.40 and x is not None and x >= 10 and dominant not in ("bot-search", "bot-monitor") \
                and top["n"] >= MIN_STORM and (single or {}).get("uri") != top["v"]:
            ip_rows = [r for r in _rows(ctx, "ip") if r["v"] != NO_VALUE]
            ip_total = _total(ctx, "ip") or n
            sub = []
            if ip_rows and ip_rows[0]["n"] / ip_total >= 0.20:
                sub.append(f"mono-source {ip_rows[0]['v']} {fmt_pct(ip_rows[0]['n'] / ip_total)}")
            found.append({"id": 2, "name": "flood", "level": "warn",
                          "cause": f"flood {top['v']} {_x(x)} · {fmt_pct(share)}", "effects": effects_5xx,
                          "facts": sub, "filter": {"uri": top["v"]},
                          "headline": f"Une rafale sur {top['v']}" + (f" met {target} en erreur" if target else
                                                                     f" prend {fmt_pct(share)} du trafic"),
                          "detail": f"{fmt_pct(share)} des requêtes{_before(x)}." + (
                              f" {ip_rows[0]['v']} en envoie {fmt_pct(ip_rows[0]['n'] / ip_total)}." if sub else "")})
    bf = (ctx.get("sensitive") or {}).get("post_bf", 0) / w_min
    if single:
        found.append({"id": 2, "name": "bruteforce", "level": "crit" if single["per_min"] >= 60 else "warn",
                      "cause": f"brute-force {single['uri']} {fmt_int(single['per_min'])}/min depuis {single['ip']}",
                      "effects": effects_5xx, "facts": [f"{fmt_int(single['n'])} POST"],
                      "filter": {"ip": single["ip"], "uri": single["uri"]},
                      "headline": f"Une attaque par force brute vise {single['uri']}",
                      "detail": f"{single['ip']} envoie {fmt_int(single['per_min'])} POST par minute, "
                                f"{fmt_int(single['n'])} au total."})
    elif bf >= 100:
        found.append({"id": 2, "name": "bruteforce", "level": "crit",
                      "cause": f"brute-force POST wp-login / xmlrpc {fmt_int(bf)}/min", "effects": effects_5xx,
                      "facts": [], "filter": {"uri": "/wp-login.php", "method": "POST"},
                      "headline": "Une attaque par force brute vise la connexion",
                      "detail": f"{fmt_int(bf)} POST par minute sur wp-login.php et xmlrpc.php, depuis plusieurs IP."})

    # 3. panne backend : 5xx ≥ 5 % dans W, < 1 % dans B, requêtes ≤ ×1,5
    if b and b.get("n") and not status_filtered:
        b5 = b["cls"][3] / b["n"]
        xr = ratio(n, w_min, b["n"], b_min)
        if share5 >= 0.05 and b5 < 0.01:
            if xr is not None and xr <= 1.5:
                found.append({"id": 3, "name": "backend", "level": "crit",
                              "cause": f"panne backend · 5xx {fmt_pct(share5)} (B {fmt_pct(b5)})",
                              "effects": f"{vh5}/{vh_total} vhosts", "facts": [_latency_fact(w, b)],
                              "filter": {"status": "5xx"},
                              "headline": "Le backend répond en erreur, sans hausse de trafic",
                              "detail": f"{fmt_pct(share5)} de 5xx, contre {fmt_pct(b5)} avant, sur "
                                        f"{_plural(vh5, 'site')}" + (f", {_latency_fact(w, b)}." if w.get("latency") else ".")})
            elif xr is not None and xr > 3 and not any(s["id"] in (1, 2) for s in found):
                found.append({"id": 3, "name": "backend", "level": "warn",
                              "cause": f"5xx {fmt_pct(share5)} sous charge ×{xr:g}".replace(".", ","),
                              "effects": "voir crawl / flood", "facts": [], "filter": {"status": "5xx"},
                              "headline": "Les 5xx montent avec le trafic",
                              "detail": f"{fmt_pct(share5)} de 5xx, contre {fmt_pct(b5)} avant{_before(xr).replace(', ', ', requêtes ', 1)}."})

    # 4. scanner : 403 + 404 ≥ 30 % ou URI sensibles ; 200 sur un secret = critique absolu
    status = {r["v"]: r["n"] for r in _rows(ctx, "status")}
    st_total = _total(ctx, "status") or n
    s4 = (status.get("403", 0) + status.get("404", 0)) / st_total if st_total else 0
    hits = (ctx.get("sensitive") or {}).get("hits") or []
    leaked = [h for h in hits if h.get("secret") and h.get("ok")]
    if leaked:
        h = leaked[0]
        found.append({"id": 4, "name": "scanner", "level": "crit", "priority": True,
                      "cause": f"✕ 200 sur {h['v']} ({fmt_int(h['ok'])}×) : fuite probable",
                      "effects": "vérifier avec curl, puis révoquer le secret", "facts": [], "filter": {"uri": h["v"]},
                      "headline": f"{h['v']} a été servi, fuite probable",
                      "detail": f"{_plural(h['ok'], 'réponse')} en 2xx. À vérifier avec curl, puis révoquer le secret."})
    elif (s4 >= 0.30 and not status_filtered) or sum(h["n"] for h in hits if h.get("secret")) >= 20:
        probes = ((ctx.get("sensitive") or {}).get("probes") or {}).get("n") or sum(h["n"] for h in hits)
        found.append({"id": 4, "name": "scanner", "level": "warn",
                      "cause": f"scanner · 403/404 {fmt_pct(s4)}" + (f" · {fmt_int(probes)} sonde{'s' if probes > 1 else ''}" if probes else ""),
                      "effects": "", "facts": [h["v"] for h in hits[:3]],
                      "filter": {"probe": "*"} if hits else {"status": "404"},
                      "headline": "Un scanner teste des chemins sensibles" if probes else
                                  f"{fmt_pct(s4)} des requêtes sont refusées ou introuvables",
                      "detail": f"403 et 404 : {fmt_pct(s4)} des réponses."})

    # 5. latence : p95 ≥ 1 s et ≥ ×3 vs B (seulement si elle est loggée)
    lat, lat_b = w.get("latency"), (b or {}).get("latency")
    if lat and lat_b and lat["n"] >= 50 and lat["p95"] >= 1000 and lat["p95"] >= 3 * max(lat_b["p95"], 1):
        upstream = lat["up95"] is not None and lat["up95"] >= 0.7 * lat["p95"]
        found.append({"id": 5, "name": "latency", "level": "warn",
                      "cause": f"latence p95 {fmt_ms(lat['p95'])} {fmt_factor(lat['p95'] / max(lat_b['p95'], 1))}",
                      "effects": effects_5xx, "facts": ["temps passé dans le backend" if upstream else
                                                       "backend non mesuré" if lat["up95"] is None else
                                                       "hors backend : clients lents ou réseau"],
                      "filter": None, "headline": f"La latence monte à {fmt_ms(lat['p95'])} au p95",
                      "detail": f"{fmt_ms(lat_b['p95'])} avant. " + ("Le temps est passé dans le backend." if upstream else
                                                                     "Backend non mesuré." if lat["up95"] is None else
                                                                     "Hors backend : clients lents ou réseau.")})

    # 6. redirections : 3xx ≥ 30 % d'un vhost et ≥ ×5, ou vhost sans aucun 2xx
    for r in ([] if status_filtered else vh_rows):
        cls = r.get("cls")
        if not cls or r["n"] < 50:
            continue
        s3 = cls[1] / r["n"]
        b3 = (b["cls"][1] / b["n"]) if b and b.get("n") else None
        if (s3 >= 0.30 and (b3 is None or b3 * 5 <= s3)) or cls[0] == 0:
            found.append({"id": 6, "name": "redirect", "level": "warn",
                          "cause": (f"boucle / redirections {r['v']} · 3xx {fmt_pct(s3)}" if cls[0] else
                                    f"{r['v']} : aucun 2xx"), "effects": "", "facts": [],
                          "filter": {"vhost": r["v"]},
                          "headline": f"{r['v']} redirige {fmt_pct(s3)} de ses requêtes" if cls[0] else
                                      f"{r['v']} ne renvoie aucune réponse 2xx",
                          "detail": f"{_plural(r['n'], 'requête')} sur la période."})
            break
    found.sort(key=lambda s: (not s.get("priority"), LEVEL_ORDER[s["level"]]))
    return found


def _latency_fact(w: dict, b: dict) -> str:
    lat, before = w.get("latency"), b.get("latency")
    if not lat:
        return f"latence : {NOT_LOGGED}"
    return f"latence p95 {fmt_ms(lat['p95'])}" + (f" (avant : {fmt_ms(before['p95'])})" if before else "")


def evaluate(ctx: dict) -> dict:
    """Verdict d'une ligne + ligne factuelle ; ``● Calme`` sans scénario."""
    w = ctx["w"]
    found = scenarios(ctx)
    n = w.get("n") or 0
    if not n:
        return {"level": "info", "glyph": GLYPH["info"], "line": "0 requête pour cette combinaison", "cause": "",
                "effects": "", "scenarios": [], "facts": "", "isolate": None, "empty": True, "headline": "Aucune requête pour cette combinaison",
                "detail": "", "severity": "info"}
    share5 = w["cls"][3] / n
    kpi5 = "crit" if share5 >= 0.05 else "warn" if share5 >= 0.01 else "ok"
    if not found:
        line = f"Calme · {fmt_int(n)} req · 5xx {fmt_pct(share5)}"
        return {"level": "ok", "glyph": GLYPH["ok"], "line": line, "cause": "Calme", "effects": "",
                "scenarios": [], "facts": _facts(ctx), "isolate": None, "severity": kpi5,
                "headline": "Rien d'anormal sur cette vue" if kpi5 == "ok" else
                            f"{fmt_pct(share5)} des réponses sont des erreurs 5xx",
                "detail": "" if kpi5 == "ok" else "Aucun crawl, scan ni rafale détecté dans cette vue."}
    main = found[0]
    effects = main.get("effects") or next((s["effects"] for s in found[1:] if s.get("effects")), "")
    others = [s["cause"] for s in found[1:3]]
    line = f"CAUSE {main['cause']}" + (f" → EFFETS {effects}" if effects else "")
    level = min((s["level"] for s in found), key=LEVEL_ORDER.get)
    return {"level": level, "glyph": GLYPH[level], "line": line, "cause": main["cause"], "effects": effects,
            "also": others, "scenarios": found, "facts": _facts(ctx), "isolate": main.get("filter"),
            "unverified": main.get("unverified"), "headline": main["headline"], "detail": main["detail"],
            "severity": min((level, kpi5), key=LEVEL_ORDER.get),  # une seule gravité à l'écran : la plus haute
            "also_headlines": [s["headline"] for s in found[1:3]]}


def _facts(ctx: dict) -> str:
    """Ligne factuelle qui suit les filtres : « Meta = 71 % de monsite.fr et 89 % de ses 5xx »."""
    w = ctx["w"]
    n = w.get("n") or 0
    g = w.get("global_n") or 0
    if not n or not g:
        return ""
    parts = [f"{fmt_pct(n / g)} du trafic de la fenêtre"]
    if w["cls"][3]:
        parts.append(f"{fmt_int(w['cls'][3])} réponses 5xx")
    mitigated = sum((w.get("codes") or {}).get(c, 0) for c in ("444", "429"))
    if mitigated:
        parts.append(f"● {fmt_int(mitigated)} mitigées (444/429)")
    return " · ".join(parts)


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
    share4 = w["cls"][2] / n if n else 0
    s499 = (w.get("codes") or {}).get("499", 0) / n if n else 0
    b5 = (b["cls"][3] / b["n"]) if b and b.get("n") else None
    x5 = (share5 / b5) if b5 else None
    rate_b = (b["n"] / b_min) if b and b_min else None
    x_rpm = (w.get("max_rpm", 0) / rate_b) if rate_b else (
        w.get("max_rpm", 0) / w["median_rpm"] if not b and w.get("median_rpm") else None)
    rpm_label = label if rate_b else "médiane"
    mitigated = sum((w.get("codes") or {}).get(c, 0) for c in ("444", "429"))
    notable = share5 >= 0.01
    level5 = "crit" if share5 >= 0.05 else "warn" if share5 >= 0.01 else "ok"
    bots = (w.get("bots_n") or 0) / n if n else 0
    cards = [
        {"id": "volume", "title": "Volume", "value": f"{fmt_int(n)} req", "level": "info",
         "sub": f"{fmt_pct(n / g)} du total" if g and n < g else "", "ratio": _json_ratio(x_vol),
         "ratio_label": f"{_x(x_vol)} vs {label}" if x_vol is not None else f"— ({label})"},
        {"id": "rate", "title": "Débit", "value": f"{fmt_int(w.get('max_rpm', 0))} req/min", "level": "info",
         "sub": f"au pic, médiane {fmt_int(w.get('median_rpm', 0))}", "ratio": _json_ratio(x_rpm),
         "ratio_label": f"{_x(x_rpm)} vs {rpm_label}" if x_rpm is not None else "—"},
        {"id": "errors", "title": "Erreurs", "value": f"{fmt_pct(share5)} de 5xx", "level": level5, "click": {"status": "5xx"},
         "sub": (f"499 {fmt_pct(s499)}, autres 4xx {fmt_pct(max(share4 - s499, 0))}" if s499 else f"4xx {fmt_pct(share4)}")
                + (f", {fmt_int(mitigated)} mitigées (444, 429)" if mitigated else ""),
         "ratio": _json_ratio(x5), "ratio_label": f"{_x(x5)} vs {label}" if x5 is not None else "—"},
        {"id": "origins", "title": "Origines", "value": f"{fmt_int(w.get('ips', 0))} IP" if w.get("ips") or not n else "IP non lues",
         "level": "info", "click": {"cls": "bot-*"}, "alt_click": {"cls": "human-*"},
         "sub": f"{'≥ ' if w.get('nets_capped') else ''}{fmt_int(w.get('nets', 0))} réseau{'x' if w.get('nets', 0) > 1 else ''}, "
                f"{fmt_pct(bots)} bots",
         "ratio": None, "ratio_label": "", "note": "" if w.get("latency") else "bande passante : " + NOT_LOGGED},
    ]
    order = ("errors", "rate", "volume", "origins") if notable else ("rate", "errors", "volume", "origins")
    cards.sort(key=lambda c: order.index(c["id"]))  # l'urgence d'abord ; sans erreur notable, le débit
    lat, before = w.get("latency"), (b or {}).get("latency")
    if lat:
        x = lat["p95"] / before["p95"] if before and before["p95"] >= 1 else None
        cards.append({"id": "latency", "title": "Latence", "value": f"p95 {fmt_ms(lat['p95'])}",
                      "level": "warn" if x and x >= 3 and lat["p95"] >= 1000 else "info",
                      "sub": "latence" + (f", backend {fmt_ms(lat['up95'])}"
                                                               if lat["up95"] is not None else ""),
                      "ratio": round(x, 2) if x else None, "ratio_label": f"{_x(x)} vs {label}" if x else "",
                      "note": f"request_time, percentiles approchés (±12 %), p50 {fmt_ms(lat['p50'])}, p99 {fmt_ms(lat['p99'])}"})
    return cards
