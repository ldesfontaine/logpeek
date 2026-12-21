"""Verdict « CAUSE → EFFETS » et 4 KPI dynamiques (fonctions pures, sans SQL).

Entrée : un contexte ``ctx`` calculé par le moteur de facettes pour la vue filtrée courante :
``w`` (totaux de la fenêtre W), ``b`` (baseline B ou ``None``), ``facets`` (lignes ``{v, n, b, share…}``),
``sensitive`` (URI sensibles par code), ``base_label`` (libellé explicite de la baseline, décision D11).

Scénarios P0 (cumulables) : 1 crawl storm · 2 flood L7 · 3 panne backend · 4 scanner · 6 redirections.
La bande passante (5) et la latence exigent des champs absents du parser : jamais affichées à 0 (D15).
"""

from __future__ import annotations

from .analyzer import fmt_factor, fmt_int, fmt_pct
from .classify import NON_HUMAN, UNVERIFIED

GLYPH = {"ok": "●", "info": "◆", "warn": "▲", "crit": "✕"}
LEVEL_ORDER = {"crit": 0, "warn": 1, "info": 2, "ok": 3}
NOT_LOGGED = "non loggé → ajoutez $body_bytes_sent / $request_time"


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


def _x(value: float | None) -> str:
    if value is None:
        return "—"
    if value == INF:
        return "nouveau"
    return fmt_factor(value) if value < 1000 else "×999+"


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
        if share >= 0.30 and x is not None and x >= 5:
            if cls.startswith("bot-") or cls.startswith("script"):
                uniq = (w.get("uris") or 0) / n
                facts = [f"URI uniques / req {uniq:.2f}".replace(".", ",")] if uniq > 0.5 else []
                found.append({"id": 1, "name": "crawl", "level": "warn",
                              "cause": f"crawl {fam} · {agent} {_x(x)} · {fmt_pct(share)}",
                              "effects": effects_5xx, "facts": facts,
                              "filter": {"agent": agent}, "cls": cls, "unverified": UNVERIFIED})
                break

    # 2. flood L7 : top URI ≥ 40 % et ≥ ×10, hors bot-search / bot-monitor
    uri_rows = _rows(ctx, "uri")
    uri_total = _total(ctx, "uri") or n
    top_bot = max(by_agent.values(), key=lambda r: r["n"], default=None)
    if uri_rows:
        top = uri_rows[0]
        share = top["n"] / uri_total
        x = ratio(top["n"], w_min, top.get("b") or 0, b_min) if b else None
        dominant = top_bot["cls"] if top_bot and top_bot["n"] / bot_total >= 0.5 else None
        if share >= 0.40 and x is not None and x >= 10 and dominant not in ("bot-search", "bot-monitor"):
            ip_rows = _rows(ctx, "ip")
            ip_total = _total(ctx, "ip") or n
            sub = []
            if ip_rows and ip_rows[0]["n"] / ip_total >= 0.20:
                sub.append(f"mono-source {ip_rows[0]['v']} {fmt_pct(ip_rows[0]['n'] / ip_total)}")
            found.append({"id": 2, "name": "flood", "level": "warn",
                          "cause": f"flood {top['v']} {_x(x)} · {fmt_pct(share)}", "effects": effects_5xx,
                          "facts": sub, "filter": {"uri": top["v"]}})
    bf = (ctx.get("sensitive") or {}).get("post_bf", 0) / w_min
    if bf >= 100:
        found.append({"id": 2, "name": "bruteforce", "level": "crit",
                      "cause": f"brute-force POST wp-login / xmlrpc {fmt_int(bf)}/min", "effects": effects_5xx,
                      "facts": [], "filter": {"uri": "/wp-login.php", "method": "POST"}})

    # 3. panne backend : 5xx ≥ 5 % dans W, < 1 % dans B, requêtes ≤ ×1,5
    if b and b.get("n") and not status_filtered:
        b5 = b["cls"][3] / b["n"]
        xr = ratio(n, w_min, b["n"], b_min)
        if share5 >= 0.05 and b5 < 0.01:
            if xr is not None and xr <= 1.5:
                found.append({"id": 3, "name": "backend", "level": "crit",
                              "cause": f"panne backend · 5xx {fmt_pct(share5)} (B {fmt_pct(b5)})",
                              "effects": f"{vh5}/{vh_total} vhosts", "facts": [f"latence : {NOT_LOGGED}"],
                              "filter": {"status": "5xx"}})
            elif xr is not None and xr > 3 and not any(s["id"] in (1, 2) for s in found):
                found.append({"id": 3, "name": "backend", "level": "warn",
                              "cause": f"5xx {fmt_pct(share5)} sous charge ×{xr:g}".replace(".", ","),
                              "effects": "voir crawl / flood", "facts": [], "filter": {"status": "5xx"}})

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
                      "effects": "secret servi : rotation immédiate", "facts": [], "filter": {"uri": h["v"]}})
    elif (s4 >= 0.30 and not status_filtered) or sum(h["n"] for h in hits if h.get("secret")) >= 20:
        probes = sum(h["n"] for h in hits)
        found.append({"id": 4, "name": "scanner", "level": "warn",
                      "cause": f"scanner · 403/404 {fmt_pct(s4)}" + (f" · {fmt_int(probes)} sondes sensibles" if probes else ""),
                      "effects": "", "facts": [h["v"] for h in hits[:3]], "filter": {"status": "404"}})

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
                          "filter": {"vhost": r["v"]}})
            break
    found.sort(key=lambda s: (not s.get("priority"), LEVEL_ORDER[s["level"]]))
    return found


def evaluate(ctx: dict) -> dict:
    """Verdict d'une ligne + ligne factuelle ; ``● Calme`` sans scénario."""
    w = ctx["w"]
    found = scenarios(ctx)
    n = w.get("n") or 0
    if not n:
        return {"level": "info", "glyph": GLYPH["info"], "line": "0 requête pour cette combinaison", "cause": "",
                "effects": "", "scenarios": [], "facts": "", "isolate": None, "empty": True}
    if not found:
        share5 = w["cls"][3] / n
        line = f"Calme · {fmt_int(n)} req · 5xx {fmt_pct(share5)}"
        return {"level": "ok", "glyph": GLYPH["ok"], "line": line, "cause": "Calme", "effects": "",
                "scenarios": [], "facts": _facts(ctx), "isolate": None}
    main = found[0]
    effects = main.get("effects") or next((s["effects"] for s in found[1:] if s.get("effects")), "")
    others = [s["cause"] for s in found[1:3]]
    line = f"CAUSE {main['cause']}" + (f" → EFFETS {effects}" if effects else "")
    level = min((s["level"] for s in found), key=LEVEL_ORDER.get)
    return {"level": level, "glyph": GLYPH[level], "line": line, "cause": main["cause"], "effects": effects,
            "also": others, "scenarios": found, "facts": _facts(ctx), "isolate": main.get("filter"),
            "unverified": main.get("unverified")}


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
    """4 cartes « valeur · % du global (même fenêtre) · ×baseline (même filtre) » (décision D10)."""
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
    level5 = "crit" if share5 >= 0.05 else "warn" if share5 >= 0.01 else "ok"
    bots = (w.get("bots_n") or 0) / n if n else 0
    return [
        {"id": "volume", "title": "Volume", "value": f"{fmt_int(n)} req", "level": "info",
         "sub": f"{fmt_pct(n / g) if g else '—'} du total", "ratio": _json_ratio(x_vol),
         "ratio_label": f"{_x(x_vol)} vs {label}" if x_vol is not None else f"— ({label})"},
        {"id": "rate", "title": "Débit", "value": f"{fmt_int(w.get('max_rpm', 0))} req/min pic", "level": "info",
         "sub": f"médiane {fmt_int(w.get('median_rpm', 0))} req/min", "ratio": _json_ratio(x_rpm),
         "ratio_label": f"{_x(x_rpm)} vs {rpm_label}" if x_rpm is not None else "—"},
        {"id": "errors", "title": "Erreurs", "value": f"{fmt_pct(share5)} 5xx", "level": level5,
         "glyph": GLYPH[level5], "click": {"status": "5xx"},
         "sub": f"4xx {fmt_pct(share4)} · 499 {fmt_pct(s499)}" + (f" · ● {fmt_int(mitigated)} mitigées" if mitigated else ""),
         "ratio": _json_ratio(x5), "ratio_label": f"{_x(x5)} vs {label}" if x5 is not None else "—"},
        {"id": "origins", "title": "Origines", "value": f"{fmt_int(w.get('ips', 0))} IP · {'≥ ' if w.get('nets_capped') else ''}{fmt_int(w.get('nets', 0))} réseau{'x' if w.get('nets', 0) > 1 else ''}",
         "level": "info", "click": {"cls": "bot-*"}, "alt_click": {"cls": "human-*"},
         "sub": f"{fmt_pct(bots)} bots · {w.get('vhosts_hit', 0)}/{w.get('vhosts_total', 0)} vhosts",
         "ratio": None, "ratio_label": "", "note": "bande passante : " + NOT_LOGGED},
    ]
