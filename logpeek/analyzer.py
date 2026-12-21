"""Agrégation, détection de pics et diff « pic vs avant ».

- Séries par pas de temps (1 min par défaut, élargi pour rester ≤ 720 barres) : total et
  classes 2xx/3xx/4xx/5xx, plus vhost × classe pour les filtres de la timeline.
- Pic : barre > ``factor`` × médiane (volume) ou rafale de 5xx ; barres voisines fusionnées.
- Diff : sur la fenêtre du pic, part et débit de chaque IP / URL / vhost / UA / code / nœud
  comparés à la période précédente (4 × la durée du pic, 30 min minimum, hors autres pics).
- Chaque constat porte ses commandes de vérification prêtes à copier (valeurs échappées).
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import statistics
import time
from collections import Counter

from . import __version__
from .parser import IP, METHOD, NODE, NO_VHOST, PATH, STATUS, TS, UA, VHOST

STEPS_MIN = (1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440)
MAX_BUCKETS = 720
TOP_K = 12  # entrées par barre et par dimension transmises à l'UI (sélection à la souris)
DIMS = ("ip", "req", "vhost", "ua", "status", "node")
CLASSES = ("2xx", "3xx", "4xx", "5xx", "autre")
MIN_SHARE = 0.10
MIN_DELTA = 0.10
DIM_LIMITS = {"ip": 3, "req": 3, "vhost": 2, "ua": 2, "status": 3, "node": 1}
DIM_KEYS = {"ip": "IP", "req": "URL", "vhost": "Vhost", "ua": "User-Agent", "status": "Code", "node": "Nœud"}
SENSITIVE = re.compile(r"wp-login|xmlrpc|/wp-admin|/\.env|/\.git|phpmyadmin|/admin|/login|/user/login|"
                       r"/administrator|/api/auth|/signin|/cgi-bin|\.php\b", re.I)
BOT = re.compile(r"bot|crawl|spider|slurp|python|curl|wget|go-http|java/|okhttp|libwww|scrapy|httpclient|"
                 r"zgrab|masscan|nmap|nikto|sqlmap|nuclei|headless|^-$", re.I)
MAX_FINDINGS = 7
LEVEL_ORDER = {"crit": 0, "warn": 1, "info": 2, "ok": 3}


def status_class(code: int) -> int:
    return code // 100 - 2 if 200 <= code < 600 else 4


def fmt_int(value: float) -> str:
    return f"{int(round(value)):,}".replace(",", "\u202f")


def fmt_pct(share: float) -> str:
    pct = share * 100
    if pct >= 10 or pct == 0:
        return f"{pct:.0f}\u00a0%"
    return f"{pct:.1f}\u00a0%".replace(".", ",")


def fmt_factor(value: float) -> str:
    return f"×{value:.0f}" if value >= 10 else f"×{value:.1f}".replace(".", ",")


def hhmm(ts: int, tz: int) -> str:
    return time.strftime("%H:%M", time.gmtime(ts + tz))


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


# --------------------------------------------------------------------------- commandes

def command_templates(fmt: str, logs: str) -> dict:
    """Modèles ``{v}`` (valeur déjà échappée) ; ``logs`` = motif validé (chemin sûr, glob)."""
    if fmt in ("combined", "vhost_combined", "custom"):
        s = 1 if fmt == "vhost_combined" else 0
        i, m, p, c = f"${1 + s}", f"${6 + s}", f"${7 + s}", f"${9 + s}"
        z = f"zcat -f {logs}"
        top = "sort | uniq -c | sort -rn | head"
        tpl = {
            "ip_count": ("Compter ses requêtes", f"{z} | awk -v ip={{v}} '{i}==ip' | wc -l"),
            "ip_urls": ("Voir les URLs visées", f"{z} | awk -v ip={{v}} '{i}==ip {{print {m}, {p}}}' | {top}"),
            "req_who": ("Voir qui appelle cette URL", f"{z} | awk -v u={{v}} 'index({p}, u)==1 {{print {i}}}' | {top}"),
            "status_where": ("Voir où tombe ce code",
                             f"{z} | awk -v c={{v}} '{c}==c {{print {'$1' if s else p}}}' | {top}"),
            "ua_who": ("Voir les IPs derrière cet UA", f"{z} | grep -F -- {{v}} | awk '{{print {i}}}' | {top}"),
            "minute": ("Compter les requêtes de la minute", f"zgrep -c -F -- {{v}} {logs}"),
        }
        if s:
            tpl["vhost_codes"] = ("Codes HTTP de ce vhost",
                                  f"{z} | awk -v h={{v}} '{{split($1, a, \":\")}} a[1]==h {{print {c}}}' | {top}")
    else:
        tpl = {
            "ip_count": ("Compter ses requêtes", f"zgrep -c -F -- {{v}} {logs}"),
            "req_who": ("Compter les appels à cette URL", f"zgrep -c -F -- {{v}} {logs}"),
            "status_where": ("Compter ce code", f"zgrep -c -E -- {{v}} {logs}"),
            "ua_who": ("Compter cet User-Agent", f"zgrep -c -F -- {{v}} {logs}"),
            "vhost_codes": ("Compter ce vhost", f"zgrep -c -F -- {{v}} {logs}"),
        }
    tpl["ip_deny"] = ("Bloquer dans Nginx (bloc server)", "deny {v};")
    tpl["ip_opn"] = ("Bloquer via un alias OPNsense", "pfctl -t logpeek_block -T add {v}")
    return {key: {"label": label, "cmd": cmd} for key, (label, cmd) in tpl.items()}


def _fill(tpl: dict, key: str, value: str) -> dict | None:
    entry = tpl.get(key)
    if entry is None:
        return None
    return {"label": entry["label"], "cmd": entry["cmd"].replace("{v}", shlex.quote(value))}


def commands_for(kind: str, value: str, tpl: dict, fmt: str) -> list[dict]:
    """Commandes de vérification d'un constat. Les IP invalides n'ont jamais de règle de blocage."""
    out = []
    json_fmt = fmt == "json"
    if kind == "ip":
        out = [_fill(tpl, "ip_count", f'"{value}"' if json_fmt else value), _fill(tpl, "ip_urls", value)]
        if is_ip(value):
            ip = str(ipaddress.ip_address(value))
            out += [{"label": tpl["ip_deny"]["label"], "cmd": tpl["ip_deny"]["cmd"].replace("{v}", ip)},
                    {"label": tpl["ip_opn"]["label"], "cmd": tpl["ip_opn"]["cmd"].replace("{v}", ip)}]
    elif kind == "req":
        path = value.split(" ", 1)[-1].removesuffix("?…")
        out = [_fill(tpl, "req_who", path)]
    elif kind in ("status", "conc"):
        code = value.split("/")[0]
        if code.isdigit():
            out = [_fill(tpl, "status_where", f'"status": ?{code}' if json_fmt else code)]
    elif kind == "ua":
        out = [_fill(tpl, "ua_who", value)]
    elif kind == "vhost" and value != NO_VHOST:
        out = [_fill(tpl, "vhost_codes", f'"{value}"' if json_fmt else value)]
    return [c for c in out if c]


# --------------------------------------------------------------------------- diff

def _tags(kind: str, value: str) -> list[str]:
    tags = []
    if kind == "req" and SENSITIVE.search(value):
        tags.append("sensible")
    if kind == "ua" and BOT.search(value):
        tags.append("bot")
    return tags


def diff(peak: dict, before: dict, peak_total: int, before_total: int, peak_min: float, before_min: float,
         *, side: str = "avant", nodes: int = 1, conc: Counter | None = None) -> list[dict]:
    """Constats courts : ce qui pèse nettement plus pendant la fenêtre que pendant la période de référence.

    ``peak`` / ``before`` : {dimension: Counter}. Retourne des dicts
    ``{kind, key, label, main, sub, level, tags, share, share_before, delta_rate}``.
    """
    findings: list[dict] = []
    if not peak_total:
        return findings
    for dim in DIMS:
        if dim == "node" and nodes < 2:
            continue
        kept = 0
        for label, count in peak.get(dim, Counter()).most_common(12):
            if dim == "status" and int(label) < 400:
                continue
            share = count / peak_total
            prev = before.get(dim, Counter()).get(label, 0) if before else 0
            share_b = prev / before_total if before_total else 0.0
            rate, rate_b = count / peak_min, (prev / before_min if before_min else 0.0)
            min_delta = 0.2 if dim == "node" else MIN_DELTA
            surge = dim == "vhost" and rate >= 3 * max(rate_b, 0.5) and share >= 0.2
            if share < MIN_SHARE or not (share - share_b >= min_delta or surge):
                continue
            tags = _tags(dim, str(label))
            level = "crit" if dim == "status" and int(label) >= 500 else "warn"
            if dim == "vhost":
                main, sub = f"+{fmt_int(rate - rate_b)} req/min", f"{fmt_pct(share)} du pic"
            else:
                main, sub = f"{fmt_pct(share)} du pic", f"{fmt_pct(share_b)} {side}"
            findings.append({"kind": dim, "key": DIM_KEYS[dim], "label": str(label), "main": main, "sub": sub,
                             "level": level, "tags": tags, "share": round(share, 4),
                             "share_before": round(share_b, 4), "delta_rate": round(rate - rate_b, 1)})
            kept += 1
            if kept >= DIM_LIMITS[dim]:
                break
    # 5xx concentrés sur un vhost
    if conc:
        total_5xx = sum(conc.values())
        by_vhost: Counter = Counter()
        codes: dict[str, Counter] = {}
        for (vhost, code), count in conc.items():
            by_vhost[vhost] += count
            codes.setdefault(vhost, Counter())[code] += count
        if total_5xx >= 10 and by_vhost:
            vhost, count = by_vhost.most_common(1)[0]
            share = count / total_5xx
            if share >= 0.6 and vhost != NO_VHOST:
                label = "/".join(str(c) for c, _ in codes[vhost].most_common(2))
                findings.append({"kind": "conc", "key": "5xx", "label": label,
                                 "main": f"{fmt_pct(share)} sur {vhost}", "sub": f"{fmt_int(count)} réponses",
                                 "level": "crit", "tags": [], "share": round(share, 4), "share_before": 0.0,
                                 "delta_rate": round(count / peak_min, 1), "vhost": vhost})
    findings.sort(key=lambda f: (LEVEL_ORDER[f["level"]], -f["share"]))
    return findings[:MAX_FINDINGS]


def classify(findings: list[dict], peak_cls: list[int], peak_total: int) -> tuple[list[str], str]:
    """Badges du pic et niveau global ; passe en critique l'IP et l'URL d'une attaque probable."""
    ips = [f for f in findings if f["kind"] == "ip" and f["share"] >= 0.3]
    hammered = [f for f in findings if f["kind"] == "req" and f["share"] >= 0.3
                and ("sensible" in f["tags"] or f["label"].startswith("POST "))]
    share_4xx = peak_cls[2] / peak_total if peak_total else 0
    share_5xx = peak_cls[3] / peak_total if peak_total else 0
    badges = []
    if ips and share_4xx >= 0.5:
        badges.append("Scan probable")
    elif ips and hammered:
        badges.append("Brute-force probable")
    if badges:
        for f in ips + hammered:
            f["level"] = "crit"
    elif any(f["kind"] == "ua" and "bot" in f["tags"] and f["share"] >= 0.3 for f in findings):
        badges.append("Bot")
    if share_5xx >= 0.15:
        badges.append("Erreurs 5xx")
    if not badges:
        badges.append("Pic de trafic")
    level = "crit" if any(f["level"] == "crit" for f in findings) or share_5xx >= 0.15 else "warn"
    return badges, level


# --------------------------------------------------------------------------- analyse

def _median(values: list[int]) -> float:
    return float(statistics.median(values)) if values else 0.0


def _pick_step(span_s: int) -> int:
    for minutes in STEPS_MIN:
        if span_s / (minutes * 60) < MAX_BUCKETS:
            return minutes * 60
    return STEPS_MIN[-1] * 60


def _sum(counters: list[Counter], idx) -> Counter:
    total: Counter = Counter()
    for i in idx:
        total.update(counters[i])
    return total


def detect_peaks(total: list[int], c5: list[int], step_min: float, factor: float) -> tuple[list[tuple[int, int]], float, float]:
    """Fenêtres [a, b] (indices inclus) ; retourne aussi la base (médiane) et le seuil par barre."""
    if len(total) < 10:
        return [], _median(total), 0.0
    base = max(_median(total), step_min)
    threshold = max(factor * base, base + 20 * step_min)
    base5 = _median(c5)
    flags = []
    for t, e in zip(total, c5):
        volume = t >= threshold
        burst = e >= max(factor * base5, 5 * step_min) and e >= 0.1 * t
        flags.append(volume or burst)
    windows: list[tuple[int, int]] = []
    i = 0
    while i < len(flags):
        if flags[i]:
            j = i
            while j + 1 < len(flags) and (flags[j + 1] or (j + 2 < len(flags) and flags[j + 2])):
                j += 1
            windows.append((i, j))
            i = j + 1
        else:
            i += 1
    return windows, base, threshold


def reference_window(a: int, b: int, n: int, flagged: set[int], step_s: int) -> tuple[list[int], str]:
    """Période précédente (4 × la durée, ≥ 30 min, hors pics) ; à défaut la période suivante."""
    length = b - a + 1
    want = max(4 * length, -(-1800 // step_s))
    before = [i for i in range(max(0, a - want), a) if i not in flagged]
    if before:
        return before, "avant"
    after = [i for i in range(b + 1, min(n, b + 1 + want)) if i not in flagged]
    return after, "après"


def analyze(records: list, *, sources: list[dict], window: dict, factor: float = 3.0, fmt: str = "combined",
            logs_hint: str = "/var/log/nginx/access.log*", tz: int | None = None) -> dict:
    """Rapport complet (dict sérialisable JSON)."""
    nodes = sorted({s["node"] for s in sources if not s.get("error")}) or sorted({s["node"] for s in sources})
    report = {"tool": "logpeek", "version": __version__,
              "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "format": fmt, "logs_hint": logs_hint, "factor": factor, "sources": sources,
              "nodes": nodes, "tz": tz or 0}
    tpl = command_templates(fmt, logs_hint)
    report["commands"] = tpl
    if not records:
        report.update({"empty": True, "window": {**window, "start": None, "end": None, "step": 60},
                       "verdict": {"level": "info", "badges": ["Aucune donnée"], "line": "Aucune ligne exploitable"},
                       "totals": {"requests": 0}, "peaks": [], "top": {}, "series": None})
        return report
    end = max(r[TS] for r in records)
    if window.get("since") is not None:
        start = window["since"]
    elif window.get("last") is not None:
        start = end - window["last"]
    else:
        start = min(r[TS] for r in records)
    if window.get("until") is not None:
        end = min(end, window["until"])
    records = [r for r in records if start <= r[TS] <= end]
    if not records:
        report.update({"empty": True, "window": {**window, "start": start, "end": end, "step": 60},
                       "verdict": {"level": "info", "badges": ["Aucune donnée"], "line": "Aucune ligne dans la fenêtre"},
                       "totals": {"requests": 0}, "peaks": [], "top": {}, "series": None})
        return report
    start = min(r[TS] for r in records)
    tz = report["tz"]
    step = _pick_step(end - start)
    step_min = step / 60
    t0 = (start + tz) // step * step - tz
    n = (end - t0) // step + 1

    total = [0] * n
    cls = [[0] * 5 for _ in range(n)]
    dims = {d: [Counter() for _ in range(n)] for d in DIMS}
    vcls: list[dict] = [dict() for _ in range(n)]
    conc = [Counter() for _ in range(n)]
    d_ip, d_req, d_vh, d_ua, d_st, d_node = (dims[d] for d in DIMS)
    for r in records:
        i = (r[TS] - t0) // step
        total[i] += 1
        code = r[STATUS]
        k = status_class(code)
        cls[i][k] += 1
        vhost = r[VHOST]
        d_ip[i][r[IP]] += 1
        d_req[i][f"{r[METHOD]} {r[PATH]}"] += 1
        d_vh[i][vhost] += 1
        d_ua[i][r[UA]] += 1
        d_st[i][code] += 1
        d_node[i][r[NODE]] += 1
        row = vcls[i].get(vhost)
        if row is None:
            row = vcls[i][vhost] = [0] * 5
        row[k] += 1
        if code >= 500:
            conc[i][(vhost, code)] += 1

    top = {d: _sum(dims[d], range(n)) for d in DIMS}
    c5 = [c[3] for c in cls]
    windows, base, threshold = detect_peaks(total, c5, step_min, factor)
    flagged = {i for a, b in windows for i in range(a, b + 1)}

    peaks = []
    for pid, (a, b) in enumerate(windows, 1):
        idx = range(a, b + 1)
        ref, side = reference_window(a, b, n, flagged, step)
        p_total, r_total = sum(total[i] for i in idx), sum(total[i] for i in ref)
        p_counters = {d: _sum(dims[d], idx) for d in DIMS}
        r_counters = {d: _sum(dims[d], ref) for d in DIMS}
        p_min, r_min = len(idx) * step_min, len(ref) * step_min
        findings = diff(p_counters, r_counters, p_total, r_total, p_min, r_min, side=side,
                        nodes=len(nodes), conc=_sum(conc, idx))
        p_cls = [sum(cls[i][k] for i in idx) for k in range(5)]
        badges, level = classify(findings, p_cls, p_total)
        findings.sort(key=lambda f: (LEVEL_ORDER[f["level"]], -f["share"]))
        peak_i = max(idx, key=lambda i: total[i])
        fmt_value = {"ip": "ip", "req": "req", "vhost": "vhost", "ua": "ua", "status": "status", "conc": "conc"}
        for f in findings:
            f["verify"] = commands_for(fmt_value.get(f["kind"], ""), f["label"], tpl, fmt)
        minute_ts = t0 + peak_i * step
        minute_key = time.strftime("[%d/%b/%Y:%H:%M", time.gmtime(minute_ts + tz))
        peaks.append({
            "id": pid, "a": a, "b": b, "start": t0 + a * step, "end": t0 + (b + 1) * step,
            "label": f"{hhmm(t0 + a * step, tz)}–{hhmm(t0 + (b + 1) * step, tz)}",
            "requests": p_total, "rpm": round(total[peak_i] / step_min, 1), "base_rpm": round(base / step_min, 1),
            "factor": round(total[peak_i] / base, 1) if base else None, "cls": p_cls,
            "ref": {"a": min(ref) if ref else None, "b": max(ref) if ref else None, "side": side,
                    "requests": r_total,
                    "label": f"{hhmm(t0 + min(ref) * step, tz)}–{hhmm(t0 + (max(ref) + 1) * step, tz)}" if ref else "—"},
            "badges": badges, "level": level, "findings": findings,
            "verify": [c for c in [_fill(tpl, "minute", minute_key)] if c and fmt != "json"],
        })

    # verdict
    requests = len(records)
    tot_cls = [sum(c[k] for c in cls) for k in range(5)]
    max_rpm = max(total) / step_min
    if peaks:
        worst = min(peaks, key=lambda p: (LEVEL_ORDER[p["level"]], -p["requests"]))
        facts = [f["label"] for f in worst["findings"] if f["kind"] in ("ip", "req")][:2]
        conc_f = next((f for f in worst["findings"] if f["kind"] == "conc"), None)
        if conc_f:
            facts.append(f"{conc_f['label']} sur {conc_f['vhost']}")
        factor_txt = fmt_factor(worst["factor"]) if worst["factor"] else ""
        line = " · ".join([f"Pic {factor_txt} à {worst['label']}".strip(), *facts[:3]])
        verdict = {"level": worst["level"], "badges": worst["badges"], "line": line, "peak": worst["id"]}
    else:
        verdict = {"level": "ok", "badges": ["Calme"],
                   "line": f"Aucun pic · max {fmt_int(max_rpm)} req/min · 5xx {fmt_pct(tot_cls[3] / requests)}",
                   "peak": None}

    # profils (fiches détaillées au clic)
    want_ips = {ip for ip, _ in top["ip"].most_common(15)}
    for p in peaks:
        want_ips.update(f["label"] for f in p["findings"] if f["kind"] == "ip")
        want_ips.update(ip for ip, _ in _sum(dims["ip"], range(p["a"], p["b"] + 1)).most_common(10))
    want_vh = {v for v, _ in top["vhost"].most_common(30)}
    report["profiles"] = _profiles(records, want_ips, want_vh, requests)

    # séries compactes pour l'UI
    vh_labels = [v for v, _ in top["vhost"].most_common(20)]
    vh_index = {v: j for j, v in enumerate(vh_labels)}
    vrows = []
    for i in range(n):
        row = []
        for vhost, counts in vcls[i].items():
            j = vh_index.get(vhost)
            if j is not None:
                row.append([j, *counts])
        vrows.append(row)
    ui_dims = {}
    dims["conc"] = [Counter({f"{v}|{c}": k for (v, c), k in cnt.items()}) for cnt in conc]
    for d in (*DIMS, "conc"):
        labels: dict = {}
        buckets = []
        for i in range(n):
            flat = []
            for label, count in dims[d][i].most_common(TOP_K):
                j = labels.setdefault(str(label), len(labels))
                flat += [j, count]
            buckets.append(flat)
        ui_dims[d] = {"l": list(labels), "b": buckets}

    report.update({
        "empty": False,
        "window": {**window, "start": start, "end": end, "step": step},
        "totals": {"requests": requests, "ips": len(top["ip"]), "vhosts": len(top["vhost"]),
                   "classes": dict(zip(CLASSES, tot_cls)), "rate_5xx": round(tot_cls[3] / requests, 4),
                   "max_rpm": round(max_rpm, 1), "median_rpm": round(base / step_min, 1)},
        "verdict": verdict, "peaks": peaks,
        "top": {d: [[str(k), v] for k, v in top[d].most_common(25)] for d in DIMS},
        "series": {"t0": t0, "step": step, "n": n, "total": total, "cls": cls,
                   "threshold": threshold, "base": base, "flag": [1 if i in flagged else 0 for i in range(n)],
                   "vhosts": vh_labels, "vcls": vrows},
        "dims": ui_dims,
    })
    for d in report["top"]["status"]:
        d[0] = str(d[0])
    return report


def _profiles(records: list, ips: set, vhosts: set, requests: int) -> dict:
    ip_p: dict = {}
    vh_p: dict = {}
    for r in records:
        ip = r[IP]
        if ip in ips:
            p = ip_p.get(ip)
            if p is None:
                p = ip_p[ip] = {"total": 0, "first": r[TS], "last": r[TS], "req": Counter(), "status": Counter(),
                                "ua": Counter(), "vhost": Counter(), "node": Counter()}
            p["total"] += 1
            p["first"] = min(p["first"], r[TS])
            p["last"] = max(p["last"], r[TS])
            p["req"][f"{r[METHOD]} {r[PATH]}"] += 1
            p["status"][str(r[STATUS])] += 1
            p["ua"][r[UA]] += 1
            p["vhost"][r[VHOST]] += 1
            p["node"][r[NODE]] += 1
        vhost = r[VHOST]
        if vhost in vhosts:
            v = vh_p.get(vhost)
            if v is None:
                v = vh_p[vhost] = {"total": 0, "status": Counter(), "ip": Counter(), "req": Counter(),
                                   "node": Counter()}
            v["total"] += 1
            v["status"][str(r[STATUS])] += 1
            v["ip"][ip] += 1
            v["req"][f"{r[METHOD]} {r[PATH]}"] += 1
            v["node"][r[NODE]] += 1

    def pack(profile: dict, limits: dict) -> dict:
        out = {k: v for k, v in profile.items() if not isinstance(v, Counter)}
        out["share"] = round(profile["total"] / requests, 4) if requests else 0
        for key, limit in limits.items():
            out[key] = [[k, c] for k, c in profile[key].most_common(limit)]
        return out

    return {"ip": {k: pack(v, {"req": 6, "status": 6, "ua": 3, "vhost": 4, "node": 4}) for k, v in ip_p.items()},
            "vhost": {k: pack(v, {"status": 8, "ip": 6, "req": 6, "node": 4}) for k, v in vh_p.items()}}
