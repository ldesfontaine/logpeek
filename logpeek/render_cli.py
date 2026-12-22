"""Sortie terminal concise (``--cli``) et JSON (``--json``, sans les séries par barre de l'UI)."""

from __future__ import annotations

import json
import os
import time

from .analyzer import fmt_factor, fmt_int, fmt_pct, fmt_rpm
from .latency import fmt_ms
from .thresholds import LEAK_CODES

# Palette perso en couleurs 24 bits (aucun vert) ; désactivée hors TTY ou avec NO_COLOR.
_RGB = {"ok": (185, 153, 199), "warn": (217, 101, 66), "crit": (242, 85, 90), "info": (170, 161, 174),
        "muted": (170, 161, 174), "text": (245, 241, 244)}
_ICON = {"ok": "●", "warn": "▲", "crit": "✕", "info": "◆"}
_NO_FIELD = {("status", "0"): "sans code", ("ip", "—"): "IP non lue", ("vhost", "—"): "sans vhost"}
_BARS = " ▁▂▃▄▅▆▇█"


def _paint(text: str, level: str, color: bool, bold: bool = False) -> str:
    if not color:
        return text
    r, g, b = _RGB[level]
    return f"\033[{'1;' if bold else ''}38;2;{r};{g};{b}m{text}\033[0m"


def _cut(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def sparkline(values: list[int], width: int = 64) -> str:
    if not values:
        return ""
    chunk = max(1, -(-len(values) // width))
    sums = [sum(values[i:i + chunk]) for i in range(0, len(values), chunk)]
    top = max(sums) or 1
    return "".join(_BARS[min(8, round(v / top * 8))] for v in sums)


def use_color(stream) -> bool:
    return hasattr(stream, "isatty") and stream.isatty() and "NO_COLOR" not in os.environ


def render(report: dict, color: bool = False) -> str:
    """Texte terminal. Les valeurs issues des logs sont déjà purgées des caractères de contrôle."""
    p = lambda text, level="text", bold=False: _paint(text, level, color, bold)  # noqa: E731
    out = []
    tz = report.get("tz", 0)
    nodes = report.get("nodes", [])
    totals = report.get("totals", {})
    head = [f"{len(nodes)} nœud{'s' if len(nodes) > 1 else ''}"]
    if not report.get("empty"):
        head += [f"{totals['vhosts']} vhosts", f"{fmt_int(totals['requests'])} req", f"{fmt_int(totals['ips'])} IPs",
                 f"5xx {fmt_pct(totals['classes']['5xx'] / totals['requests'])} ({fmt_int(totals['classes']['5xx'])})"]
    out.append(p("logpeek", "ok", True) + "  " + p(" · ".join(head), "muted"))
    for src in report.get("sources", []):
        if src.get("error"):
            out.append(p(f"  ✕ {src['node']} : {src['error']}", "crit"))
    verdict = report["verdict"]
    out.append(p(f"{_ICON[verdict['level']]} {' + '.join(verdict['badges'])}", verdict["level"], True)
               + "  " + verdict["line"])
    info = report.get("reading")
    if info and info["formats"]:
        skipped = f"{fmt_int(info['skipped'])} ligne{'s' if info['skipped'] > 1 else ''} ignorée{'s' if info['skipped'] > 1 else ''}"
        why = f" ({', '.join(f'{r} ×{fmt_int(n)}' for r, n in info['reasons'][:3])})" if info["reasons"] else ""
        out.append(p(("▲ détection approximative" if info["approx"] else "format " + " + ".join(info["formats"]))
                     + f" · {skipped}{why}", "warn" if info["approx"] else "muted"))
    if report.get("unread"):
        out.append(p("Formats essayés : " + report["unread"]["tried"], "muted"))
        out.append(p("Première ligne refusée : ", "muted") + report["unread"]["line"])
    if report.get("empty"):
        return "\n".join(out) + "\n"
    series = report["series"]
    w = report["window"]
    span = time.strftime("%d/%m %H:%M", time.gmtime(w["start"] + tz)) + " → " + \
        time.strftime("%d/%m %H:%M", time.gmtime(w["end"] + tz))
    out.append("")
    out.append(p(sparkline(series["total"]), "ok") + "  " + p(span, "muted"))
    out.append(p(f"médiane {fmt_rpm(totals['median_rpm'])} req/min · max {fmt_rpm(totals['max_rpm'])} req/min", "muted"))
    lat, seen = report.get("latency"), report.get("probes")
    if lat:
        out.append(p(f"latence médiane {fmt_ms(lat['p50'])} · p95 {fmt_ms(lat['p95'])} · p99 {fmt_ms(lat['p99'])}"
                     + (f" · backend p95 {fmt_ms(lat['up95'])}" if lat["up95"] is not None else ""), "muted"))
    if seen:
        leak = next((row for row in seen["paths"] if row[2] and row[3]), None)
        level = "crit" if leak else "warn"
        out.append(p(f"{_ICON[level]} {fmt_int(seen['n'])} sonde{'s' if seen['n'] > 1 else ''}", level, True)
                   + (f" de {fmt_int(seen['ips'])} IP" if seen["ips"] else "") + " · "
                   + (p(f"200 sur {_cut(leak[0], 44)} ({fmt_int(leak[2])}×), à vérifier", "crit") + " · " if leak
                      else "")
                   + p(" · ".join(f"{_cut(row[0], 32)} ×{fmt_int(row[1])}" for row in seen["paths"][:4]), "muted"))
    if report.get("doubts"):
        (path, n), more = report["doubts"][0], len(report["doubts"]) - 1
        out.append(p("▲ nom ambigu servi", "warn", True) + f"  {' ou '.join(map(str, LEAK_CODES))} sur {_cut(path, 44)} ({fmt_int(n)}×)"
                   + (f" et {fmt_int(more)} autre{'s' if more > 1 else ''} chemin{'s' if more > 1 else ''}" if more else "") + ", à vérifier")
    for peak in report["peaks"]:
        factor = fmt_factor(peak["factor"]) if peak.get("factor") else ""
        day = time.strftime("%d/%m", time.gmtime(peak["start"] + tz))
        out.append("")
        out.append(p(f"Pic {peak['id']}  {day} {peak['label']}  {factor}  ", peak["level"], True)
                   + p(f"{fmt_int(peak['requests'])} req, {fmt_rpm(peak['rpm'])} req/min (base {fmt_rpm(peak['base_rpm'])}) · "
                       f"{' + '.join(peak['badges'])} · vs {peak['ref']['label']}", "muted"))
        for f in peak["findings"]:
            key, label = p(f"{f['key']:<10}", f["level"]), _cut(f["label"], 44)
            out.append(f"  {key} {label:<45} {f['main']:<27} {p(f['sub'] + (' · sonde' if 'sonde' in f['tags'] else ''), 'muted')}")
    out.append("")
    for dim, title in (("ip", "Top IPs"), ("req", "Top URLs"), ("vhost", "Top vhosts"), ("status", "Codes")):
        rows = report["top"].get(dim, [])[:5]
        if rows:
            out.append(p(title, "ok", True))
            for label, count in rows:
                label = _NO_FIELD.get((dim, str(label)), label)
                out.append(f"  {fmt_int(count):>9}  {p(format(fmt_pct(count / totals['requests']), '<8'), 'muted')}  {_cut(str(label), 70)}")
    return "\n".join(out) + "\n"


def render_json(report: dict) -> str:
    slim = {k: v for k, v in report.items() if k not in ("dims", "unread")}
    if slim.get("series"):
        slim["series"] = {k: v for k, v in slim["series"].items() if k != "vcls"}
    return json.dumps(slim, ensure_ascii=False, indent=2) + "\n"
