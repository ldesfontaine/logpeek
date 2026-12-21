"""Rendu HTML autonome : UI locale « zéro friction » et rapport exporté (même moteur JS, aucune ressource externe).

Écran « 2 secondes » (1366×768, sans scroll) : verdict ``CAUSE → EFFETS`` + barre sticky de filtres en chips
``+`` / ``−`` + 4 KPI (valeur · % du global · ×baseline) + timeline à silhouette fantôme (total en fond, trafic
filtré devant) + 5 facettes cliquables (Vhosts, Bots & UA, Codes, Pages, IP / réseaux) + barre d'action unique.

Parcours « 3 clics » : clic = inclure ``+`` ; bouton ``−`` ou ``Alt+clic`` = exclure ; touche ``c`` = copier la
mitigation adaptée au filtre actif. Clavier AZERTY sans Vim (Item 32) : ``/`` recherche, ``Esc`` par couches,
flèches, ``1``–``9`` via ``event.code``, ``Mod+K`` aide et actions ; aucune touche ``hjkl`` de navigation.

Sources de données : en UI locale, ``GET /api/query`` (``FacetStore`` SQLite) ; en attendant la base, ou en export,
un cube figé ``[barre, vhost, classe, famille, classe HTTP, n]`` filtré côté navigateur.

Sécurité (les logs sont des données hostiles : User-Agent et URL contrôlés par n'importe qui) :
- côté Python, toute valeur passe par ``_e`` (``html.escape``, guillemets compris) ;
- les données sont embarquées en JSON inerte (``<``, ``>``, ``&``, U+2028/9 échappés) ;
- côté JS, construction DOM uniquement (``textContent`` / ``createElement``), jamais ``innerHTML`` ;
- CSP ``default-src 'none'`` + style et script à nonce, aucun ``style=`` inline ; ``connect-src`` limité à
  l'UI locale (``'none'`` en export) ;
- en export : aucun chemin local, aucun utilisateur SSH, aucune ligne brute, aucune requête vers l'extérieur.
"""

from __future__ import annotations

import base64
import copy
import html
import ipaddress
import json
import re
import time

from .classify import CLASSES, NON_HUMAN, UNVERIFIED

PALETTE = {"ink": "#18131f", "ink-raised": "#201927", "ink-high": "#2a2132", "mauve": "#69407b",
           "mauve-light": "#b999c7", "orange": "#d96542", "orange-hover": "#ed7752", "crit": "#f2555a",
           "text": "#f5f1f4", "text-soft": "#ded6e0", "muted": "#aaa1ae"}
GLYPHS = {"ok": "●", "info": "◆", "warn": "▲", "crit": "✕"}


# Logo (``assets/logo.png``) redessiné sur une grille de 24 px : net à toute densité, sans image externe
LOGO_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24" class="logo" aria-hidden="true">'
            '<rect x=".5" y=".5" width="23" height="23" rx="6.5" fill="#2a2132" stroke="#69407b"/>'
            '<rect x="4" y="4" width="7" height="3" rx=".7" fill="#b999c7"/>'
            '<rect x="4" y="8" width="10" height="3" rx=".7" fill="#69407b"/>'
            '<rect x="4" y="12" width="16" height="3" rx=".7" fill="#ed7752"/>'
            '<rect x="4" y="16" width="7" height="3" rx=".7" fill="#b999c7"/></svg>')
FAVICON = ('<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,'
           + base64.b64encode(LOGO_SVG.encode()).decode() + '">')
BRAND = f'<span class="brand">{LOGO_SVG}logpeek</span>'


def _e(value: object) -> str:
    return html.escape("—" if value is None else str(value), quote=True)


def csp(nonce: str, *, forms: bool = False, connect: bool = False) -> str:
    """CSP stricte ; ``forms`` / ``connect`` n'autorisent formulaires et ``fetch`` que vers l'UI locale."""
    return (f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; img-src data:; "
            f"connect-src {chr(39) + 'self' + chr(39) if connect else chr(39) + 'none' + chr(39)}; "
            "base-uri 'none'; form-action " + ("'self'" if forms else "'none'"))


def json_for_html(data: object) -> str:
    """JSON sûr dans un ``<script type="application/json">`` (impossible d'en sortir)."""
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    for raw, esc in (("&", "\\u0026"), ("<", "\\u003c"), (">", "\\u003e"), ("\u2028", "\\u2028"),
                     ("\u2029", "\\u2029")):
        text = text.replace(raw, esc)
    return text


def redact_for_export(report: dict) -> dict:
    """Copie partageable : pas de chemin local, pas d'utilisateur SSH, pas de message système."""
    out = copy.deepcopy(report)
    for src in out.get("sources", []):
        if src.get("error") and src.get("kind") != "ssh":
            src["error"] = "source illisible"
        if src.get("kind") != "ssh":
            src["spec"] = str(src.get("spec") or "").rstrip("/").rsplit("/", 1)[-1] or "fichier"
        src.pop("path", None)
        src.pop("user", None)
    return out


def _mask(value: str) -> str:
    try:
        obj = ipaddress.ip_address(value)
    except ValueError:
        return value
    return str(ipaddress.ip_network(f"{obj}/{24 if obj.version == 4 else 48}", strict=False))


def mask_report_ips(report: dict) -> dict:
    """``--export-mask-ip`` : IP du rapport tronquées en /24 et /48 (tops, constats, séries, profils)."""
    out = copy.deepcopy(report)
    top = out.get("top") or {}
    if "ip" in top:
        merged: dict = {}
        for ip, n in top["ip"]:
            merged[_mask(ip)] = merged.get(_mask(ip), 0) + n
        top["ip"] = sorted(([k, v] for k, v in merged.items()), key=lambda kv: -kv[1])
    for peak in out.get("peaks", []):
        for f in peak.get("findings", []):
            if f.get("kind") == "ip":
                f["label"] = _mask(f["label"])
                f["verify"] = []
    dims = out.get("dims") or {}
    if "ip" in dims:
        dims["ip"]["l"] = [_mask(x) for x in dims["ip"]["l"]]
    if out.get("profiles"):
        out["profiles"]["ip"] = {}
        for prof in (out["profiles"].get("vhost") or {}).values():
            prof["ip"] = _mask_deep(prof.get("ip") or [])
    verdict = out.get("verdict") or {}
    if verdict.get("line"):
        verdict["line"] = " · ".join(_mask(part) for part in verdict["line"].split(" · "))
    return out


_IP_LIKE = re.compile(r"(?<![\w.:])(?:(?:\d{1,3}\.){3}\d{1,3}(?![\w./])|"
                      r"(?=[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:)[0-9A-Fa-f:.]{3,45}(?![\w:/]))")


def _mask_deep(value):
    """Tronque toute IP d'une structure JSON, où qu'elle soit dans le texte."""
    if isinstance(value, str):
        return _IP_LIKE.sub(lambda m: _mask(m.group(0)), value)
    if isinstance(value, list):
        return [_mask_deep(v) for v in value]
    if isinstance(value, dict):
        return {k: _mask_deep(v) for k, v in value.items()}
    return value


def mask_view(view: dict) -> dict:
    """Vue exportée avec ``--export-mask-ip`` : IP tronquées partout, actions qui citent une IP retirées (une règle
    sur une IP tronquée viserait des innocents)."""
    out = copy.deepcopy(view)
    ip = (out.get("facets") or {}).get("ip")
    if ip:
        merged: dict = {}
        for row in ip["rows"]:
            key = _mask(row["v"])
            cur = merged.setdefault(key, {**row, "v": key, "n": 0, "b": None, "share": 0})
            cur["n"] += row["n"]
            cur["share"] = round(cur["share"] + (row.get("share") or 0), 4)
        ip["rows"] = sorted(merged.values(), key=lambda r: -r["n"])
    out["actions"] = [a for a in out.get("actions", []) if "ip" not in a.get("id", "") and _mask_deep(a) == a]
    for key in ("verdict", "sensitive"):
        out[key] = _mask_deep(out.get(key))
    return out


# --------------------------------------------------------------------------- partie statique

def _tz_label(tz: int) -> str:
    sign = "+" if tz >= 0 else "-"
    return f"UTC{sign}{abs(tz) // 3600:02d}:{abs(tz) % 3600 // 60:02d}"


def _window_label(report: dict) -> str:
    w = report.get("window") or {}
    if w.get("last"):
        hours = w["last"] / 3600
        return f"{hours:g} h" if hours < 48 else f"{hours / 24:g} j"
    if w.get("since"):
        return "depuis " + time.strftime("%d/%m %H:%M", time.gmtime(w["since"] + report.get("tz", 0)))
    return "tout"


FORMAT_LABEL = {"combined": "format combined", "vhost_combined": "format vhost_combined", "json": "format JSON"}


def _context_line(report: dict) -> str:
    """Contexte en mots simples (« 3 serveurs · 8 sites · 24 h · 13 827 requêtes ») ; le jargon reste au survol."""
    nodes = report.get("nodes", [])
    totals = report.get("totals", {})
    parts = []
    if not report.get("demo"):
        parts.append(f"{len(nodes)} serveur{'s' if len(nodes) > 1 else ''}")
    if totals.get("vhosts"):
        parts.append(f"{totals['vhosts']} site{'s' if totals['vhosts'] > 1 else ''}")
    window = _window_label(report)
    parts.append("toute la période" if window == "tout" else window)
    if totals.get("requests"):
        parts.append(f"{totals['requests']:,} requêtes".replace(",", "\u202f"))
    return " · ".join(parts)


def _header(report: dict, toolbar: dict | None) -> str:
    nodes = report.get("nodes", [])
    fmt = FORMAT_LABEL.get(report.get("format"), str(report.get("format") or ""))
    chips = []
    if report.get("demo"):
        chips.append('<span class="chip chip-demo" title="Jeu synthétique généré sur ce poste : aucun log réel, '
                     'adresses et domaines de documentation">DÉMO · données fictives</span>')
    chips.append(f'<span class="ctx" title="{_e(", ".join(nodes) + " · " + fmt)}">{_e(_context_line(report))}</span>')
    for src in report.get("sources", []):
        if src.get("error"):
            chips.append(f'<span class="chip chip-crit" title="{_e(src["error"])}">✕ {_e(src["node"])} illisible</span>')
    tools = ""
    postmortem = ('<button type="button" class="btn ghost" id="pm-btn" title="Résumé Markdown de la vue affichée, prêt à '
                  'coller dans un ticket (Ctrl+⇧M)">Copier le post-mortem</button>' if report.get("series") else "")
    if toolbar:
        if toolbar.get("home"):
            tools += ('<a class="btn ghost" href="/accueil" title="Démo, fichier ou serveur SSH">'
                      + ("Quitter la démo" if report.get("demo") else "← Accueil") + '</a>')
        if toolbar.get("reload", True):
            tools += (f'<form method="post" action="/refresh" class="tools" id="refresh-form"><input type="hidden" '
                      f'name="csrf" value="{_e(toolbar["csrf"])}"><button type="submit" class="btn ghost">↻ Relire '
                      f'<kbd>r</kbd></button></form>')
        tools += postmortem
        tools += ('<form method="get" action="/export" class="tools" id="export-form">'
                  '<button type="submit" class="btn ghost" title="Rapport HTML autonome, sans chemin local">Exporter'
                  '</button></form>')
    return (f'<header class="top">{BRAND}{"".join(chips)}'
            f'<span class="grow"></span>{tools or postmortem}</header>')


def _verdict(report: dict) -> str:
    v = report["verdict"]
    level = v.get("level", "info")
    glyph = GLYPHS.get(level, "◆")
    badges = "".join(f'<span class="badge b-{_e(level)}">{_e(b)}</span>' for b in v.get("badges", []))
    return (f'<section class="verdict" id="verdict" aria-live="polite"><div class="vrow">'
            f'<span class="glyph g-{_e(level)}">{glyph}</span>{badges}<span class="vline">{_e(v["line"])}</span>'
            f'</div></section>')


def render(report: dict, *, nonce: str, export: bool = False, toolbar: dict | None = None, cube: dict | None = None,
           view: dict | None = None, mask_ip: bool = False) -> str:
    """Page complète. ``export=True`` : fichier autonome expurgé (cube figé, sans formulaire ni requête)."""
    if export:
        report, toolbar = redact_for_export(report), None
        if mask_ip:
            report = mask_report_ips(report)
    if cube is None:
        from .facets import cube_from_report
        cube = cube_from_report(report)
    if view is not None and export and mask_ip:
        view = mask_view(view)
    mode = "export" if export else ("live" if toolbar and toolbar.get("live") else "static")
    data = dict(report)
    data["_ui"] = {"mode": mode, "cube": cube, "view": view, "unverified": UNVERIFIED, "classes": list(CLASSES),
                   "bots": list(NON_HUMAN), "mask_ip": bool(mask_ip or (toolbar or {}).get("mask_ip")),
                   "whois": bool(toolbar)}
    title = f"logpeek · {' + '.join(report['verdict'].get('badges', []))}"
    body = _header(report, toolbar) + '<div id="banner" class="banner" role="status"></div>' + _verdict(report)
    if export:
        body += ('<div class="banner b-info-static">◆ Export figé : filtres vhost / classe / famille / codes recalculés '
                 'sur le cube ; filtres IP/URI : instantané de la vue exportée. Aucune ligne brute.</div>')
    if report.get("series"):
        body += """
<div class="fbar" id="bar">
  <div class="search"><input id="q" type="search" placeholder="Filtrer… (/)" autocomplete="off" spellcheck="false"
    aria-label="Filtrer : vhost, bot, code, page, IP"><div id="sugg" class="sugg" role="listbox" hidden></div></div>
  <div id="chips" class="chips" aria-label="Filtres actifs"></div>
  <button type="button" class="btn ghost" id="clear">Effacer <kbd>⇧Esc</kbd></button>
</div>
<section class="kpis" id="kpis" aria-live="polite"></section>
<section class="card tl" aria-label="Timeline">
  <div class="tl-head"><h2>Timeline</h2><div id="peaks" class="peaks"></div>
    <div class="readout" id="readout">clic sur un pic ou glisser : choisir une période</div>
    <div class="legend" id="legend"></div></div>
  <div id="tl"><svg id="tl-svg" role="img" aria-label="Timeline : silhouette fantôme = total, devant = trafic filtré"
    tabindex="0"></svg></div>
</section>
<div class="grid" id="facets"></div>
<div class="actionbar" id="actionbar"></div>
<div class="panel" id="panel" hidden></div>
<div class="whois" id="whois" role="status" aria-live="polite" hidden></div>
<div class="palette" id="palette" role="dialog" aria-label="Actions et aide" hidden></div>
<div class="toast" id="toast" role="status" aria-live="polite"></div>"""
    tz, factor = _tz_label(report.get("tz", 0)), format(report.get("factor") or 0, "g")
    body += (f'<footer>logpeek {_e(report.get("version"))} · lecture seule · heure des logs {tz}'
             f' · seuil pic ×{factor} médiane · <kbd id="modk">Ctrl+K</kbd> actions et aide</footer>')
    meta_csp = csp(nonce, forms=bool(toolbar), connect=bool(toolbar))
    referrer = "same-origin" if toolbar else "no-referrer"
    return f"""<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{_e(meta_csp)}">
<meta name="referrer" content="{referrer}">
<meta name="color-scheme" content="dark">
{FAVICON}
<title>{_e(title)}</title>
<style nonce="{_e(nonce)}">{_CSS}</style>
</head>
<body>
<div class="wrap">
{body}
</div>
<script type="application/json" id="lp-data">{json_for_html(data)}</script>
<script nonce="{_e(nonce)}">{_JS}</script>
</body>
</html>
"""


_CSS = """
:root{--ink:#18131f;--ink-raised:#201927;--ink-high:#2a2132;--mauve:#69407b;--mauve-light:#b999c7;
--orange:#d96542;--orange-hover:#ed7752;--crit:#f2555a;--text:#f5f1f4;--text-soft:#ded6e0;--muted:#aaa1ae;
--line:rgb(185 153 199 / 0.16);--line-strong:rgb(185 153 199 / 0.34);--ghost:rgb(185 153 199 / 0.14);--radius:14px;
--font-display:"Bricolage Grotesque Variable",ui-sans-serif,system-ui,sans-serif;
--font-sans:"DM Sans Variable",ui-sans-serif,system-ui,sans-serif;--font-mono:"JetBrains Mono",ui-monospace,monospace;
--ease:cubic-bezier(0.2,0.7,0.2,1);color-scheme:dark}
*{box-sizing:border-box}
html{overflow-anchor:none;scroll-behavior:auto}
body{margin:0;background:var(--ink);color:var(--text);font:14px/1.45 var(--font-sans)}
a{color:inherit}
.wrap{max-width:1360px;margin:0 auto;padding:8px 18px 64px}
.grow{flex:1}
kbd{font:600 10.5px var(--font-mono);color:var(--text-soft);background:var(--ink);border:1px solid var(--line-strong);
border-radius:4px;padding:0 4px;margin-left:4px}
.top{display:flex;align-items:center;gap:10px;flex-wrap:wrap;min-height:34px}
.ctx{color:var(--muted);font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.chip-demo{border-color:var(--orange);color:var(--orange-hover);background:transparent;font-weight:700;letter-spacing:.04em;font-size:11px}
.brand{display:inline-flex;align-items:center;gap:8px;font:800 20px/1 var(--font-display);letter-spacing:-.02em;margin-right:2px}
.logo{flex:none;display:block}
.chip{display:inline-flex;align-items:center;gap:4px;padding:1px 8px;border:1px solid var(--line-strong);
border-radius:999px;color:var(--text-soft);font-size:12px;background:var(--ink-raised);white-space:nowrap}
.chip-crit{border-color:var(--crit);color:var(--crit)}
.tools{display:flex;gap:6px;margin:0}
.btn{display:inline-flex;align-items:center;gap:2px;font:600 12.5px var(--font-sans);color:var(--text);
background:var(--ink-high);border:1px solid var(--line-strong);border-radius:8px;padding:4px 10px;cursor:pointer;
white-space:nowrap;text-decoration:none;transition:border-color .15s var(--ease),background .15s var(--ease)}
.btn:hover{border-color:var(--mauve-light)}
.btn:focus-visible{outline:2px solid var(--mauve-light);outline-offset:2px}
.btn.ghost{background:transparent}
.btn.primary{background:var(--orange);border-color:var(--orange);color:var(--ink)}
.btn.primary:hover{background:var(--orange-hover);border-color:var(--orange-hover)}
.btn.primary kbd{background:rgb(24 19 31 / 0.18);color:var(--ink);border-color:rgb(24 19 31 / 0.35)}
.banner{font-size:12.5px;color:var(--text-soft);margin-top:6px}
.banner:empty{display:none}
.b-info-static{border:1px solid var(--line);border-radius:8px;padding:3px 8px}
.badge{display:inline-block;padding:1px 7px;border-radius:6px;font-size:11.5px;font-weight:700;white-space:nowrap}
.b-ok{background:var(--mauve);color:var(--text)}
.b-info{background:var(--ink-high);color:var(--text-soft)}
.b-warn{background:var(--orange);color:var(--ink)}
.b-crit{background:var(--crit);color:var(--ink)}
.verdict{margin:8px 0 4px;padding:8px 14px;background:var(--ink-raised);border:1px solid var(--line);
border-left:3px solid var(--line-strong);border-radius:var(--radius)}
.verdict.l-crit{border-left-color:var(--crit)}
.verdict.l-warn{border-left-color:var(--orange)}
.verdict.l-ok{border-left-color:var(--mauve-light)}
.vrow{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.glyph{font:700 17px/1 var(--font-sans);width:18px;text-align:center}
.vtag{font:700 10.5px var(--font-sans);letter-spacing:.09em;text-transform:uppercase;color:var(--muted);
border:1px solid var(--line-strong);border-radius:5px;padding:1px 5px}
.varrow{color:var(--muted);font:600 16px var(--font-display)}
.g-ok{color:var(--mauve-light)}
.g-info{color:var(--text-soft)}
.g-warn{color:var(--orange)}
.g-crit{color:var(--crit)}
.vline{font:650 17px/1.3 var(--font-display);min-width:0}
.vsub{display:flex;gap:6px 14px;align-items:center;flex-wrap:wrap;color:var(--text-soft);font-size:12.5px;margin:4px 0 0 26px}
.truth{color:var(--muted)}
.probe{font:inherit;font-weight:600;color:var(--orange-hover);background:transparent;border:1px solid var(--line-strong);border-radius:999px;
padding:0 9px;margin:-1px 0;white-space:nowrap}
button.probe{cursor:pointer}
button.probe:hover{border-color:var(--orange)}
button.probe:focus-visible{outline:2px solid var(--mauve-light);outline-offset:2px}
.probe[aria-pressed=true]{background:var(--ink-high);border-color:var(--orange);color:var(--text)}
.probe.leak{border-color:var(--crit);color:var(--crit)}
.fbar{position:sticky;top:0;z-index:5;display:flex;gap:8px;align-items:center;flex-wrap:wrap;background:var(--ink);
padding:6px 0;border-bottom:1px solid var(--line)}
.search{position:relative;flex:0 1 230px;min-width:160px}
.search input{width:100%;font:13px var(--font-sans);color:var(--text);background:var(--ink-raised);
border:1px solid var(--line-strong);border-radius:8px;padding:5px 9px}
.search input:focus{outline:2px solid var(--mauve-light);outline-offset:1px}
.sugg{position:absolute;left:0;top:calc(100% + 4px);z-index:20;width:min(460px,90vw);background:var(--ink-raised);
border:1px solid var(--line-strong);border-radius:10px;padding:4px;max-height:300px;overflow:auto}
.sugg button{all:unset;display:flex;gap:8px;width:100%;box-sizing:border-box;padding:4px 8px;border-radius:6px;cursor:pointer;
font-size:12.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.sugg button[aria-selected=true],.sugg button:hover{background:var(--ink-high)}
.sugg .d{color:var(--muted);min-width:62px}
.chips{display:flex;gap:6px;flex-wrap:wrap;flex:1;min-width:0}
.fchip{display:inline-flex;align-items:center;border-radius:999px;font-size:12px;max-width:420px;overflow:hidden;
border:1px solid var(--mauve-light);background:var(--mauve);color:var(--text)}
.fchip.neg{background:var(--ink-high);border:1px dashed var(--orange)}
.fchip.time{background:var(--ink-high);border-color:var(--line-strong)}
.fchip button{all:unset;cursor:pointer;padding:1px 7px}
.fchip .pre{font-weight:700;border-right:1px solid var(--line-strong)}
.fchip .lab{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;padding:1px 4px 1px 6px}
.fchip .x{color:var(--text-soft)}
.fchip button:focus-visible,.fchip:focus-within{outline:2px solid var(--text);outline-offset:1px}
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin-top:8px}
.kpis.k5{grid-template-columns:repeat(5,minmax(0,1fr))}
@media (max-width:760px){.kpis,.kpis.k5{grid-template-columns:repeat(2,minmax(0,1fr))}}
.kpi{background:var(--ink-raised);border:1px solid var(--line);border-radius:var(--radius);padding:7px 14px;min-width:0}
.kpi h3{font:600 10.5px var(--font-sans);text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin:0}
.kpi .v{display:block;font:700 22px/1.3 var(--font-display);letter-spacing:-.01em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.kpi .s{display:block;font-size:12px;color:var(--text-soft);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.kpi .r{color:var(--muted)}
.kpi button.lk{all:unset;cursor:pointer;border-bottom:1px dotted transparent}
.kpi button.lk.v{display:block;max-width:100%;font:700 22px/1.3 var(--font-display);letter-spacing:-.01em;
white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.kpi button.lk:hover,.kpi button.lk:focus-visible{color:var(--text);border-bottom-color:var(--mauve-light)}
.kpi.k-crit .v{color:var(--crit)}
.kpi.k-warn .v{color:var(--orange)}
.card{background:var(--ink-raised);border:1px solid var(--line);border-radius:var(--radius);padding:8px 14px;margin-top:8px;min-width:0}
.card h2{font:600 11px var(--font-sans);text-transform:uppercase;letter-spacing:.07em;color:var(--muted);margin:0}
.tl-head{display:flex;align-items:center;gap:6px 12px;min-height:24px}
@media (max-width:900px){.tl-head{flex-wrap:wrap}}
.peaks{display:flex;gap:6px;flex-wrap:wrap}
.pk{font:600 12px var(--font-sans);border-radius:999px;padding:1px 9px;cursor:pointer;background:var(--ink-high);
color:var(--text-soft);border:1px solid var(--line-strong)}
.pk.warn{border-color:var(--orange)}
.pk.crit{border-color:var(--crit)}
.pk[aria-pressed=true]{background:var(--text);color:var(--ink)}
.legend{display:flex;gap:10px;font-size:11.5px;color:var(--muted);flex-wrap:wrap}
.legend i{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:4px;vertical-align:-1px}
#tl{margin-top:4px}
#tl-svg{display:block;width:100%;height:98px;touch-action:none;cursor:crosshair;user-select:none;-webkit-user-select:none}
@media (min-height:860px){#tl-svg{height:140px}}
#tl-svg:focus-visible{outline:2px solid var(--mauve-light);outline-offset:2px;border-radius:6px}
.readout{flex:1;min-width:0;text-align:right;font-size:11.5px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.reading .readout{color:var(--text);font-variant-numeric:tabular-nums}
.reading .legend{display:none}
.grid{display:grid;gap:0 8px;grid-template-columns:minmax(0,1fr)}
@media (min-width:700px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (min-width:1100px){.grid{grid-template-columns:repeat(6,minmax(0,1fr))}.grid>.s2{grid-column:span 2}
.grid>.s3{grid-column:span 3}.grid>.s6{grid-column:1/-1}}
.fhead{display:flex;align-items:center;gap:6px;min-height:22px;margin-bottom:3px}
.fhead h2,.fhead .colh{white-space:nowrap}
.fhead .sub{font-size:11.5px;color:var(--text-soft);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.fhead [title]{cursor:help}
.fhead .colh{margin-left:auto;font-size:11px;color:var(--muted)}
.fhead .tog{all:unset;cursor:pointer;font-size:11px;color:var(--muted);padding:0 5px;border-radius:5px;border:1px solid transparent}
.fhead .tog[aria-pressed=true]{color:var(--text);border-color:var(--line-strong)}
.truth-b{font-size:11px;color:var(--text-soft);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.frow{display:grid;grid-template-columns:minmax(0,1fr) 20px 50px 44px 56px;gap:6px;align-items:center;height:22px;
line-height:22px;margin:1px -6px 0;padding:0 6px;border-radius:5px;cursor:pointer;
background:linear-gradient(var(--ghost),var(--ghost)) 0 0/var(--w,0%) 100% no-repeat}
.nox .frow{grid-template-columns:minmax(0,1fr) 20px 50px 44px}
.nox .frow .x{display:none}
.frow.sub{margin-left:12px}
.frow:hover,.frow:focus-within{background-color:var(--ink-high)}
.frow.on-inc{box-shadow:inset 2px 0 0 var(--mauve-light)}
.frow.on-exc{box-shadow:inset 2px 0 0 var(--orange);opacity:.75}
.fv{all:unset;cursor:pointer;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font:12.5px/22px var(--font-mono);
color:var(--text)}
.fv:focus-visible{outline:2px solid var(--mauve-light);outline-offset:1px;border-radius:3px}
.fv .tag{font:11px var(--font-sans);color:var(--muted);margin-left:8px}
.fcell{display:flex;align-items:center;gap:4px;min-width:0}
.fcell .fv{flex:1}
.unfold{all:unset;flex:none;cursor:pointer;width:14px;text-align:center;color:var(--muted);font-size:11px}
.unfold:focus-visible{outline:2px solid var(--mauve-light)}
.fv .sw{display:inline-block;width:8px;height:8px;border-radius:2px;margin-right:6px}
.frow .n,.frow .p,.frow .x{text-align:right;font-size:12px;font-variant-numeric:tabular-nums;white-space:nowrap}
.frow .p{color:var(--muted)}
.frow .x{color:var(--text-soft)}
.frow .x.up{color:var(--orange-hover)}
.fx{all:unset;cursor:pointer;visibility:hidden;text-align:center;border-radius:5px;color:var(--orange);font-weight:700}
.frow:hover .fx,.frow:focus-within .fx{visibility:visible}
.fx:focus-visible{visibility:visible;outline:2px solid var(--orange)}
.more{all:unset;cursor:pointer;font-size:12px;color:var(--mauve-light);padding:3px 0 0}
.more:hover{color:var(--text)}
.more:focus-visible{outline:2px solid var(--mauve-light);outline-offset:2px;border-radius:3px}
.who{all:unset;flex:none;box-sizing:border-box;max-width:min(230px,55%);cursor:pointer;overflow:hidden;text-overflow:ellipsis;
white-space:nowrap;padding:0 6px;border:1px solid transparent;border-radius:5px;font:11px/17px var(--font-sans);color:var(--muted)}
.frow:hover .who,.who:hover,.who[aria-expanded=true]{border-color:var(--line-strong);color:var(--text)}
.who:focus-visible{outline:2px solid var(--mauve-light);outline-offset:1px}
.who.known{color:var(--mauve-light)}
.who,.fv,.more{scroll-margin:56px 0}
.whois{position:fixed;z-index:8;width:320px;max-width:calc(100vw - 28px);padding:12px 14px;background:var(--ink-high);
border:1px solid var(--line-strong);border-radius:10px;font-size:12.5px}
.whois .org{font:700 16px/1.3 var(--font-display);overflow-wrap:anywhere}
.whois .ip{font:12px var(--font-mono);color:var(--muted);overflow-wrap:anywhere}
.whois dl{display:grid;grid-template-columns:auto minmax(0,1fr);gap:3px 14px;margin:9px 0 0}
.whois dt{color:var(--muted)}
.whois dd{margin:0;overflow-wrap:anywhere}
.whois .src{margin-top:9px;padding-top:7px;border-top:1px solid var(--line);font-size:11.5px;color:var(--muted)}
.empty{color:var(--muted);font-size:12.5px;padding:4px 0}
.zero{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.actionbar{position:fixed;left:0;right:0;bottom:0;z-index:6;display:flex;gap:8px;align-items:center;flex-wrap:wrap;
padding:7px max(18px,calc((100vw - 1360px)/2 + 18px));background:var(--ink-raised);border-top:1px solid var(--line-strong);font-size:13px}
.actionbar .lab{color:var(--muted);font:600 11px var(--font-sans);text-transform:uppercase;letter-spacing:.07em}
.actionbar .lvl{color:var(--muted)}
.actionbar .t{font-weight:600;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.panel{position:fixed;left:14px;right:14px;bottom:44px;z-index:7;max-height:52vh;overflow:auto;background:var(--ink-raised);
border:1px solid var(--line-strong);border-radius:var(--radius);padding:10px 12px;overscroll-behavior:contain}
.tabs{display:flex;gap:4px;flex-wrap:wrap;margin:6px 0}
.tabs button{all:unset;cursor:pointer;font-size:12px;padding:2px 9px;border-radius:999px;border:1px solid var(--line-strong);color:var(--text-soft)}
.tabs button[aria-selected=true]{background:var(--mauve);border-color:var(--mauve-light);color:var(--text)}
.tabs button:focus-visible{outline:2px solid var(--mauve-light)}
pre.code{margin:4px 0;font:12px/1.45 var(--font-mono);background:var(--ink);border:1px solid var(--line);border-radius:8px;
padding:6px 8px;white-space:pre-wrap;word-break:break-all;color:var(--text)}
.note{font-size:12px;color:var(--text-soft)}
.warn-l{font-size:12px;color:var(--orange)}
.palette{position:fixed;left:50%;top:12vh;transform:translateX(-50%);z-index:30;width:min(560px,92vw);background:var(--ink-raised);
border:1px solid var(--line-strong);border-radius:var(--radius);padding:8px}
.palette input{width:100%;font:14px var(--font-sans);color:var(--text);background:var(--ink);border:1px solid var(--line-strong);
border-radius:8px;padding:6px 9px}
.palette .list{max-height:50vh;overflow:auto;margin-top:6px}
.palette button{all:unset;display:flex;justify-content:space-between;gap:10px;width:100%;box-sizing:border-box;padding:5px 8px;
border-radius:6px;cursor:pointer;font-size:13px}
.palette button[aria-selected=true],.palette button:hover{background:var(--ink-high)}
#clear.off{visibility:hidden}
.toast{position:fixed;right:16px;bottom:52px;z-index:40;color:var(--mauve-light);background:var(--ink-high);border:1px solid var(--line-strong);
border-radius:8px;padding:4px 10px;font-size:12.5px;opacity:0;transition:opacity .15s var(--ease);pointer-events:none}
.toast.on{opacity:1}
footer{margin-top:16px;color:var(--muted);font-size:11.5px}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
"""

_JS = r"""
(() => {
"use strict";
const D = JSON.parse(document.getElementById("lp-data").textContent);
const UI = D._ui || {};
if (!D.series) return;
const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";
const MODE = UI.mode;
const C = UI.cube || {};
const N = C.n || D.series.n, STEP = C.step || D.series.step, T0 = C.t0 || D.series.t0, TZ = D.tz || 0;
const HCLS = ["2xx", "3xx", "4xx", "5xx", "autre"];
const HCOL = ["#b999c7", "#aaa1ae", "#d96542", "#f2555a", "#69407b"];
const GHOST_FILL = "#b999c7", GHOST_OPACITY = 0.14;
const GLYPH = {ok: "●", info: "◆", warn: "▲", crit: "✕"};
const DIM_LABEL = {vhost: "vhost", cls: "classe", fam: "famille", agent: "agent", ua: "UA", ip: "IP", uri: "page", status: "code", method: "méthode", probe: "sondes", q: "texte"};
const PROBE_LABEL = {"*": "toutes", secret: "fichiers secrets", exploit: "failles connues", auth: "admin refusée"};
const valLabel = (dim, v) => (dim === "probe" && PROBE_LABEL[v]) || v;
const NO_VHOST = "—";
const BOTS = new Set(UI.bots || []);
const IS_MAC = /Mac|iPhone|iPad/.test(navigator.platform || "");
const MODK = IS_MAC ? "⌘" : "Ctrl";

// ------------------------------------------------------------------ utilitaires (DOM sûr uniquement)
function el(tag, cls, ...kids) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  for (const k of kids) if (k !== null && k !== undefined && k !== false) e.append(k);
  return e;
}
function btn(cls, text, onClick, title) {
  const b = el("button", cls, text);
  b.type = "button";
  if (title) b.title = title;
  if (onClick) b.addEventListener("click", onClick);
  return b;
}
function sv(tag, attrs) {
  const e = document.createElementNS(NS, tag);
  for (const k in attrs) e.setAttribute(k, String(attrs[k]));
  return e;
}
const nf = (v) => Math.round(v).toLocaleString("fr-FR").replace(/\s/g, "\u202f");
function pct(s) { const p = s * 100; return (p >= 10 || p === 0 ? p.toFixed(0) : p.toFixed(1).replace(".", ",")) + "\u00a0%"; }
function fx(x) { if (x === null || x === undefined) return ""; if (x === Infinity) return "nouveau"; if (x >= 1000) return "×999+"; return "×" + (x >= 10 ? x.toFixed(0) : x.toFixed(1).replace(".", ",")); }
const pad = (x) => String(x).padStart(2, "0");
const dt = (ts) => new Date((ts + TZ) * 1000);
const hm = (ts) => { const d = dt(ts); return pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()); };
const dm = (ts) => { const d = dt(ts); return pad(d.getUTCDate()) + "/" + pad(d.getUTCMonth() + 1); };
const tsOf = (i) => T0 + i * STEP;
const span = (a, b) => hm(tsOf(a)) + "–" + hm(tsOf(b + 1));
const isTyping = (t) => t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable);
let toastTimer = 0;
function toast(text) {
  const t = $("toast"); t.textContent = text; t.classList.add("on");
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove("on"), 1600);
}
function copy(text, label) {
  const ok = () => toast("● Copié" + (label ? " · " + label : ""));
  if (navigator.clipboard && window.isSecureContext !== false) navigator.clipboard.writeText(text).then(ok, () => fallbackCopy(text));
  else fallbackCopy(text);
}
function fallbackCopy(text) {
  const ta = el("textarea", null); ta.value = text; ta.setAttribute("readonly", ""); document.body.append(ta); ta.select();
  let ok = false; try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
  ta.remove(); toast(ok ? "● Copié" : "◆ Copie refusée par le navigateur : sélectionne le texte");
}

// ------------------------------------------------------------------ état (fragment d'URL partageable)
let st = {inc: {}, exc: {}, from: null, to: null, q: "", net: "ip"};
let order = [];                 // LIFO des chips : "inc|dim|val", "exc|dim|val", "time", "q"
const undoStack = [];
let R = null, seq = 0, pollTimer = 0, sortBy = "base";
const open = {facets: {}, fams: {}};
let panelState = null;          // {action, tab}

function qsOf(s) {
  const p = new URLSearchParams();
  for (const side of ["inc", "exc"]) for (const dim of Object.keys(s[side]).sort()) for (const v of s[side][dim]) p.append((side === "exc" ? "no_" : "") + dim, v);
  if (s.from !== null) p.set("from", String(s.from));
  if (s.to !== null) p.set("to", String(s.to));
  if (s.q) p.set("q", s.q);
  if (s.net !== "ip") p.set("net", s.net);
  return p.toString();
}
function loadHash() {
  const raw = location.hash.slice(1);
  if (!raw) return false;
  const p = new URLSearchParams(raw);
  const s = {inc: {}, exc: {}, from: null, to: null, q: "", net: "ip"}, o = [];
  for (const [k, v] of p) {
    if (k === "from" || k === "to") { if (/^\d{9,11}$/.test(v)) s[k] = +v; continue; }
    if (k === "q") { s.q = v.slice(0, 128); o.push("q"); continue; }
    if (k === "net") { if (["ip", "24", "16"].includes(v)) s.net = v; continue; }
    const neg = k.startsWith("no_"), dim = neg ? k.slice(3) : k;
    if (!(dim in DIM_LABEL) || dim === "q") continue;
    const side = neg ? "exc" : "inc";
    (s[side][dim] = s[side][dim] || []).includes(v) || s[side][dim].push(v);
    o.push(side + "|" + dim + "|" + v);
  }
  if (s.from !== null || s.to !== null) o.unshift("time");
  st = s; order = o;
  return true;
}
function saveHash() { history.replaceState(null, "", "#" + qsOf(st)); }
function snapshot() { return JSON.stringify({st, order}); }
function commit(fn) {
  undoStack.push(snapshot());
  if (undoStack.length > 60) undoStack.shift();
  fn();
  saveHash();
  refresh();
}
function undo() {
  const prev = undoStack.pop();
  if (!prev) { toast("◆ Rien à annuler"); return; }
  const s = JSON.parse(prev); st = s.st; order = s.order; saveHash(); refresh(); toast("● Annulé");
}
function dropOrder(key) { order = order.filter((k) => k !== key); }
function addFilter(dim, value, neg) {
  if (value === null || value === undefined || value === "" || value === "non-IP") return;
  commit(() => {
    const side = neg ? "exc" : "inc", other = neg ? "inc" : "exc";
    if (st[other][dim]) { st[other][dim] = st[other][dim].filter((v) => v !== value); if (!st[other][dim].length) delete st[other][dim]; dropOrder(other + "|" + dim + "|" + value); }
    const list = st[side][dim] = st[side][dim] || [];
    if (list.includes(value)) { st[side][dim] = list.filter((v) => v !== value); if (!st[side][dim].length) delete st[side][dim]; dropOrder(side + "|" + dim + "|" + value); return; }
    if (list.length >= 20) { toast("▲ 20 valeurs au plus par filtre"); return; }
    list.push(value); order.push(side + "|" + dim + "|" + value);
  });
}
function removeKey(key) {
  if (key === "time") { st.from = st.to = null; dropOrder("time"); return; }
  if (key === "q") { st.q = ""; dropOrder("q"); return; }
  const [side, dim, ...rest] = key.split("|"), v = rest.join("|");
  if (st[side][dim]) { st[side][dim] = st[side][dim].filter((x) => x !== v); if (!st[side][dim].length) delete st[side][dim]; }
  dropOrder(key);
}
function removeDim(side, dim) { commit(() => { for (const v of st[side][dim] || []) dropOrder(side + "|" + dim + "|" + v); delete st[side][dim]; }); }
function invertDim(side, dim) {
  commit(() => {
    const other = side === "inc" ? "exc" : "inc";
    for (const v of st[side][dim] || []) {
      dropOrder(side + "|" + dim + "|" + v);
      const list = st[other][dim] = st[other][dim] || [];
      if (!list.includes(v)) { list.push(v); order.push(other + "|" + dim + "|" + v); }
    }
    delete st[side][dim];
  });
}
function setTime(a, b) {
  commit(() => { st.from = tsOf(a); st.to = tsOf(b + 1); dropOrder("time"); order.push("time"); });
}
function clearTime() { commit(() => removeKey("time")); }
function clearAll() { commit(() => { st = {inc: {}, exc: {}, from: null, to: null, q: "", net: st.net}; order = []; }); toast("● Filtres effacés"); }
function removeLast() {
  const key = order[order.length - 1];
  if (!key) return false;
  commit(() => removeKey(key));
  return true;
}

// ------------------------------------------------------------------ données : API locale ou cube figé
function refresh() {
  clearTimeout(pollTimer);
  if (MODE === "live" && !UI.disabled) fetchApi(); else { R = localQuery(); renderAll(); }
}
function banner(text) { $("banner").textContent = text || ""; }
async function fetchApi() {
  const my = ++seq;
  let res, data;
  try {
    res = await fetch("/api/query?" + qsOf(st), {headers: {"X-Logpeek": "1"}, credentials: "same-origin", cache: "no-store"});
    data = await res.json();
  } catch (e) {
    if (my !== seq) return;
    banner("▲ UI locale injoignable : vue figée du rapport"); R = localQuery(); renderAll(); return;
  }
  if (my !== seq) return;
  if (res.status === 503) {
    if (data.disabled || data.failed) { UI.disabled = true; banner("◆ " + (data.error || "filtres dynamiques indisponibles") + " : vue du rapport (vhost et codes seulement)"); }
    else { const p = data.progress || {}; banner("◆ Moteur de filtres en préparation (" + (p.step || "…") + ") : vue du rapport en attendant"); pollTimer = setTimeout(refresh, 700); }
    R = localQuery(); renderAll(); return;
  }
  if (!res.ok) { toast("✕ " + (data.error || "requête refusée")); return; }
  if (data.partial) { banner("▲ Résultat partiel (budget 1,5 s dépassé) : affine (vhost, bot ou plage)"); return; }
  banner(data.truncated ? "▲ Base pleine (4 Go) : vue tronquée" : "");
  R = data; renderAll();
}

function expandCls(vals) {
  const out = new Set();
  for (const v of vals) {
    if (v === "bot-*" || v === "bots") for (const c of BOTS) out.add(c);
    else if (v === "human-*" || v === "humans") { out.add("human"); out.add("human-suspicious"); }
    else out.add(v);
  }
  return out;
}
function sameAsView() {
  const view = UI.view;
  return !!(view && view.window && st.from === (view.window.selected ? view.window.from : null) && st.to === (view.window.selected ? view.window.to : null)
    && !Object.keys(st.inc).length && !Object.keys(st.exc).length && !st.q && st.net === "ip");
}
function localQuery() {
  if (sameAsView()) return Object.assign({}, UI.view, {local: true, ignored: []});  // export : vue figée exacte
  const cells = C.cells || [], vIdx = new Map((C.vhosts || []).map((v, i) => [v, i]));
  const fIdx = new Map((C.fams || []).map((v, i) => [v, i])), cIdx = new Map((C.classes || []).map((v, i) => [v, i]));
  const ignored = new Set();
  function pred(skip) {
    const tests = [];
    for (const side of ["inc", "exc"]) for (const dim of Object.keys(st[side])) {
      if (skip.has(dim)) continue;
      const vals = st[side][dim];
      let f = null;
      if (dim === "vhost") { const s = new Set(vals.map((v) => vIdx.get(v))); f = (c) => s.has(c[1]); }
      else if (dim === "cls" && !C.fallback) { const s = new Set([...expandCls(vals)].map((v) => cIdx.get(v))); f = (c) => s.has(c[2]); }
      else if (dim === "fam" && !C.fallback) { const s = new Set(vals.map((v) => fIdx.get(v))); f = (c) => s.has(c[3]); }
      else if (dim === "status") { const s = new Set(vals.map((v) => HCLS.indexOf(/xx$/.test(v) ? v : v[0] + "xx"))); f = (c) => s.has(c[4]); }
      if (!f) { ignored.add(DIM_LABEL[dim]); continue; }
      tests.push(side === "inc" ? f : (c) => !f(c));
    }
    if (st.q) ignored.add("texte");
    return (c) => tests.every((t) => t(c));
  }
  let a = 0, b = N - 1;
  const selected = st.from !== null || st.to !== null;
  if (selected) {
    a = st.from === null ? 0 : Math.max(0, Math.min(N - 1, Math.floor((st.from - T0) / STEP)));
    b = st.to === null ? N - 1 : Math.max(a, Math.min(N - 1, Math.ceil((st.to - T0) / STEP) - 1));
  }
  const all = pred(new Set()), tl = Array.from({length: N}, () => [0, 0, 0, 0, 0]), ghost = new Array(N).fill(0);
  for (const c of cells) { if (c[0] < 0 || c[0] >= N) continue; ghost[c[0]] += c[5]; if (all(c)) tl[c[0]][c[4]] += c[5]; }
  const series = tl.map((r) => r[0] + r[1] + r[2] + r[3] + r[4]);
  const sum = (arr, x, y) => { let s = 0; for (let i = x; i <= y; i++) s += arr[i]; return s; };
  const [ref, side] = refWindow(a, b);
  const n = sum(series, a, b), g = sum(ghost, a, b);
  const cls = [0, 0, 0, 0, 0]; for (let i = a; i <= b; i++) for (let k = 0; k < 5; k++) cls[k] += tl[i][k];
  const bn = ref.reduce((s, i) => s + series[i], 0), bcls = [0, 0, 0, 0, 0];
  for (const i of ref) for (let k = 0; k < 5; k++) bcls[k] += tl[i][k];
  const wMin = (b - a + 1) * STEP / 60, bMin = ref.length * STEP / 60;
  const ratio = (x, y) => (!selected || !bMin) ? null : (y === 0 ? (x ? Infinity : null) : (x / wMin) / (y / bMin));
  const sorted = [...series].sort((x, y) => x - y), med = sorted.length ? sorted[Math.floor(sorted.length / 2)] : 0;
  const maxRpm = Math.max(0, ...series.slice(a, b + 1)) / (STEP / 60);
  const baseLabel = selected ? (ref.length ? (bMin >= 60 && bMin % 30 === 0 ? bMin / 60 + " h" : bMin + " min") + " " + side : "sans période de référence") : "médiane de la fenêtre";
  let bots = 0;
  if (!C.fallback) for (const c of cells) if (c[0] >= a && c[0] <= b && all(c) && BOTS.has(C.classes[c[2]])) bots += c[5];
  // facettes
  function group(skipDim, key) {
    const p = pred(new Set(skipDim)), m = new Map(), bm = new Map(); let tot = 0;
    for (const c of cells) {
      if (!p(c)) continue;
      const k = key(c);
      if (c[0] >= a && c[0] <= b) { m.set(k, (m.get(k) || 0) + c[5]); tot += c[5]; }
      else if (ref.includes(c[0])) bm.set(k, (bm.get(k) || 0) + c[5]);
    }
    return {m, bm, tot};
  }
  const facets = {};
  {
    const {m, bm, tot} = group(["vhost"], (c) => c[1]), per = new Map(), pv = pred(new Set(["vhost"]));
    for (const c of cells) if (c[0] >= a && c[0] <= b && pv(c)) { const r = per.get(c[1]) || [0, 0, 0, 0, 0]; r[c[4]] += c[5]; per.set(c[1], r); }
    facets.vhost = {total: tot, rows: [...m].sort((x, y) => y[1] - x[1]).slice(0, 15).map(([k, v]) => ({v: C.vhosts[k], n: v, b: selected ? bm.get(k) || null : null, share: tot ? v / tot : 0, cls: per.get(k)}))};
  }
  if (!C.fallback) {
    const {m, bm, tot} = group(["cls", "fam", "agent", "ua"], (c) => c[2] + "|" + c[3]);
    facets.bot = {total: tot, rows: [...m].sort((x, y) => y[1] - x[1]).slice(0, 60).map(([k, v]) => { const [ci, fi] = k.split("|").map(Number); return {cls: C.classes[ci], fam: C.fams[fi], v: C.fams[fi], famOnly: true, n: v, b: selected ? bm.get(k) || null : null, share: tot ? v / tot : 0, verified: BOTS.has(C.classes[ci]) ? false : null}; })};
  } else facets.bot = {total: 0, rows: [], note: "classes de bots : disponibles dès que la base est prête"};
  {
    const {m, bm, tot} = group(["status"], (c) => c[4]);
    facets.status = {total: tot, rows: [...m].sort((x, y) => y[1] - x[1]).map(([k, v]) => ({v: HCLS[k], n: v, b: selected ? bm.get(k) || null : null, share: tot ? v / tot : 0}))};
  }
  const tops = frozenTops();
  facets.uri = {total: tops.total, rows: tops.uri, note: "instantané"};
  facets.ip = {total: tops.total, rows: tops.ip, note: "instantané"};
  const sh5 = n ? cls[3] / n : 0, b5 = bn ? bcls[3] / bn : null;
  const lvl5 = sh5 >= 0.05 ? "crit" : sh5 >= 0.01 ? "warn" : "ok";
  const xv = ratio(n, bn), xr = selected && bMin && bn ? maxRpm / (bn / bMin) : (med ? maxRpm / (med / (STEP / 60)) : null);
  const kpis = [
    {id: "volume", title: "Volume", value: nf(n) + " req", level: "info", sub: g ? pct(n / g) + " du total" : "", ratio_label: xv === null ? "" : fx(xv) + " vs " + baseLabel},
    {id: "rate", title: "Débit", value: nf(maxRpm) + " req/min pic", level: "info", sub: "médiane " + nf(med / (STEP / 60)) + " req/min", ratio_label: xr === null ? "" : fx(xr) + " vs " + (selected && bn ? baseLabel : "médiane")},
    {id: "errors", title: "Erreurs", value: pct(sh5) + " 5xx", level: lvl5, glyph: GLYPH[lvl5], click: {status: "5xx"}, sub: "4xx " + pct(n ? cls[2] / n : 0), ratio_label: b5 ? fx(sh5 / b5) + " vs " + baseLabel : ""},
    {id: "origins", title: "Origines", value: nf(D.totals.ips || 0) + " IP", level: "info", click: {cls: "bot-*"}, alt_click: {cls: "human-*"}, sub: C.fallback ? "classes : base en préparation" : pct(n ? bots / n : 0) + " bots", ratio_label: "", note: "bande passante : non loggé → ajoute $body_bytes_sent / $request_time"},
  ];
  const peaks = (D.peaks || []).map((p) => ({id: p.id, a: p.a, b: p.b, label: p.label, level: p.level}));
  const view = UI.view;
  let verdict;
  if (!n) verdict = {level: "info", line: "0 requête pour cette combinaison", empty: true};
  else verdict = {level: D.verdict.level === "info" ? "info" : D.verdict.level, line: D.verdict.line, facts: "verdict du rapport (vue figée) · " + pct(g ? n / g : 0) + " du trafic de la fenêtre"};
  return {local: true, ignored: [...ignored], window: {a, b, selected, from: tsOf(a), to: tsOf(b + 1), label: span(a, b)},
    baseline: {label: baseLabel, a: ref.length ? Math.min(...ref) : null, b: ref.length ? Math.max(...ref) : null},
    totals: {n, cls, global_n: g}, timeline: {cls: tl, ghost, peaks, global_peaks: peaks}, facets, verdict, kpis,
    actions: (view && view.actions) || [], unverified: UI.unverified};
}
function frozenTops() {
  // tops figés (export) des couples (vhost, famille) qui correspondent aux filtres ; sinon top global du rapport
  const vh = st.inc.vhost, fam = st.inc.fam, m = {ip: new Map(), uri: new Map()};
  let total = 0, used = false;
  for (const t of C.tops || []) {
    if (vh && !vh.includes(t.vh)) continue;
    if (fam && !fam.includes(t.fam)) continue;
    used = true; total += t.n;
    for (const [v, c] of t.ip || []) m.ip.set(v, (m.ip.get(v) || 0) + c);
    for (const [v, c] of t.uri || []) m.uri.set(v, (m.uri.get(v) || 0) + c);
  }
  if (!used) {
    total = D.totals.requests || 0;
    for (const [v, c] of (D.top || {}).ip || []) m.ip.set(v, c);
    for (const [v, c] of (D.top || {}).req || []) { const u = v.includes(" ") ? v.slice(v.indexOf(" ") + 1) : v; m.uri.set(u, (m.uri.get(u) || 0) + c); }
  }
  const rows = (mm) => [...mm].sort((x, y) => y[1] - x[1]).slice(0, 15).map(([v, n]) => ({v, n, b: null, share: total ? n / total : 0}));
  return {total, ip: rows(m.ip), uri: rows(m.uri)};
}
function refWindow(a, b) {
  const flag = (D.series && D.series.flag) || [];
  const want = Math.max(4 * (b - a + 1), Math.ceil(1800 / STEP));
  const r = [];
  for (let i = Math.max(0, a - want); i < a; i++) if (!flag[i]) r.push(i);
  if (r.length) return [r, "avant"];
  for (let i = b + 1; i < Math.min(N, b + 1 + want); i++) if (!flag[i]) r.push(i);
  return [r, "après"];
}

// ------------------------------------------------------------------ rendu
function renderAll() {
  if (!R) return;
  renderVerdict(); renderChips(); renderKpis(); draw(); renderPeaks(); renderFacets(); renderActionBar();
  if (panelState) renderPanel();
}
function renderVerdict() {
  const box = $("verdict"); box.replaceChildren();
  const v = R.verdict || {}, level = v.level || "info";
  box.className = "verdict l-" + level;
  const row = el("div", "vrow", el("span", "glyph g-" + level, v.glyph || GLYPH[level] || "◆"));
  const m = /^CAUSE (.*?)(?: → EFFETS (.*))?$/.exec(v.line || "");
  if (m) {
    row.append(el("span", "vtag", "Cause"), el("span", "vline", m[1]));
    if (m[2]) row.append(el("span", "varrow", "→"), el("span", "vtag", "Effets"), el("span", "vline", m[2]));
  } else row.append(el("span", "vline", v.line || ""));
  row.append(el("span", "grow"));
  if (v.isolate && !Object.entries(v.isolate).every(([d, x]) => (st.inc[d] || []).includes(x))) { const b = btn("btn", "Isoler ", isolate, "Appliquer le filtre du verdict"); b.append(el("kbd", null, "↵")); row.append(b); }
  box.append(row);
  const sub = el("div", "vsub");
  const botish = (v.scenarios || []).some((s) => s.unverified) || ["cls", "fam", "agent", "ua"].some((d) => st.inc[d]);
  if (botish) { const t = el("span", "truth", "◆ " + unverShort()); t.title = R.unverified || UI.unverified; sub.append(t); }
  if (v.facts) sub.append(el("span", null, v.facts));
  for (const o of v.also || []) sub.append(el("span", null, "+ " + o));
  const pt = probeTag(); if (pt) sub.append(pt);
  if (R.ignored && R.ignored.length) sub.append(el("span", "warn-l", "▲ filtres non appliqués ici : " + R.ignored.join(", ")));
  if (v.empty || (R.totals && R.totals.n === 0)) {
    const last = order[order.length - 1];
    const z = el("span", "zero", el("span", null, "0 requête pour cette combinaison" + (last ? " · dernier filtre : " + chipName(last) : "")));
    if (last) z.append(btn("btn", "Retirer le dernier (Esc)", () => removeLast()));
    sub.append(z);
  }
  if (sub.childNodes.length) box.append(sub);
}
const probesSeen = () => (R.sensitive ? R.sensitive.probes : R.local ? D.probes : null) || null;
const topProbes = () => (R.sensitive ? R.sensitive.hits : ((D.probes || {}).paths || []).map(([v, n, ok, leak]) => ({v, n, ok, secret: leak}))) || [];
function probeTag() {                                                      // absent s'il n'y a aucune sonde
  const p = probesSeen(), on = (st.inc.probe || []).includes("*");
  if (!p || !p.n) return null;
  const leak = topProbes().find((h) => h.secret && h.ok), s = p.n > 1 ? "s" : "";
  const text = (leak ? "✕ " : "▲ ") + nf(p.n) + " sonde" + s + " · " + (p.ips_capped ? "≥ " : "") + nf(p.ips) + " IP" + (p.ok ? " · " + nf(p.ok) + " en 2xx" : "");
  const tip = "Chemins sensibles visés : " + topProbes().slice(0, 5).map((h) => h.v + " ×" + nf(h.n)).join(", ");
  if (R.local) { const t = el("span", "probe" + (leak ? " leak" : ""), text); t.title = tip; return t; }     // vue figée : pas de filtre
  const b = btn("probe" + (leak ? " leak" : ""), text, () => addFilter("probe", "*", false), tip + " · clic : " + (on ? "retirer le filtre" : "voir seulement les sondes"));
  b.setAttribute("aria-pressed", String(on));
  return b;
}
function unverShort() { return String(R && R.unverified || UI.unverified || "").replace(/\s*\(.*\)\s*$/, ""); }
function chipName(key) {
  if (key === "time") return "période";
  if (key === "q") return "texte « " + st.q + " »";
  const [side, dim, ...v] = key.split("|");
  return (side === "exc" ? "− " : "+ ") + DIM_LABEL[dim] + ": " + valLabel(dim, v.join("|"));
}
function isolate() {
  const f = R && R.verdict && R.verdict.isolate;
  if (!f) return;
  commit(() => { for (const [dim, v] of Object.entries(f)) { const l = st.inc[dim] = st.inc[dim] || []; if (!l.includes(v)) { l.push(v); order.push("inc|" + dim + "|" + v); } } });
}
function renderChips() {
  const box = $("chips"); box.replaceChildren();
  const seen = new Set();
  for (const key of order) {
    if (key === "time") {
      const w = R.window || {};
      const c = el("span", "fchip time", el("span", "lab", w.label || "période"));
      c.append(btn("x", "×", () => clearTime(), "Retirer la période"));
      box.append(c); continue;
    }
    if (key === "q") {
      const c = el("span", "fchip", el("span", "lab", "« " + st.q + " »"));
      c.append(btn("x", "×", () => commit(() => removeKey("q")), "Retirer"));
      box.append(c); continue;
    }
    const [side, dim] = key.split("|"), gk = side + "|" + dim;
    if (seen.has(gk) || !st[side][dim]) continue;
    seen.add(gk);
    const neg = side === "exc";
    const c = el("span", "fchip" + (neg ? " neg" : ""));
    c.dataset.side = side; c.dataset.dim = dim;
    const pre = btn("pre", neg ? "−" : "+", () => invertDim(side, dim), "Inverser inclure / exclure (i)");
    c.append(pre, el("span", "lab", DIM_LABEL[dim] + ": " + st[side][dim].map((v) => valLabel(dim, v)).join(", ")), btn("x", "×", () => removeDim(side, dim), "Retirer (Esc retire le dernier)"));
    c.title = (neg ? "ET NON " : "") + DIM_LABEL[dim] + " ∈ {" + st[side][dim].join(" OU ") + "}";
    box.append(c);
  }
  $("clear").classList.toggle("off", !order.length);
  if (!box.childNodes.length) box.append(el("span", "empty", "Clique une ligne pour filtrer · − pour exclure"));
}
function renderKpis() {
  const box = $("kpis"); box.replaceChildren();
  box.classList.toggle("k5", (R.kpis || []).length === 5);                 // latence : seulement si elle est loggée
  for (const k of R.kpis || []) {
    const card = el("div", "kpi k-" + (k.level || "info"));
    card.append(el("h3", null, k.title));
    const value = (k.glyph ? k.glyph + " " : "") + k.value;
    if (k.click) {
      const b = btn("lk v", value, (ev) => { const f = ev.altKey && k.alt_click ? k.alt_click : k.click; for (const [d, v] of Object.entries(f)) addFilter(d, v, false); },
        "Clic : filtrer" + (k.alt_click ? " · Alt+clic : humains seuls" : ""));
      card.append(b);
    } else card.append(el("span", "v", value));
    const line = el("span", "s", k.sub || "");
    if (k.ratio_label && !k.ratio_label.startsWith("—")) line.append(el("span", "r", (k.sub ? " · " : "") + k.ratio_label));
    if (line.textContent) { line.title = line.textContent; card.append(line); }
    if (k.note) card.title = k.note;
    box.append(card);
  }
}

// ------------------------------------------------------------------ timeline (silhouette fantôme)
const svg = $("tl-svg"), READOUT_HINT = $("readout").textContent;
let geo = null, gSel = null, drag = null;
function draw() {
  const W = Math.max(260, Math.round(svg.getBoundingClientRect().width || 600)), H = Math.round(svg.clientHeight || 98);
  const L = 40, Rr = 6, T = 6, B = 18, bw = (W - L - Rr) / N;
  svg.setAttribute("viewBox", "0 0 " + W + " " + H);
  svg.replaceChildren();
  const tl = R.timeline.cls, ghost = R.timeline.ghost;
  let max = 1; for (let i = 0; i < N; i++) max = Math.max(max, ghost[i] || 0, tl[i].reduce((s, x) => s + x, 0));
  max *= 1.06;
  const y = (v) => T + (H - T - B) * (1 - v / max);
  geo = {W, H, L, T, B, bw};
  for (const f of [0, 0.5, 1]) {
    const v = (max / 1.06) * f, yy = y(v);
    svg.append(sv("line", {x1: L, x2: W - Rr, y1: yy, y2: yy, stroke: "#b999c7", "stroke-opacity": 0.12}));
    const t = sv("text", {x: L - 6, y: yy + 4, "text-anchor": "end", fill: "#aaa1ae", "font-size": 10.5});
    t.textContent = nf(v / (STEP / 60)); svg.append(t);
  }
  const w = Math.max(0.6, bw - (bw > 3 ? 1 : 0));
  let gp = "";
  for (let i = 0; i < N; i++) if (ghost[i]) gp += "M" + (L + i * bw).toFixed(2) + " " + y(ghost[i]).toFixed(2) + "h" + w.toFixed(2) + "V" + y(0).toFixed(2) + "h" + (-w).toFixed(2) + "Z";
  if (gp) svg.append(sv("path", {d: gp, fill: GHOST_FILL, "fill-opacity": GHOST_OPACITY}));
  const paths = ["", "", "", "", ""];
  for (let i = 0; i < N; i++) {
    let base = 0; const x = (L + i * bw).toFixed(2);
    for (let k = 0; k < 5; k++) {
      const c = tl[i][k]; if (!c) continue;
      const y0 = y(base), y1 = y(base + c); base += c;
      paths[k] += "M" + x + " " + y1.toFixed(2) + "h" + w.toFixed(2) + "V" + y0.toFixed(2) + "h" + (-w).toFixed(2) + "Z";
    }
  }
  paths.forEach((d, k) => { if (d) svg.append(sv("path", {d, fill: HCOL[k]})); });
  // graduations « rondes » (heures pleines, demi-heures…) : jamais de 12:59
  const spanS = N * STEP, room = Math.max(2, Math.floor((W - L) / 95));
  const every = [300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800].find((s) => spanS / s <= room) || 604800;
  let lastX = -1e9, lastDay = "";
  for (let ts = Math.ceil((T0 + TZ) / every) * every - TZ; ts < T0 + spanS; ts += every) {
    const x = L + ((ts - T0) / STEP) * bw;
    if (x - lastX < 70 || x > W - Rr - 20) continue;
    const day = dm(ts), lab = sv("text", {x, y: H - 4, "text-anchor": x - L < 30 ? "start" : "middle", fill: "#aaa1ae", "font-size": 10.5});
    lab.textContent = day !== lastDay ? day + " " + hm(ts) : hm(ts);
    lastDay = day; lastX = x; svg.append(lab);
  }
  gSel = sv("g", {}); svg.append(gSel);
  drawSel();
}
function drawSel() {
  if (!gSel || !geo) return;
  gSel.replaceChildren();
  const {L, T, H, B, bw} = geo, w = R.window || {}, bl = R.baseline || {};
  if (bl.a !== null && bl.a !== undefined) gSel.append(sv("rect", {x: L + bl.a * bw, y: H - B + 1, width: Math.max(2, (bl.b - bl.a + 1) * bw), height: 3, fill: "#aaa1ae", "fill-opacity": 0.7}));
  const a = drag && drag.moved ? drag.a : w.a, b = drag && drag.moved ? drag.b : w.b;
  if (!(w.selected || (drag && drag.moved))) return;
  gSel.append(sv("rect", {x: L + a * bw, y: T, width: Math.max(2, (b - a + 1) * bw), height: H - T - B, fill: "#f5f1f4", "fill-opacity": 0.06, stroke: "#f5f1f4", "stroke-opacity": 0.8, "stroke-width": 1, "stroke-dasharray": "3 3"}));
}
function idxAt(ev) {
  const r = svg.getBoundingClientRect(), x = ((ev.clientX - r.left) * geo.W) / r.width;
  return Math.max(0, Math.min(N - 1, Math.floor((x - geo.L) / geo.bw)));
}
function readout(i) {
  svg.closest(".tl").classList.add("reading");
  const v = R.timeline.cls[i], t = v.reduce((s, x) => s + x, 0), g = R.timeline.ghost[i] || 0, m = STEP / 60;
  $("readout").textContent = dm(tsOf(i)) + " " + span(i, i) + " · filtré " + nf(t / m) + " req/min · total " + nf(g / m) + " req/min · 4xx " + (t ? pct(v[2] / t) : "—") + " · 5xx " + (t ? pct(v[3] / t) : "—");
}
const peaksShown = () => (R.timeline.peaks && R.timeline.peaks.length ? R.timeline.peaks : R.timeline.global_peaks || []);
const peakAt = (i) => peaksShown().find((p) => i >= p.a && i <= p.b) || null;
svg.addEventListener("pointerdown", (ev) => { if (ev.button !== 0 || !geo) return; ev.preventDefault(); const i = idxAt(ev); drag = {start: i, a: i, b: i, moved: false}; svg.setPointerCapture(ev.pointerId); });
svg.addEventListener("pointermove", (ev) => {
  if (!geo) return;
  const i = idxAt(ev); readout(i);
  if (!drag) return;
  if (i !== drag.start) drag.moved = true;
  drag.a = Math.min(i, drag.start); drag.b = Math.max(i, drag.start); drawSel();
});
svg.addEventListener("pointerup", (ev) => {
  if (!drag) return;
  const d = drag; drag = null;
  if (d.moved) setTime(d.a, d.b);
  else { const p = peakAt(idxAt(ev)); if (p) setTime(p.a, p.b); }
});
svg.addEventListener("pointercancel", () => { drag = null; drawSel(); });
svg.addEventListener("pointerleave", () => { if (!drag) { $("readout").textContent = READOUT_HINT; svg.closest(".tl").classList.remove("reading"); } });
svg.addEventListener("blur", () => { $("readout").textContent = READOUT_HINT; svg.closest(".tl").classList.remove("reading"); });
svg.addEventListener("dblclick", () => clearTime());
svg.addEventListener("keydown", (ev) => {
  if (ev.key !== "ArrowLeft" && ev.key !== "ArrowRight") return;
  ev.preventDefault(); ev.stopPropagation();
  const w = R.window, d = ev.key === "ArrowLeft" ? -1 : 1;
  const a = Math.max(0, Math.min(N - 1, w.a + d)), b = Math.max(0, Math.min(N - 1, w.b + d));
  setTime(a, b); readout(a);
});
function renderPeaks() {
  const box = $("peaks"); box.replaceChildren();
  const w = R.window || {};
  peaksShown().slice(0, 9).forEach((p, k) => {
    const on = w.selected && w.a === p.a && w.b === p.b;
    const b = btn("pk " + (p.level || "warn"), (on ? "● " : "") + "Pic " + (k + 1) + " · " + p.label, () => setTime(p.a, p.b), "Touche " + (k + 1));
    b.setAttribute("aria-pressed", String(on)); box.append(b);
  });
  const all = btn("pk", "Tout", () => clearTime(), "Touche 0 · double-clic sur la timeline");
  all.setAttribute("aria-pressed", String(!w.selected)); box.append(all);
}

// ------------------------------------------------------------------ facettes
const FACETS = [
  {id: "vhost", title: "Vhosts", dim: "vhost"},
  {id: "bot", title: "Bots & UA", dim: "agent"},
  {id: "status", title: "Codes HTTP", dim: "status"},
  {id: "uri", title: "Pages les plus appelées", dim: "uri", sub: "paramètres regroupés",
    tip: "Les adresses qui ne diffèrent que par un numéro ou un paramètre comptent pour une seule page : /produit/12?page=2 et /produit/98?page=7 → /produit/{n}?page=*"},
  {id: "ip", title: "IP / réseaux", dim: "ip"},
];
function ratioOf(r) {
  if (!R.window || !R.window.selected || !R.baseline || R.baseline.a === null || R.baseline.a === undefined) return null;
  const wm = (R.window.b - R.window.a + 1), bm = (R.baseline.b - R.baseline.a + 1);
  if (!r.b) return r.n ? Infinity : null;
  return (r.n / wm) / (r.b / bm);
}
function sortRows(rows, total) {
  if (sortBy !== "base") return rows;
  const score = (r) => { const x = ratioOf(r); return r.n >= 0.01 * total && x !== null ? (x === Infinity ? 1e9 : x) : -1; };
  return [...rows].sort((p, q) => score(q) - score(p) || q.n - p.n);
}
function rowState(dim, v) { return (st.inc[dim] || []).includes(v) ? "on-inc" : (st.exc[dim] || []).includes(v) ? "on-exc" : ""; }
function frow(dim, value, label, r, extra) {
  const row = el("div", "frow " + rowState(dim, value) + (extra && extra.sub ? " sub" : ""));
  row.style.setProperty("--w", (100 * Math.min(1, r.share || 0)).toFixed(1) + "%");      // barre de part, en fond
  const v = el("button", "fv");
  v.type = "button"; v.dataset.dim = dim; v.dataset.val = value;
  if (extra && extra.prefix) v.append(extra.prefix);
  v.append(label);
  if (extra && extra.suffix) v.append(extra.suffix);
  v.title = value + " · clic : inclure · Alt+clic ou − : exclure";
  v.addEventListener("click", (ev) => addFilter(dim, value, ev.altKey));
  const x = ratioOf(r);
  const minus = btn("fx", "−", () => addFilter(dim, value, true), "Exclure (−)");
  minus.tabIndex = -1;
  row.append(v, minus, el("span", "n", nf(r.n)), el("span", "p", pct(r.share || 0)), el("span", "x" + (x !== null && x >= 3 ? " up" : ""), fx(x)));
  row.addEventListener("click", (ev) => { if (!ev.target.closest("button")) addFilter(dim, value, ev.altKey); });      // toute la ligne filtre
  return row;
}
function facetCard(f) {
  const data = (R.facets || {})[f.id] || {rows: [], total: 0};
  if (!(data.rows || []).length) return null;                    // zéro bloc vide
  if (f.id === "vhost" && data.rows.length === 1 && data.rows[0].v === NO_VHOST) return null;       // log sans vhost : rien à comparer
  const card = el("section", "card facet");
  card.dataset.facet = f.id;
  const head = el("div", "fhead", el("h2", null, f.title));
  if (f.tip) { const t = el("span", "sub", "· " + f.sub); t.title = head.firstChild.title = f.tip; head.append(t); }
  if (data.note) head.append(el("span", "truth-b", "◆ " + data.note));
  if (f.id === "bot") { const t = el("span", "truth-b", "◆ " + unverShort()); t.title = R.unverified || UI.unverified; head.append(t); }
  if (f.id === "ip" && !R.local) {
    for (const [k, lab] of [["ip", "IP"], ["24", "/24·/64"], ["16", "/16·/48"]]) {
      const t = btn("tog", lab, () => commit(() => { st.net = k; }), "Grain réseau");
      t.setAttribute("aria-pressed", String(st.net === k)); head.append(t);
    }
  }
  if ((data.rows || []).some((r) => ratioOf(r) !== null)) { const t = el("span", "colh", "vs avant"); t.title = "Débit comparé à la période de référence (" + R.baseline.label + ")"; head.append(t); }
  else card.classList.add("nox");                                          // pas de référence : pas de colonne vide
  card.append(head);
  const body = el("div", "rows");
  const limit = open.facets[f.id] ? 50 : 5;
  if (f.id === "bot") renderBot(body, data, limit);
  else {
    const rows = sortRows(data.rows || [], data.total || 0);
    for (const r of rows.slice(0, limit)) {
      let prefix = null, value = r.v;
      if (f.id === "status") {
        const k = /^\dxx$/.test(r.v) ? HCLS.indexOf(r.v) : Math.max(0, Math.min(4, Math.floor(+r.v / 100) - 2));
        const sw = el("i", "sw"); sw.style.background = HCOL[k]; prefix = sw;
      }
      if (f.id === "ip" && st.net !== "ip" && r.v !== "non-IP") value = r.v;
      const row = frow(f.dim, value, f.id === "vhost" && r.v === NO_VHOST ? "sans vhost" : r.v, r, {prefix, suffix: r.probe ? el("span", "tag", "sonde") : null});
      if (f.id === "uri" && r.variants) row.firstChild.title = r.v + " · " + nf(r.variants) + " variantes · clic : inclure · − : exclure";
      if (f.id === "ip") addWhois(row, r.v);
      body.append(row);
    }
    if (rows.length > 5) body.append(btn("more", open.facets[f.id] ? "− réduire" : "+ " + (rows.length - 5) + " autres", () => { open.facets[f.id] = !open.facets[f.id]; renderFacets(); }));
  }
  card.append(body);
  return card;
}
function renderBot(body, data, limit) {
  const fams = new Map();
  for (const r of data.rows || []) {
    const key = r.cls + "|" + r.fam;
    const g = fams.get(key) || {cls: r.cls, fam: r.fam, n: 0, b: 0, hasB: false, share: 0, agents: []};
    g.n += r.n; g.share += r.share || 0; if (r.b) { g.b += r.b; g.hasB = true; }
    if (!r.famOnly) g.agents.push(r);
    fams.set(key, g);
  }
  const groups = sortRows([...fams.values()].map((g) => ({...g, v: g.fam, b: g.hasB ? g.b : null})), data.total || 0);
  for (const g of groups.slice(0, limit)) {
    const key = g.cls + "|" + g.fam, opened = !!open.fams[key];
    const tog = g.agents.length > 1 || (g.agents.length === 1 && g.agents[0].v !== g.fam) ? btn("unfold", opened ? "▾" : "▸", (ev) => { ev.stopPropagation(); open.fams[key] = !opened; renderFacets(); }, "Déplier les agents") : el("span", "unfold");
    const row = frow("fam", g.fam, g.fam, g, {suffix: el("span", "tag", g.cls)});
    const label = row.firstChild, cell = el("span", "fcell");
    label.replaceWith(cell);
    if (tog.tagName === "BUTTON") tog.setAttribute("aria-expanded", String(opened));
    cell.append(tog, label);
    body.append(row);
    if (opened) for (const a of g.agents) body.append(frow("agent", a.v, a.v, a, {sub: true}));
  }
  if (groups.length > 5) body.append(btn("more", open.facets.bot ? "− réduire" : "+ " + (groups.length - 5) + " autres", () => { open.facets.bot = !open.facets.bot; renderFacets(); }));
}
function renderFacets() {
  const box = $("facets");
  const focus = document.activeElement && document.activeElement.classList && document.activeElement.classList.contains("fv") ? [document.activeElement.dataset.dim, document.activeElement.dataset.val] : null;
  const cards = FACETS.map(facetCard).filter(Boolean);
  const first = cards.length === 4 ? 2 : Math.min(3, cards.length);   // 3 + 2, 2 + 2, ou une seule rangée : jamais de trou
  cards.forEach((c, k) => { const per = k < first ? first : cards.length - first; c.classList.add("s" + 6 / per); });
  box.replaceChildren(...cards);
  if (who) { const b = whoisBtn(who); if (b) b.setAttribute("aria-expanded", "true"); else closeWhois(); }
  if (focus) { const t = [...box.querySelectorAll(".fv")].find((b) => b.dataset.dim === focus[0] && b.dataset.val === focus[1]); if (t) t.focus({preventScroll: true}); }
}

// ------------------------------------------------------------------ « Qui possède cette IP ? » (RDAP, une requête par clic)
const WHO = new Map();          // réponses déjà obtenues (mémoire de la page seulement, jamais exportées)
let who = null;                 // IP du popover ouvert
const whoisBtn = (ip) => [...document.querySelectorAll("#facets .who")].find((b) => b.dataset.ip === ip) || null;
function whoLabel(ip) {
  const w = WHO.get(ip);
  if (!w) return "whois";
  return w.state === "private" ? "réseau privé" : w.state === "doc" ? "documentation" : w.org + (w.country ? " · " + w.country : "");
}
function addWhois(row, value) {
  if (!UI.whois || MODE === "export" || st.net === "16" || value === "non-IP") return;      // /16 : plusieurs titulaires
  const ip = value.split("/")[0], label = row.firstChild, cell = el("span", "fcell");
  const b = btn("who" + (WHO.has(ip) ? " known" : ""), whoLabel(ip), (ev) => { ev.stopPropagation(); askWhois(ip); },
    "Qui possède cette IP ? (w) · interroge le registre officiel, pour cette adresse seulement");
  b.dataset.ip = ip; b.setAttribute("aria-expanded", "false"); b.setAttribute("aria-controls", "whois");
  label.replaceWith(cell); cell.append(label, b);
}
function closeWhois() {
  const b = who && whoisBtn(who); if (b) b.setAttribute("aria-expanded", "false");
  who = null; $("whois").hidden = true;
}
async function askWhois(ip) {
  if (who === ip) { closeWhois(); return; }
  closeWhois(); who = ip;
  const b = whoisBtn(ip); if (b) b.setAttribute("aria-expanded", "true");
  let data = WHO.get(ip);
  if (!data) {
    showWhois(ip, {org: "Recherche…"});
    try {
      const res = await fetch("/api/whois?ip=" + encodeURIComponent(ip), {headers: {"X-Logpeek": "1"}, credentials: "same-origin", cache: "no-store"});
      data = await res.json();
      if (!res.ok) data = {state: "unavailable", org: "Indisponible", detail: data.error};
    } catch (e) { data = {state: "unavailable", org: "Indisponible", detail: "UI locale injoignable"}; }
    if (data.state !== "unavailable") {
      WHO.set(ip, data);
      const now = whoisBtn(ip); if (now) { now.textContent = whoLabel(ip); now.classList.add("known"); }
    }
  }
  if (who === ip) showWhois(ip, data);
}
function countryName(c) {
  if (!/^[A-Z]{2}$/.test(c)) return c;
  try { return new Intl.DisplayNames(["fr"], {type: "region"}).of(c) + " (" + c + ")"; } catch (e) { return c; }
}
function showWhois(ip, w) {
  const p = $("whois"), b = whoisBtn(ip);
  p.replaceChildren(el("div", "org", w.org), el("div", "ip", ip));
  const dl = el("dl");
  for (const [k, v] of [["Pays", w.country && countryName(w.country)], ["Plage", w.range], ["ASN", w.asn], ["Réseau", w.net]]) if (v) dl.append(el("dt", null, k), el("dd", null, v));
  if (dl.childNodes.length) p.append(dl);
  const src = [w.detail, w.source && "source : " + w.source, (w.state === "private" || w.state === "doc" || w.state === "demo") && "aucune requête envoyée"].filter(Boolean).join(" · ");
  if (src) p.append(el("div", "src", src));
  p.hidden = false;
  if (b) placeWhois();
}
function placeWhois() {                                                    // suit sa ligne au défilement
  const p = $("whois"), b = whoisBtn(who);
  if (!b) { closeWhois(); return; }
  const r = b.getBoundingClientRect(), h = p.offsetHeight, wd = p.offsetWidth, floor = $("actionbar").getBoundingClientRect().top - 8;
  if (r.bottom < $("bar").getBoundingClientRect().bottom || r.top > floor) { closeWhois(); return; }
  p.style.left = Math.max(14, Math.min(r.right - wd, document.documentElement.clientWidth - wd - 14)) + "px";
  p.style.top = (r.bottom + 6 + h <= floor ? r.bottom + 6 : Math.max(8, r.top - 6 - h)) + "px";
}
document.addEventListener("pointerdown", (ev) => { if (who && !ev.target.closest(".whois, .who")) closeWhois(); });
for (const ev of ["scroll", "resize"]) window.addEventListener(ev, () => { if (who) placeWhois(); }, {passive: true});

// ------------------------------------------------------------------ actions (mitigation)
function primary() { return (R && R.actions || [])[0] || null; }
function defaultTab(a) { const names = a.tabs.map((t) => t.name); return names.includes("Nginx") ? "Nginx" : names[0]; }
function renderActionBar() {
  const box = $("actionbar"); box.replaceChildren();
  const a = primary();
  box.append(el("span", "lab", "Action"));
  if (!a) box.append(el("span", "t", MODE === "live" && !UI.disabled ? "préparation des filtres…" : "vue figée : mitigation de la vue exportée seulement"));
  else {
    const cp = btn("btn primary", "Copier la règle ", () => copyPrimary(), "Copier (c)");
    cp.append(el("kbd", null, "c"));
    box.append(cp, el("span", "t", a.title));
    if (!a.title.toLowerCase().startsWith(a.level.toLowerCase())) box.append(el("span", "lvl", a.level));
    box.append(btn("btn ghost", "▾ détails", () => togglePanel(a), "Onglets, test, retour arrière"));
  }
  box.append(el("span", "grow"));
  box.append(btn("btn ghost", "zgrep ", copyZgrep, "Copier la vérification zgrep"));
  box.lastChild.append(el("kbd", null, MODK + "+⇧L"));
  box.append(btn("btn ghost", "Actions ", togglePalette, "Toutes les actions et l'aide"));
  box.lastChild.append(el("kbd", null, MODK + "+K"));
}
function togglePanel(a, tab) {
  if (panelState && (!a || panelState.action === a) && !tab) { panelState = null; $("panel").hidden = true; return; }
  panelState = {action: a || primary(), tab: tab || null};
  if (!panelState.action) { panelState = null; return; }
  renderPanel();
}
function renderPanel() {
  const p = $("panel"), s = panelState, a = s.action;
  const live = (R.actions || []).find((x) => x.id === a.id);
  if (live) s.action = live;
  const act = s.action, tab = s.tab && act.tabs.some((t) => t.name === s.tab) ? s.tab : defaultTab(act);
  s.tab = tab;
  p.replaceChildren();
  const head = el("div", "vrow", el("b", null, act.title), el("span", "badge b-info", act.level), el("span", "grow"), btn("btn ghost", "Fermer (Esc)", () => togglePanel()));
  const list = el("div", "tabs");
  for (const other of R.actions || []) if (other !== act) list.append(btn(null, other.title, () => { panelState = {action: other, tab: null}; renderPanel(); }));
  const tabs = el("div", "tabs");
  tabs.setAttribute("role", "tablist");
  for (const t of act.tabs) { const b = btn(null, t.name, () => { s.tab = t.name; renderPanel(); }); b.setAttribute("role", "tab"); b.setAttribute("aria-selected", String(t.name === tab)); tabs.append(b); }
  const cur = act.tabs.find((t) => t.name === tab);
  p.append(head);
  if (act.warning) p.append(el("div", "warn-l", "▲ " + act.warning));
  p.append(tabs);
  if (cur) {
    if (cur.note) p.append(el("div", "note", cur.note));
    const pre = el("pre", "code", cur.code);
    p.append(el("div", "vrow", btn("btn primary", "Copier " + cur.name, () => copy(cur.code, cur.name))), pre);
  }
  if (act.test) p.append(el("div", "note", "Tester"), el("pre", "code", act.test));
  if (act.rollback && act.rollback !== "—") p.append(el("div", "note", "Retour arrière : " + act.rollback));
  if (list.childNodes.length) p.append(el("div", "note", "Autres actions"), list);
  p.hidden = false;
}
function copyPrimary() {
  const a = panelState ? panelState.action : primary();
  if (!a) { toast("◆ Pas d'action pour cette vue"); return; }
  const tab = panelState && panelState.tab ? panelState.tab : defaultTab(a);
  const t = a.tabs.find((x) => x.name === tab) || a.tabs[0];
  copy(t.code, t.name + " · " + a.title);
}
function findTab(name) {
  for (const a of R.actions || []) { const t = a.tabs.find((x) => x.name === name); if (t) return [a, t]; }
  return [null, null];
}
function copyZgrep() { const [a, t] = findTab("Vérifier"); if (t) copy(t.code, "zgrep"); else toast("◆ Pas de commande de vérification"); }
function openSample() { const [a] = findTab("Échantillon"); if (a) togglePanel(a, "Échantillon"); else toast("◆ Échantillon : disponible avec la base de filtres"); }
// ------------------------------------------------------------------ post-mortem Markdown (vue affichée, valeurs hostiles neutralisées)
const mdCode = (v) => "`" + String(v).replace(/`/g, "'").replace(/\s+/g, " ").trim() + "`";       // ni lien, ni image, ni mention possibles
function mdBlock(text) {
  let fence = "```"; while (text.includes(fence)) fence += "`";
  return [fence, text, fence];
}
function maskIps(text) {                                                    // --export-mask-ip : /24 et /48
  return text.replace(/(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}(?![\d./])/g, "$1.0/24")
    .replace(/(?<![\w:])(?=[0-9a-f:]*:[0-9a-f:]*:)[0-9a-f]{1,4}:[0-9a-f:]+(?![\w:/])/gi, (ip) => ip.split("::")[0].split(":").slice(0, 3).join(":") + "::/48");
}
function postmortem() {
  const w = R.window || {}, v = R.verdict || {}, F = R.facets || {}, tot = R.totals || {}, out = [];
  const day = (ts) => dm(ts) + "/" + dt(ts).getUTCFullYear(), tz = (TZ < 0 ? "-" : "+") + pad(Math.floor(Math.abs(TZ) / 3600)) + ":" + pad(Math.floor(Math.abs(TZ) % 3600 / 60));
  const from = w.from || T0, to = w.to || tsOf(N), sameDay = day(from) === day(to - 1);
  const when = day(from) + " " + hm(from) + " → " + (sameDay ? "" : day(to) + " ") + hm(to) + " (UTC" + tz + ")";
  const m = /^CAUSE (.*?)(?: → EFFETS (.*))?$/.exec(v.line || "");
  const top = (title, rows, line, n) => { if (rows.length) out.push("", "**" + title + "**", ...rows.slice(0, n || 5).map((r) => "- " + line(r))); };
  const part = (r) => " : " + nf(r.n) + " req (" + pct(r.share || 0) + ")";
  out.push("## Post-mortem · " + when, "");
  if (m) { out.push("- **Cause** : " + mdCode(m[1])); if (m[2]) out.push("- **Effets** : " + mdCode(m[2])); }
  else out.push("- **Constat** : " + mdCode(v.line || "aucune requête"));
  for (const o of v.also || []) out.push("- **Aussi** : " + mdCode(o));
  for (const f of (v.scenarios || []).flatMap((s) => s.facts || []).slice(0, 4)) out.push("- Détail : " + mdCode(f));
  out.push("- Référence : " + ((R.baseline || {}).label || "aucune"));
  out.push("- Filtres : " + (order.filter((k) => k !== "time").map((k) => mdCode(chipName(k))).join(" · ") || "aucun"));
  if (!D.demo) out.push("- Sources : " + (D.nodes || []).map(mdCode).join(", ")); else out.push("- Sources : démo, données fictives");
  if (R.ignored && R.ignored.length) out.push("- Attention : filtres non appliqués à cette vue figée : " + R.ignored.join(", "));
  out.push("", "**Chiffres**");
  for (const k of R.kpis || []) out.push("- " + k.title + " : " + [k.value, k.sub, k.ratio_label && !k.ratio_label.startsWith("—") ? k.ratio_label : ""].filter(Boolean).join(" · "));
  const note = (f) => (F[f] && F[f].note ? " (" + F[f].note + ")" : "");
  top("Sites touchés", ((F.vhost || {}).rows || []).filter((r) => r.v !== NO_VHOST), (r) => mdCode(r.v) + part(r) + (r.cls && r.cls[3] ? " · 5xx " + pct(r.cls[3] / r.n) : ""));
  top("Bots et User-Agents (" + unverShort() + ")", (F.bot || {}).rows || [], (r) => mdCode(r.v) + " " + r.cls + part(r));
  top("Codes HTTP", (F.status || {}).rows || [], (r) => mdCode(r.v) + part(r), 6);
  top("Pages les plus appelées" + note("uri"), (F.uri || {}).rows || [], (r) => mdCode(r.v) + part(r));
  top("IP / réseaux" + note("ip"), (F.ip || {}).rows || [], (r) => mdCode(r.v) + part(r) + (WHO.has(r.v) ? " · " + mdCode(whoLabel(r.v)) : ""));
  const p = probesSeen();
  if (p && p.n) {
    top("Sondes de chemins sensibles : " + nf(p.n) + " req, " + (p.ips_capped ? "≥ " : "") + nf(p.ips) + " IP, " + nf(p.ok) + " en 2xx" + (R.sensitive ? "" : " (toute la période)"), topProbes(),
      (h) => mdCode(h.v) + " : " + nf(h.n) + " req" + (h.ok ? " · **" + nf(h.ok) + " en 2xx" + (h.secret ? ", fuite à vérifier" : "") + "**" : " · aucun 2xx"));
  }
  const acts = (R.actions || []).filter((a) => !(UI.mask_ip && a.id.includes("ip"))), a = acts[0];
  if (a && tot.n) {
    const t = a.tabs.find((x) => x.name === defaultTab(a)), check = a.tabs.find((x) => x.name === "Vérifier");
    out.push("", "**Mitigation proposée, à valider avant application : " + a.title.replace(/[`*_[\]<>|@]/g, " ") + "**", ...mdBlock(t.code));
    if (check && check !== t) out.push("Vérifier dans les logs :", ...mdBlock(check.code));
    if (a.test && a.test !== t.code && !(check && check.code === a.test)) out.push("Tester :", ...mdBlock(a.test));
    if (a.rollback && a.rollback !== "—") out.push("Retour arrière : " + mdCode(a.rollback));
    if (a.warning) out.push("", "Attention : " + a.warning.replace(/[`*_[\]<>|@]/g, " "));
  }
  out.push("", "logpeek " + D.version + " · chiffres issus des access logs, lecture seule");
  const text = out.join("\n") + "\n";
  return UI.mask_ip ? maskIps(text) : text;
}
function copyPostmortem() { if (R) copy(postmortem(), "post-mortem Markdown"); }
function reloadLogs() { const f = $("refresh-form"); if (f) f.requestSubmit(); else toast("◆ Relecture : UI locale seulement"); }

// ------------------------------------------------------------------ recherche (/) et suggestions
const input = $("q"), sugg = $("sugg");
let suggItems = [], suggSel = -1, suggTimer = 0;
function localCandidates(text) {
  const t = text.toLowerCase(), out = [];
  const add = (dim, v) => { if (String(v).toLowerCase().includes(t) && !out.some((o) => o.dim === dim && o.v === v)) out.push({dim, v}); };
  for (const c of UI.classes || []) add("cls", c);
  add("cls", "bot-*"); add("cls", "human-*");
  if (probesSeen() && !R.local) for (const v of Object.keys(PROBE_LABEL)) if (("sondes " + PROBE_LABEL[v]).includes(t)) out.push({dim: "probe", v});
  for (const s of ["2xx", "3xx", "4xx", "5xx", "404", "429", "444", "499", "502", "503", "504"]) add("status", s);
  const F = R && R.facets || {};
  for (const r of (F.vhost || {}).rows || []) add("vhost", r.v);
  for (const r of (F.bot || {}).rows || []) { add("fam", r.fam); if (!r.famOnly) add("agent", r.v); }
  for (const r of (F.uri || {}).rows || []) add("uri", r.v);
  for (const r of (F.ip || {}).rows || []) add("ip", r.v);
  return out.slice(0, 30);
}
function showSugg(items) {
  suggItems = items; suggSel = items.length ? 0 : -1;
  sugg.replaceChildren();
  items.forEach((it, k) => {
    const b = btn(null, null, (ev) => pick(k, ev.altKey));
    b.append(el("span", "d", DIM_LABEL[it.dim]), el("span", null, valLabel(it.dim, it.v)));
    b.setAttribute("role", "option"); b.setAttribute("aria-selected", String(k === suggSel));
    b.tabIndex = -1; sugg.append(b);
  });
  sugg.hidden = !items.length;
}
function moveSugg(d) {
  if (!suggItems.length) return;
  suggSel = (suggSel + d + suggItems.length) % suggItems.length;
  [...sugg.children].forEach((b, k) => b.setAttribute("aria-selected", String(k === suggSel)));
}
function pick(k, neg) {
  const it = suggItems[k];
  if (!it) return;
  input.value = ""; showSugg([]);
  addFilter(it.dim, it.v, neg);
}
input.addEventListener("input", () => {
  const text = input.value.trim();
  clearTimeout(suggTimer);
  if (!text) { showSugg([]); return; }
  const local = localCandidates(text);
  showSugg(local);
  if (MODE === "live" && !UI.disabled && text.length >= 2) {
    suggTimer = setTimeout(async () => {
      const more = [];
      for (const facet of ["vhost", "agent", "uri", "ip"]) {
        try {
          const r = await fetch("/api/values?facet=" + facet + "&prefix=" + encodeURIComponent(text), {headers: {"X-Logpeek": "1"}, credentials: "same-origin"});
          if (r.ok) for (const v of (await r.json()).values) more.push({dim: facet, v});
        } catch (e) { /* hors ligne : suggestions locales seulement */ }
      }
      if (input.value.trim() !== text) return;
      const merged = [...local];
      for (const m of more) if (!merged.some((o) => o.dim === m.dim && o.v === m.v)) merged.push(m);
      showSugg(merged.slice(0, 40));
    }, 120);
  }
});
input.addEventListener("keydown", (ev) => {
  if (ev.key === "ArrowDown") { ev.preventDefault(); moveSugg(1); }
  else if (ev.key === "ArrowUp") { ev.preventDefault(); moveSugg(-1); }
  else if (ev.key === "Enter") {
    ev.preventDefault();
    if (suggSel >= 0) pick(suggSel, ev.altKey);
    else if (input.value.trim()) { const text = input.value.trim().slice(0, 128); input.value = ""; commit(() => { st.q = text; dropOrder("q"); order.push("q"); }); }
  }
});
input.addEventListener("blur", () => setTimeout(() => { if (document.activeElement !== input) sugg.hidden = true; }, 150));
$("clear").addEventListener("click", clearAll);
const exportForm = $("export-form");
if (exportForm) exportForm.addEventListener("submit", () => {
  for (const old of exportForm.querySelectorAll("input")) old.remove();
  for (const [k, v] of new URLSearchParams(qsOf(st))) { const i = el("input"); i.type = "hidden"; i.name = k; i.value = v; exportForm.append(i); }
});

// ------------------------------------------------------------------ Mod+K : actions et aide
const KEYMAP = [
  {keys: "/", label: "Rechercher / ajouter un filtre", run: () => { input.focus(); input.select(); }},
  {keys: "↵", label: "Inclure la ligne focalisée · sinon isoler le verdict", run: isolate},
  {keys: "- · Alt+↵", label: "Exclure la ligne focalisée", run: () => excludeFocused()},
  {keys: "↑ ↓ · ← →", label: "Se déplacer dans une facette · entre facettes"},
  {keys: "w", label: "Qui possède l'IP focalisée ? (registre officiel)", run: () => whoisFocused()},
  {keys: "i", label: "Inverser le chip focalisé (+ ⇄ −)", run: () => invertFocused()},
  {keys: "Esc", label: "Reculer d'une couche (panneau, recherche, dernier chip)", run: () => escLayer()},
  {keys: IS_MAC ? "⌘Esc" : "⇧Esc", label: "Tout effacer", run: clearAll},
  {keys: MODK + "+Z", label: "Annuler", run: undo},
  {keys: "1–9 · 0", label: "Aller au pic N · tout", run: null},
  {keys: "c", label: "Copier la mitigation", run: () => copyPrimary()},
  {keys: MODK + "+⇧L", label: "Copier la vérification zgrep", run: copyZgrep},
  {keys: MODK + "+⇧M", label: "Copier le post-mortem Markdown (ticket Linear, Jira, Slack)", run: copyPostmortem},
  {keys: "r", label: "Relire (UI locale)", run: reloadLogs},
  {keys: "l", label: "Échantillon de lignes brutes (commande, 10 lignes)", run: openSample},
  {keys: MODK + "+K", label: "Actions et aide", run: null},
];
let palSel = 0, palItems = [];
function paletteItems(text) {
  const items = KEYMAP.filter((k) => k.run).map((k) => ({label: k.label, keys: k.keys, run: k.run}));
  items.push({label: sortBy === "base" ? "Trier les facettes par volume" : "Trier les facettes par ×baseline", keys: "", run: () => { sortBy = sortBy === "base" ? "n" : "base"; renderFacets(); }});
  peaksShown().slice(0, 9).forEach((p, k) => items.push({label: "Aller au pic " + (k + 1) + " · " + p.label, keys: String(k + 1), run: () => setTime(p.a, p.b)}));
  for (const a of R && R.actions || []) items.push({label: "Mitigation : " + a.title, keys: a === primary() ? "c" : "", run: () => togglePanel(a)});
  const t = text.toLowerCase();
  return items.filter((i) => !t || i.label.toLowerCase().includes(t));
}
function togglePalette() {
  const p = $("palette");
  if (!p.hidden) { p.hidden = true; return; }
  p.replaceChildren();
  const inp = el("input"); inp.type = "search"; inp.placeholder = "Action…"; inp.setAttribute("aria-label", "Rechercher une action");
  const list = el("div", "list");
  const help = el("div", "note", "Touches seules inactives pendant la saisie · aucune navigation hjkl · Alt+clic jamais seul (bouton − visible)");
  const fill = () => {
    palItems = paletteItems(inp.value); palSel = Math.min(palSel, Math.max(0, palItems.length - 1));
    list.replaceChildren(...palItems.map((it, k) => { const b = btn(null, null, () => runPal(k)); b.append(el("span", null, it.label), el("kbd", null, it.keys || "↵")); b.setAttribute("aria-selected", String(k === palSel)); b.tabIndex = -1; return b; }));
  };
  inp.addEventListener("input", () => { palSel = 0; fill(); });
  inp.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") { ev.preventDefault(); palSel = (palSel + (ev.key === "ArrowDown" ? 1 : -1) + palItems.length) % Math.max(1, palItems.length); fill(); }
    else if (ev.key === "Enter") { ev.preventDefault(); runPal(palSel); }
  });
  p.append(inp, list, help); p.hidden = false; fill(); inp.focus();
}
function runPal(k) { const it = palItems[k]; $("palette").hidden = true; if (it && it.run) it.run(); }

// ------------------------------------------------------------------ clavier (AZERTY sans Vim, Item 32)
function focusedRow() { const a = document.activeElement; return a && a.classList && a.classList.contains("fv") ? a : null; }
function excludeFocused() { const f = focusedRow(); if (f) addFilter(f.dataset.dim, f.dataset.val, true); }
function whoisFocused() {
  const f = focusedRow(), b = f && f.dataset.dim === "ip" ? f.parentNode.querySelector(".who") : document.querySelector("#facets .who");
  if (b) { if (!f) b.focus(); askWhois(b.dataset.ip); } else toast("◆ Pas d'IP dans cette vue");
}
function invertFocused() {
  const a = document.activeElement, chip = a && a.closest ? a.closest(".fchip") : null;
  if (chip && chip.dataset.dim) { invertDim(chip.dataset.side, chip.dataset.dim); return; }
  const last = [...order].reverse().find((k) => k.includes("|"));
  if (last) { const [side, dim] = last.split("|"); invertDim(side, dim); }
}
function escLayer() {
  if (!$("palette").hidden) { $("palette").hidden = true; return; }
  if (who) { closeWhois(); return; }
  if (panelState) { togglePanel(); return; }
  if (document.activeElement === input) {
    if (input.value) { input.value = ""; showSugg([]); return; }
    input.blur(); return;
  }
  removeLast();
}
function moveFocus(ev) {
  const cur = focusedRow();
  const cards = [...document.querySelectorAll("#facets .facet")];
  if (!cur) { if (ev.key === "ArrowDown" || ev.key === "ArrowRight") { const f = document.querySelector("#facets .fv"); if (f) { ev.preventDefault(); f.focus(); } } return; }
  ev.preventDefault();
  const card = cur.closest(".facet"), rows = [...card.querySelectorAll(".fv")], i = rows.indexOf(cur);
  if (ev.key === "ArrowDown" && rows[i + 1]) rows[i + 1].focus();
  else if (ev.key === "ArrowUp" && rows[i - 1]) rows[i - 1].focus();
  else if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") {
    const c = cards[cards.indexOf(card) + (ev.key === "ArrowRight" ? 1 : -1)];
    const t = c && c.querySelector(".fv"); if (t) t.focus();
  }
}
document.addEventListener("keydown", (ev) => {
  const mod = IS_MAC ? ev.metaKey : ev.ctrlKey;
  const key = ev.key || "", lower = key.toLowerCase();
  const typing = isTyping(ev.target);
  if (mod && !ev.altKey && !ev.shiftKey && lower === "k") { ev.preventDefault(); togglePalette(); return; }
  if (key === "Escape") {
    if (ev.shiftKey || (IS_MAC && ev.metaKey)) { ev.preventDefault(); clearAll(); return; }
    if (typing && ev.target !== input) { if (!$("palette").hidden) { $("palette").hidden = true; ev.preventDefault(); } return; }
    ev.preventDefault(); escLayer(); return;
  }
  if (mod && ev.shiftKey && !ev.altKey && lower === "l") { ev.preventDefault(); copyZgrep(); return; }
  if (mod && ev.shiftKey && !ev.altKey && lower === "m") { ev.preventDefault(); copyPostmortem(); return; }
  if (typing) return;                                   // touches seules neutralisées pendant la saisie
  if (mod && !ev.shiftKey && !ev.altKey && lower === "z") { ev.preventDefault(); undo(); return; }
  if (mod || (ev.altKey && key !== "Enter") || !$("palette").hidden) return;
  if (key === "Enter") {
    if (ev.altKey) { ev.preventDefault(); excludeFocused(); return; }
    if (!document.activeElement || document.activeElement === document.body) { ev.preventDefault(); isolate(); }
    return;
  }
  if (key.startsWith("Arrow") && ev.target !== svg) { moveFocus(ev); return; }
  const digit = /^(?:Digit|Numpad)([0-9])$/.exec(ev.code || "");    // event.code : sans ⇧ en AZERTY
  if (digit) {
    ev.preventDefault();
    const k = +digit[1];
    if (k === 0) clearTime();
    else { const p = peaksShown()[k - 1]; if (p) setTime(p.a, p.b); else toast("◆ Pas de pic " + k); }
    return;
  }
  if (key === "/") { ev.preventDefault(); input.focus(); input.select(); return; }
  if (key === "-") { ev.preventDefault(); excludeFocused(); return; }
  if (key === "c") { ev.preventDefault(); copyPrimary(); return; }
  if (key === "w") { ev.preventDefault(); whoisFocused(); return; }
  if (key === "i") { ev.preventDefault(); invertFocused(); return; }
  if (key === "r") { ev.preventDefault(); reloadLogs(); return; }
  if (key === "l") { ev.preventDefault(); openSample(); }
});

// ------------------------------------------------------------------ démarrage
if (IS_MAC && $("modk")) $("modk").textContent = "⌘K";
$("pm-btn").addEventListener("click", copyPostmortem);
const legend = $("legend");
HCLS.slice(0, 4).forEach((c, k) => { const i = el("i"); i.style.background = HCOL[k]; legend.append(el("span", null, i, c)); });
{ const i = el("i"); i.style.background = "rgb(185 153 199 / 0.28)"; legend.append(el("span", null, i, "trafic total")); }
if (!loadHash()) {
  const view = UI.view;
  if (view && view.window && view.window.selected) { st.from = view.window.from; st.to = view.window.to; order = ["time"]; }
  else {
    const first = (D.peaks || []).find((p) => p.id === D.verdict.peak);      // D9 : pire pic pré-sélectionné
    if (first) { st.from = tsOf(first.a); st.to = tsOf(first.b + 1); order = ["time"]; }
  }
  saveHash();
}
refresh();
let rz = 0;
new ResizeObserver(() => { cancelAnimationFrame(rz); rz = requestAnimationFrame(() => { if (R) draw(); }); }).observe($("tl"));
})();
"""


# --------------------------------------------------------------------------- écran d'accueil (logpeek sans argument)

def render_home(*, nonce: str, csrf: str, error: str | None = None, current: bool = False, cwd: str = "") -> str:
    """Accueil « 3 cartes » : démo en 1 clic, fichier / dossier local, serveur SSH (lecture seule).

    Aucun flag à connaître : chaque carte poste vers l'UI locale (cookie ``SameSite=Strict`` + jeton CSRF).
    ``cwd`` sert seulement à mémoriser un chemin relatif en absolu dans les sources récentes (``localStorage``).
    """
    from . import __version__
    token = _e(csrf)
    flash = (f'<div class="flash" role="alert"><b>✕ Lecture impossible.</b> {_e(error)}</div>' if error else "")
    back = ('<a class="btn ghost" href="/">← Revenir à l\'analyse</a>' if current else "")
    body = f"""
<header class="htop">{BRAND}<span class="grow"></span>{back}</header>
<main class="home">
  <h1>Qu'est-ce qui brûle sur ton serveur&nbsp;?</h1>
  <p class="lede">Choisis une source. Lecture seule&nbsp;: rien n'est modifié, tes logs ne quittent pas ta machine.</p>
  {flash}
  <div class="cards">
    <section class="hcard demo" id="card-1" aria-labelledby="t1">
      <p class="eyebrow"><span class="num">1</span>Sans risque · 1 clic</p>
      <h2 id="t1">Tester avec une démo</h2>
      <p class="desc">Des bots Meta aspirent une boutique&nbsp;: 502 et 499 en rafale. 9&nbsp;500 lignes fictives,
        générées ici.</p>
      <form method="post" action="/load" class="go" data-busy="Génération de l'incident…">
        <input type="hidden" name="csrf" value="{token}"><input type="hidden" name="kind" value="demo">
        <button type="submit" class="btn primary big" id="demo-btn" autofocus>Lancer la démo <kbd>↵</kbd></button>
      </form>
      <p class="path"><span class="dim">Parcours</span> vhost → Meta → 5xx → règle</p>
      <p class="cmd">logpeek --demo</p>
    </section>
    <section class="hcard" id="card-2" aria-labelledby="t2">
      <p class="eyebrow"><span class="num">2</span>Fichier local</p>
      <h2 id="t2">Fichier ou dossier</h2>
      <form method="post" action="/load" class="go row" data-busy="Lecture…">
        <input type="hidden" name="csrf" value="{token}"><input type="hidden" name="kind" value="path">
        <div class="field">
          <input name="value" id="path" type="text" required maxlength="1024" placeholder="/var/log/nginx/"
            autocomplete="off" autocapitalize="off" spellcheck="false" role="combobox" aria-expanded="false"
            aria-controls="comp-list" aria-autocomplete="list" data-cwd="{_e(cwd)}"
            aria-label="Chemin d'un fichier ou d'un dossier de logs, Tab pour compléter">
          <div class="comp" id="comp" hidden><div id="comp-list" role="listbox" aria-label="Suggestions"></div>
            <p class="comp-foot" id="comp-foot"></p></div>
        </div>
        <button type="submit" class="btn">Analyser</button>
      </form>
      <label class="drop" id="drop" tabindex="-1">
        <input type="file" id="file" multiple accept=".log,.gz,.txt,.1,.2,.3" hidden>
        <span class="dz-main">ou glisse un <b>.log</b> / <b>.gz</b> ici</span>
        <span class="dz-sub"><u>parcourir</u> · 256&nbsp;Mo max</span>
      </label>
      <p class="cmd">logpeek /var/log/nginx/</p>
    </section>
    <section class="hcard" id="card-3" aria-labelledby="t3">
      <p class="eyebrow"><span class="num">3</span>À distance</p>
      <h2 id="t3">Serveur SSH <span class="ro">lecture seule</span></h2>
      <form method="post" action="/load" class="go row" data-busy="Lecture SSH (bridée 5 Mo/s)…">
        <input type="hidden" name="csrf" value="{token}"><input type="hidden" name="kind" value="ssh">
        <div class="field"><input name="value" id="ssh" type="text" required maxlength="1024"
          placeholder="web1:/var/log/nginx/" autocomplete="off" autocapitalize="off" spellcheck="false"
          title="user@serveur:/var/log/nginx/access.log*" aria-label="Source SSH : user@serveur:/chemin"></div>
        <button type="submit" class="btn">Analyser</button>
      </form>
      <p class="guard">Alias <code>~/.ssh/config</code> ou <code>user@serveur:/chemin</code>.</p>
      <p class="guard">Prod protégée&nbsp;: <code>nice</code>/<code>ionice</code>, bridé 5&nbsp;Mo/s, zéro
        décompression distante, rien d'installé.</p>
      <p class="cmd">logpeek web1:/var/log/nginx/</p>
    </section>
  </div>
  <nav class="recents" id="recents" aria-label="Sources récentes" hidden></nav>
  <p class="status" id="status" role="status" aria-live="polite"></p>
</main>
<footer class="hfoot">logpeek {_e(__version__)} · 127.0.0.1 uniquement · <kbd>1</kbd> <kbd>2</kbd> <kbd>3</kbd> choisir une carte
  · <kbd>↵</kbd> lancer</footer>
<input type="hidden" id="csrf" value="{token}">"""
    return f"""<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{_e(csp(nonce, forms=True, connect=True))}">
<meta name="referrer" content="same-origin">
<meta name="color-scheme" content="dark">
{FAVICON}
<title>logpeek · accueil</title>
<style nonce="{_e(nonce)}">{_CSS}{_HOME_CSS}</style>
</head>
<body class="home-body">
<div class="wrap">
{body}
</div>
<script nonce="{_e(nonce)}">{_HOME_JS}</script>
</body>
</html>
"""


_HOME_CSS = """
.home-body .wrap{max-width:1180px;min-height:100vh;display:flex;flex-direction:column;padding:18px 28px 22px}
.htop{display:flex;align-items:center;min-height:36px}
.home{flex:1;display:flex;flex-direction:column;justify-content:center;padding:2vh 0 6vh}
.home h1{font:800 clamp(30px,4.2vw,46px)/1.05 var(--font-display);letter-spacing:-.03em;margin:0}
.lede{color:var(--text-soft);font-size:16px;margin:12px 0 0;max-width:75ch}
.flash{margin:18px 0 0;padding:9px 14px;border:1px solid var(--crit);border-left-width:3px;border-radius:10px;
color:var(--text);background:var(--ink-raised);font-size:14px}
.flash b{color:var(--crit)}
.cards{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.25fr) minmax(0,1fr);gap:16px;margin-top:30px}
@media (max-width:900px){.cards{grid-template-columns:minmax(0,1fr)}}
.hcard{display:flex;flex-direction:column;gap:12px;min-width:0;background:var(--ink-raised);border:1px solid var(--line);
border-radius:var(--radius);padding:20px 20px 16px;transition:border-color .15s var(--ease)}
.hcard:hover,.hcard:focus-within{border-color:var(--line-strong)}
.hcard.demo{border-color:var(--line-strong);background:var(--ink-high)}
.hcard.demo:focus-within{border-color:var(--orange)}
.hcard.busy{opacity:.7}
.eyebrow{display:flex;align-items:center;gap:8px;margin:0;font:600 11px var(--font-sans);letter-spacing:.09em;
text-transform:uppercase;color:var(--muted)}
.num{display:inline-grid;place-items:center;width:20px;height:20px;border:1px solid var(--line-strong);border-radius:6px;
font:700 11px var(--font-mono);color:var(--text-soft);letter-spacing:0}
.demo .num{border-color:var(--orange);color:var(--orange-hover)}
.hcard h2{font:700 21px/1.2 var(--font-display);letter-spacing:-.01em;margin:0;text-transform:none;color:var(--text)}
.ro{font:600 11px var(--font-sans);color:var(--mauve-light);border:1px solid var(--line-strong);border-radius:999px;
padding:1px 8px;vertical-align:3px;letter-spacing:.02em;white-space:nowrap}
.desc{margin:0;color:var(--text-soft);font-size:14.5px;line-height:1.5}
.go{margin:0}
.go.row{position:relative;display:flex;gap:8px}
.field{flex:1;min-width:0}
.go input[type=text]{width:100%;font:13px var(--font-mono);color:var(--text);background:var(--ink);
border:1px solid var(--line-strong);border-radius:8px;padding:8px 10px}
.go input[type=text]::placeholder{color:var(--muted);opacity:1}
.go input[type=text]:focus{outline:2px solid var(--mauve-light);outline-offset:1px}
.comp{position:absolute;left:0;right:0;top:calc(100% + 6px);z-index:10;background:var(--ink-high);
border:1px solid var(--line-strong);border-radius:10px;overflow:hidden}
#comp-list{max-height:224px;overflow:auto;padding:4px;overscroll-behavior:contain}
.opt{display:flex;align-items:center;padding:0 9px;height:27px;border-radius:6px;cursor:pointer;font:12.5px var(--font-mono);
color:var(--text-soft);white-space:nowrap;scroll-margin:4px}
.opt span{overflow:hidden;text-overflow:ellipsis}
.opt.dir{color:var(--text)}
.opt.dir::after{content:"dossier";margin-left:auto;padding-left:12px;font:11px var(--font-sans);color:var(--muted)}
.opt:hover{background:var(--ink-raised)}
.opt[aria-selected=true]{background:var(--mauve);color:var(--text)}
.opt[aria-selected=true]::after{color:var(--text)}
.comp-foot{margin:0;padding:6px 12px;border-top:1px solid var(--line);font-size:11.5px;color:var(--muted)}
.comp-foot kbd{margin-left:0}
.recents{display:flex;align-items:center;gap:8px;margin-top:18px;min-width:0}
.recents[hidden]{display:none}
.recents .lab{font:600 11px var(--font-sans);letter-spacing:.09em;text-transform:uppercase;color:var(--muted)}
.recents .re{all:unset;box-sizing:border-box;min-width:0;max-width:300px;cursor:pointer;padding:4px 10px;border:1px solid var(--line-strong);
border-radius:8px;font:12.5px var(--font-mono);color:var(--text-soft);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.recents .re:hover{border-color:var(--mauve-light);color:var(--text)}
.recents button:focus-visible{outline:2px solid var(--mauve-light);outline-offset:2px}
.recents .forget{all:unset;flex:none;cursor:pointer;font-size:12px;color:var(--muted);padding:4px;border-radius:4px}
.recents .forget:hover{color:var(--text)}
@media (max-width:900px){.recents{flex-wrap:wrap}}
.btn.big{font-size:15px;padding:10px 18px;border-radius:10px}
.go .btn{padding:7px 14px;font-size:13.5px}
.go .btn.big{padding:10px 18px;font-size:15px}
.drop{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;flex:1;min-height:76px;padding:10px;
border:1px dashed var(--line-strong);border-radius:10px;cursor:pointer;text-align:center;background:var(--ink);
transition:border-color .15s var(--ease),background .15s var(--ease)}
.drop:hover,.drop.over{border-color:var(--mauve-light);background:var(--ink-high)}
.dz-main{font-size:14px}
.dz-sub{font-size:12.5px;color:var(--muted)}
.path{margin:0;font-size:12.5px;color:var(--text-soft)}
.path .dim{color:var(--muted);margin-right:6px}
.guard{margin:0;font-size:13px;color:var(--text-soft);line-height:1.5}
.guard code{font:12px var(--font-mono);color:var(--mauve-light)}
.cmd{margin:auto 0 0;padding-top:10px;border-top:1px solid var(--line);font:12px var(--font-mono);color:var(--muted)}
.cmd::before{content:"$ ";color:var(--mauve-light)}
.status{min-height:20px;margin:18px 0 0;color:var(--text-soft);font-size:14px}
.status.err{color:var(--crit)}
.hfoot{color:var(--muted);font-size:12px}
"""

_HOME_JS = r"""
(() => {
"use strict";
const $ = (id) => document.getElementById(id);
const status = $("status"), csrf = $("csrf").value;
function say(text, err) { status.textContent = text; status.classList.toggle("err", !!err); }
function busy(card, text) {
  for (const b of document.querySelectorAll("button, input")) b.disabled = true;
  if (card) card.classList.add("busy");
  say(text);
}
window.addEventListener("pageshow", (ev) => { if (ev.persisted) location.reload(); });      // retour arrière : champs réactivés

// ------------------------------------------------------------------ sources récentes (ce navigateur seulement)
const RECENT = "logpeek.recents", PENDING = "logpeek.pending", field = $("path"), ssh = $("ssh");
function stored(key) { try { return JSON.parse(localStorage.getItem(key)); } catch (e) { return null; } }
function store(key, value) { try { if (value === null) localStorage.removeItem(key); else localStorage.setItem(key, JSON.stringify(value)); } catch (e) { /* stockage refusé : pas de récents */ } }
const valid = (r) => !!r && (r.kind === "path" || r.kind === "ssh") && typeof r.value === "string" && r.value.length > 0 && r.value.length <= 1024;
const recents = () => { const l = stored(RECENT); return Array.isArray(l) ? l.filter(valid).slice(0, 5) : []; };
function remember(form) {
  const kind = form.elements.kind.value;
  if (kind === "demo") return;
  let value = form.elements.value.value.trim();
  if (kind === "path" && !/^[/~]/.test(value) && field.dataset.cwd) value = field.dataset.cwd.replace(/\/$/, "") + "/" + value.replace(/^\.\//, "");
  store(PENDING, {kind, value});           // confirmé au prochain accueil, si la lecture a réussi
}
{
  const last = stored(PENDING);
  if (valid(last) && !document.querySelector(".flash")) store(RECENT, [last, ...recents().filter((r) => r.kind !== last.kind || r.value !== last.value)].slice(0, 5));
  store(PENDING, null);
}
function renderRecents() {
  const box = $("recents"), list = recents();
  box.replaceChildren(); box.hidden = !list.length;
  if (!list.length) return;
  const lab = document.createElement("span"); lab.className = "lab"; lab.textContent = "Récents"; box.append(lab);
  for (const r of list) {
    const b = document.createElement("button"); b.type = "button"; b.className = "re"; b.textContent = r.value.length > 38 ? r.value.slice(0, 13) + "…" + r.value.slice(-24) : r.value; b.title = "Relancer " + r.value;
    b.addEventListener("click", () => { const input = r.kind === "ssh" ? ssh : field; input.value = r.value; input.form.requestSubmit(); });
    box.append(b);
  }
  const f = document.createElement("button"); f.type = "button"; f.className = "forget"; f.textContent = "Oublier";
  f.title = "Effacer cette liste (elle n'existe que dans ce navigateur)";
  f.addEventListener("click", () => { store(RECENT, null); renderRecents(); }); box.append(f);
}
renderRecents();

// ------------------------------------------------------------------ autocomplétion façon shell (Tab)
const comp = $("comp"), compList = $("comp-list");
let found = null, sel = -1, compSeq = 0, compTimer = 0, dismissed = false;     // dismissed : fermé par Esc, Tab redevient natif
function closeComp() { comp.hidden = true; sel = -1; field.setAttribute("aria-expanded", "false"); field.removeAttribute("aria-activedescendant"); }
function paintSel() {
  [...compList.children].forEach((o, k) => { o.setAttribute("aria-selected", String(k === sel)); if (k === sel) o.scrollIntoView({block: "nearest"}); });
  if (sel >= 0) field.setAttribute("aria-activedescendant", "opt-" + sel); else field.removeAttribute("aria-activedescendant");
}
function renderComp() {
  const items = found.items, only = items.length === 1 && items[0].path === found.prefix;
  if (dismissed || document.activeElement !== field || only || (!items.length && !found.prefix)) { closeComp(); return; }
  compList.replaceChildren(...items.map((it, k) => {
    const o = document.createElement("div"), t = document.createElement("span");
    o.className = "opt" + (it.dir ? " dir" : ""); o.id = "opt-" + k; o.setAttribute("role", "option"); t.textContent = it.name; o.title = it.path; o.append(t);
    o.addEventListener("click", () => accept(k));
    return o;
  }));
  const foot = $("comp-foot"), key = (k, t) => { const e = document.createElement("kbd"); e.textContent = k; foot.append(e, " " + t + "  "); };
  foot.replaceChildren();
  if (!items.length) foot.textContent = "Aucun dossier ni log lisible à cet endroit";
  else { key("Tab", "compléter"); key("↑↓", "choisir"); key("Esc", "fermer"); if (found.more) foot.append("+ " + found.more + " autres"); }
  comp.hidden = false; field.setAttribute("aria-expanded", "true"); paintSel();
}
async function fetchComp() {
  clearTimeout(compTimer);
  const value = field.value, my = ++compSeq;
  let data = null;
  try {
    const res = await fetch("/api/complete?prefix=" + encodeURIComponent(value), {headers: {"X-Logpeek": "1"}, credentials: "same-origin", cache: "no-store"});
    if (res.ok) data = await res.json();
  } catch (e) { data = null; }
  if (my !== compSeq || field.value !== value) return false;
  if (!data) { found = null; closeComp(); return false; }
  found = data; sel = -1; renderComp();
  return true;
}
function setPath(value) { sel = -1; field.value = value; field.setSelectionRange(value.length, value.length); field.scrollLeft = field.scrollWidth; dismissed = false; return fetchComp(); }
function accept(k) { const it = found && found.items[k]; if (it) { field.focus(); setPath(it.path); } }
const canAdvance = () => found.common !== field.value || found.items.length > 1;
function advance() { if (found.common !== field.value) setPath(found.common); else { sel = 0; paintSel(); } }
function moveSel(d) { const n = found.items.length; sel = sel < 0 ? (d > 0 ? 0 : n - 1) : (sel + d + n) % n; paintSel(); }
comp.addEventListener("pointerdown", (ev) => ev.preventDefault());          // le champ garde le focus
field.addEventListener("input", () => { dismissed = false; sel = -1; clearTimeout(compTimer); compTimer = setTimeout(fetchComp, 50); });
field.addEventListener("focus", () => { if (!dismissed) fetchComp(); });
field.addEventListener("blur", () => { clearTimeout(compTimer); closeComp(); dismissed = false; });
field.addEventListener("keydown", (ev) => {
  if (ev.ctrlKey || ev.metaKey || ev.altKey || ev.shiftKey || ev.isComposing) return;
  if (ev.key === "Tab") {
    if (sel >= 0) { ev.preventDefault(); accept(sel); return; }
    if (!field.value || dismissed) return;                                   // rien à compléter : Tab change de champ
    if (found && found.prefix === field.value) { if (canAdvance()) { ev.preventDefault(); advance(); } return; }
    ev.preventDefault();                                                    // frappe plus rapide que la réponse
    fetchComp().then((ok) => { if (ok && canAdvance()) advance(); });
  } else if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
    ev.preventDefault();
    const d = ev.key === "ArrowDown" ? 1 : -1;
    if (comp.hidden) { dismissed = false; fetchComp(); }
    else if (found && found.prefix === field.value) { if (found.items.length) moveSel(d); }
    else fetchComp().then((ok) => { if (ok && !comp.hidden && found.items.length) moveSel(d); });      // liste périmée : la rafraîchir d'abord
  } else if (ev.key === "Enter" && sel >= 0) { ev.preventDefault(); accept(sel); }
  else if (ev.key === "Escape" && !comp.hidden) { ev.preventDefault(); dismissed = true; closeComp(); }
});

for (const f of document.querySelectorAll("form.go")) {
  f.addEventListener("submit", () => { remember(f); setTimeout(() => busy(f.closest(".hcard"), f.dataset.busy || "Lecture…"), 0); });
}
const OK = /^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/, EXT = /(\.log|\.txt|\.gz|\.log\.\d{1,3})$/i;
async function upload(files) {
  files = [...files];
  if (!files.length) return;
  for (const f of files) if (!OK.test(f.name) || !EXT.test(f.name)) { say("✕ " + f.name + " : .log, .gz ou .txt seulement (nom sans espace)", true); return; }
  const total = files.reduce((s, f) => s + f.size, 0);
  if (total > 256 * 1024 * 1024) { say("✕ Plus de 256 Mo : indique plutôt le chemin dans le champ", true); return; }
  busy($("card-2"), "Envoi local de " + files.length + " fichier" + (files.length > 1 ? "s" : "") + "…");
  for (let k = 0; k < files.length; k++) {
    let res, data;
    try {
      res = await fetch("/upload", {method: "POST", body: files[k], credentials: "same-origin", headers: {
        "Content-Type": "application/octet-stream", "X-Logpeek": "1", "X-Logpeek-Csrf": csrf,
        "X-Logpeek-Name": encodeURIComponent(files[k].name), "X-Logpeek-Batch": (k + 1) + "/" + files.length}});
      data = await res.json();
    } catch (e) { data = {error: "UI locale injoignable"}; res = {ok: false}; }
    if (!res.ok) { say("✕ " + (data.error || "envoi refusé"), true); setTimeout(() => location.reload(), 2600); return; }
    if (data.next) { location.href = data.next; return; }
  }
}
const drop = $("drop"), file = $("file");
file.addEventListener("change", () => upload(file.files));
for (const ev of ["dragenter", "dragover"]) drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); });
for (const ev of ["dragleave", "drop"]) drop.addEventListener(ev, () => drop.classList.remove("over"));
drop.addEventListener("drop", (e) => { e.preventDefault(); upload(e.dataTransfer.files); });
document.addEventListener("dragover", (e) => e.preventDefault());
document.addEventListener("drop", (e) => { e.preventDefault(); if (e.target.closest && !e.target.closest("#drop")) upload(e.dataTransfer.files); });
document.addEventListener("keydown", (ev) => {
  const t = ev.target;
  if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA") || ev.ctrlKey || ev.metaKey || ev.altKey) return;
  const d = /^(?:Digit|Numpad)([1-3])$/.exec(ev.code || "");          // event.code : sans ⇧ en AZERTY
  if (!d) return;
  ev.preventDefault();
  const card = $("card-" + d[1]);
  const target = card.querySelector("#demo-btn") || card.querySelector("input[type=text]");
  if (target) target.focus();
});
})();
"""
