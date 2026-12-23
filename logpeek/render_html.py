"""Rendu HTML autonome : UI locale « zéro friction » et rapport exporté (même moteur JS, aucune ressource externe).

Écran « 2 secondes » : titre et bloc « À regarder » (tous les logs chargés, stables quand on filtre, voir ``watch.py``) +
barre sticky de filtres en chips ``+`` / ``−`` + cause probable de la vue + 4 KPI (valeur · % du global · ×baseline) + timeline à silhouette fantôme (total en fond, trafic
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
import os
import re
import time
from functools import lru_cache

from . import thresholds
from .analyzer import LIMITS, period
from .classify import CLASSES, NON_HUMAN, UNVERIFIED
from .presence import SCRIPT

PALETTE = {"ink": "#18131f", "ink-raised": "#201927", "ink-high": "#2a2132", "mauve": "#69407b",
           "mauve-light": "#b999c7", "orange": "#d96542", "orange-hover": "#ed7752", "crit": "#f2555a",
           "text": "#f5f1f4", "text-soft": "#ded6e0", "muted": "#aaa1ae"}
# états dessinés (10 × 10) : ces glyphes manquent aux polices, un repli système changerait d'une machine à l'autre
ICONS = {"warn": "M5 .8 9.6 9.2H.4z",
         "crit": "M1.9.6 5 3.7 8.1.6l1.3 1.3L6.3 5l3.1 3.1-1.3 1.3L5 6.3 1.9 9.4.6 8.1 3.7 5 .6 1.9z"}
FONTS = (("Bricolage Grotesque Variable", "200 800", "bricolage-grotesque-latin-wght-normal"),
         ("DM Sans Variable", "100 1000", "dm-sans-latin-wght-normal"),
         ("JetBrains Mono", "400", "jetbrains-mono-latin-400-normal"),
         ("JetBrains Mono", "600", "jetbrains-mono-latin-600-normal"))


@lru_cache(maxsize=1)
def font_css() -> str:
    """Les 4 polices en ``data:`` (OFL, ``logpeek/fonts``) : même chemin en UI locale et en export, sans réseau."""
    out = []
    for family, weight, name in FONTS:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts", name + ".woff2"), "rb") as fh:
            data = base64.b64encode(fh.read()).decode()
        out.append(f'@font-face{{font-family:"{family}";font-weight:{weight};font-display:block;'
                   f'src:url(data:font/woff2;base64,{data}) format("woff2")}}')
    return "\n" + "\n".join(out)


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
BRAND_HOME = f'<a class="brand" href="/accueil" title="Ouvrir d\'autres logs">{LOGO_SVG}logpeek</a>'


def _icon(level: str) -> str:
    return f'<svg class="ic g-{level}" viewBox="0 0 10 10" aria-hidden="true"><path d="{ICONS[level]}"/></svg>' \
        if level in ICONS else ""


def _e(value: object) -> str:
    return html.escape("—" if value is None else str(value), quote=True)


def csp(nonce: str, *, forms: bool = False, connect: bool = False, live: str | None = None) -> str:
    """CSP stricte ; ``forms`` / ``connect`` n'autorisent formulaires et ``fetch`` que vers l'UI locale, ``live`` sa
    seule WebSocket (``presence``)."""
    return (f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; img-src data:; font-src data:; "
            f"connect-src {chr(39) + 'self' + chr(39) if connect else chr(39) + 'none' + chr(39)}{' ' + live if live else ''}; "
            "base-uri 'none'; form-action " + ("'self'" if forms else "'none'"))


def _presence_script(nonce: str, origin: str | None) -> str:
    """Script à part : une erreur dans celui de la page ne coupe pas le lien qui garde logpeek ouvert."""
    return f'\n<script nonce="{_e(nonce)}">{SCRIPT}</script>' if origin else ""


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
    out.pop("unread", None)  # 1re ligne refusée : écran local seulement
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
    for key in ("causes", "sensitive", "watch"):
        out[key] = _mask_deep(out.get(key))
    return out


# --------------------------------------------------------------------------- partie statique

def _tz_label(tz: int) -> str:
    sign = "+" if tz >= 0 else "-"
    return f"UTC{sign}{abs(tz) // 3600:02d}:{abs(tz) % 3600 // 60:02d}"


def _period(report: dict) -> str:
    w = report.get("window") or {}
    return period(w["start"], w["end"], report.get("tz", 0)) if w.get("start") and w.get("end") else ""


def _context_line(report: dict) -> str:
    """Contexte en mots simples (« 3 serveurs, 8 sites, 13 827 requêtes, 19 déc. 08:00–16:59 »)."""
    nodes = report.get("nodes", [])
    totals = report.get("totals", {})
    parts = []
    if len(nodes) > 1:
        parts.append(f"{len(nodes)} serveurs")
    if (totals.get("vhosts") or 0) > 1:
        parts.append(f"{totals['vhosts']} sites")
    if totals.get("requests"):
        parts.append(f"{totals['requests']:,} requêtes".replace(",", "\u202f"))
    return ", ".join([p for p in (*parts, _period(report)) if p])


def _count(n: int, one: str, many: str) -> str:
    return f"{n:,}".replace(",", "\u202f") + " " + (one if n < 2 else many)


def _reading(report: dict) -> str:
    """Format détecté et lignes ignorées ; les motifs des rejets sont au survol (constantes, jamais un extrait)."""
    info = report.get("reading")
    if not info or not info["formats"]:
        return ""
    skipped = _count(info["skipped"], "ligne ignorée", "lignes ignorées")
    tip = [f"{_count(info['parsed'], 'ligne lue', 'lignes lues')}, {skipped}"]
    tip += [f"{reason} : {n:,}".replace(",", "\u202f") for reason, n in info["reasons"]]
    if info["unknown_files"]:
        tip.append(_count(info["unknown_files"], "fichier non reconnu", "fichiers non reconnus"))
    if info["approx"]:
        tip.insert(0, "Format inconnu : date, requête et code repérés par leur forme. Ce qui est incertain reste vide")
        name = _icon("warn") + "détection approximative"
    else:
        name = "format " + _e(" et ".join(info["formats"]))
    return f'<span class="read" title="{_e(chr(10).join(tip))}">{name}, {_e(skipped)}</span>'


def _header(report: dict, toolbar: dict | None) -> str:
    nodes = report.get("nodes", [])
    tip = ", ".join([*nodes, "heure des logs " + _tz_label(report.get("tz", 0)),
                     f"pic à partir de {format(report.get('factor') or 0, 'g')} fois la médiane"])
    info = ["<span>Démo, données fictives</span>"] if report.get("demo") else []
    info.append(f'<span class="ctx" title="{_e(tip)}">{_e(_context_line(report))}</span>')
    info.append(_reading(report))
    for src in report.get("sources", []):
        if src.get("error"):
            info.append(f'<span class="src-err" title="{_e(src["error"])}">{_icon("crit")} {_e(src["node"])} illisible</span>')
    tools = ""
    home = bool(toolbar and toolbar.get("home"))
    if home:
        tools += f'<a class="btn" href="/accueil">{"Quitter la démo" if report.get("demo") else "Accueil"}</a>'
    if toolbar and toolbar.get("reload", True):
        tools += (f'<form method="post" action="/refresh" class="tools" id="refresh-form"><input type="hidden" '
                  f'name="csrf" value="{_e(toolbar["csrf"])}"><button type="submit" class="btn">Relire <kbd>r</kbd>'
                  '</button></form>')
    if report.get("series"):
        tools += ('<button type="button" class="btn" id="pm-btn" title="Résumé Markdown de la vue affichée, prêt à coller '
                  'dans un ticket (Ctrl ⇧ M)">Copier le post-mortem</button>')
    if toolbar:
        tools += ('<form method="get" action="/export" class="tools" id="export-form"><button type="submit" class="btn" '
                  'title="Rapport HTML autonome, sans chemin local">Exporter</button></form>')
    return (f'<header class="top">{BRAND_HOME if home else BRAND}{"".join(info)}<span class="grow"></span>'
            f'<div class="acts">{tools}</div></header>')


def _watch(report: dict) -> str:
    """Titre et bloc « À regarder », remplis par la page dès que la base de filtres est prête."""
    line = _e(report["verdict"]["line"]) if report.get("empty") else "Recherche de ce qu'il faut regarder…"
    return f'<section class="watch"><h1 class="vline" id="headline">{line}</h1><div id="watch"></div></section>'


def _refused(line: str | None) -> str:
    """Première ligne refusée, échappée : du texte, jamais du HTML."""
    return f'<div class="refused"><h2>Première ligne refusée</h2><pre class="code">{_e(line)}</pre></div>' if line else ""


def _unread(report: dict) -> str:
    info = report.get("unread")
    if not info:
        return ""
    return f'<p class="banner">Formats essayés : {_e(info["tried"])}.</p>{_refused(info["line"])}'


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
    data["_ui"] = {"mode": mode, "cube": cube, "view": view, "unverified": UNVERIFIED, "classes": list(CLASSES), "icons": ICONS,
                   "near": {"pct": LIMITS, "ms": [thresholds.P95_CRIT_MS, thresholds.MEDIAN_WARN_MS]},
                   "limits": [["crit", thresholds.ERR_CRIT_SHARE, thresholds.ERR_CRIT_MIN], ["warn", thresholds.ERR_WARN_SHARE, thresholds.ERR_WARN_MIN]],
                   "bots": list(NON_HUMAN), "mask_ip": bool(mask_ip or (toolbar or {}).get("mask_ip")),
                   "whois": bool(toolbar)}
    body = _header(report, toolbar) + '<div id="banner" class="banner" role="status"></div>' + _watch(report) + _unread(report)
    if export:
        body += (f'<p class="banner q">Rapport figé par logpeek {_e(report.get("version"))}. Sites, bots, codes et période se '
                 'filtrent ici ; pages et IP : instantané de la vue exportée. Aucune ligne brute.</p>')
    bar = ""
    if report.get("series"):
        body += """
<div class="fbar" id="bar">
  <div class="search"><input id="q" type="search" placeholder="Filtrer…  /" autocomplete="off" spellcheck="false"
    aria-label="Filtrer : vhost, bot, code, page, IP"><div id="sugg" class="sugg" role="listbox" hidden></div></div>
  <div id="chips" class="chips" aria-label="Filtres actifs"></div>
  <span class="q note"></span>
  <button type="button" class="btn" id="clear">Effacer <kbd>⇧Esc</kbd></button>
</div>
<section class="causes" id="causes" aria-live="polite"></section>
<section class="kpis" id="kpis" aria-live="polite"></section>
<section class="tl" id="tl" aria-label="Timeline">
  <svg id="tl-svg" role="img" aria-label="Timeline : silhouette fantôme = total, devant = trafic filtré. Glisser pour choisir une période"
    tabindex="0"></svg>
  <div class="readout" id="readout"></div>
</section>
<div class="grid" id="facets"></div>
<div class="panel" id="panel" hidden></div>
<div class="palette" id="palette" role="dialog" aria-label="Actions et aide" hidden></div>
<div class="toast" id="toast" role="status" aria-live="polite"></div>"""
        bar = '<div class="actionbar"><div class="page" id="actionbar"></div></div>'
    presence = (toolbar or {}).get("presence")
    meta_csp = csp(nonce, forms=bool(toolbar), connect=bool(toolbar), live=presence)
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
<title>logpeek</title>
<style nonce="{_e(nonce)}">{font_css()}{_CSS}</style>
</head>
<body>
<div class="page">
{body}
</div>
{bar}
<script type="application/json" id="lp-data">{json_for_html(data)}</script>
<script nonce="{_e(nonce)}">{_JS}</script>{_presence_script(nonce, presence)}
</body>
</html>
"""


_CSS = """
:root{--ink:#18131f;--ink-raised:#201927;--ink-high:#2a2132;--mauve:#69407b;--mauve-light:#b999c7;
--orange:#d96542;--orange-hover:#ed7752;--crit:#f2555a;--text:#f5f1f4;--text-soft:#ded6e0;--muted:#aaa1ae;
--line:rgb(185 153 199 / 0.16);--line-strong:rgb(185 153 199 / 0.34);--ghost:rgb(185 153 199 / 0.12);
--t-xs:11px;--t-s:13px;--t-m:15px;--t-l:20px;--t-xl:28px;
--s1:4px;--s2:8px;--s3:12px;--s4:16px;--s5:24px;--s6:40px;--gut:32px;
--r-ctl:5px;--r-float:8px;--edge:32px;
--font-display:"Bricolage Grotesque Variable",ui-sans-serif,system-ui,sans-serif;
--font-sans:"DM Sans Variable",ui-sans-serif,system-ui,sans-serif;--font-mono:"JetBrains Mono",ui-monospace,monospace;
color-scheme:dark}
*{box-sizing:border-box}
html{overflow-anchor:none;scroll-behavior:auto}
body{margin:0;background:var(--ink);color:var(--text-soft);font:400 var(--t-s)/20px var(--font-sans);
font-variant-ligatures:none;-webkit-font-smoothing:antialiased}
h1,h2,p,dl,dd{margin:0}
h2{font:600 var(--t-s)/20px var(--font-sans);color:var(--text);white-space:nowrap}
a{color:inherit}
[hidden]{display:none!important}
.page{max-width:1240px;margin:0 auto;padding:0 var(--edge)}
.grow{flex:1}
.q{color:var(--muted)}
.ic{width:10px;height:10px;fill:currentColor;flex:none}
.g-warn{color:var(--orange-hover)}
.g-crit{color:var(--crit)}
kbd{all:unset;font:400 var(--t-xs)/16px var(--font-mono);color:var(--muted)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:var(--s2);height:30px;padding:0 var(--s3);border:1px solid transparent;
border-radius:var(--r-ctl);background:none;color:var(--text-soft);font:500 var(--t-s)/18px var(--font-sans);white-space:nowrap;
text-decoration:none;cursor:pointer}
.btn:hover{background:var(--ink-high);color:var(--text)}
.btn.edge{border-color:var(--line-strong)}
.btn.primary{background:var(--orange);color:var(--ink);font-weight:600}
.btn.primary:hover{background:var(--orange-hover)}
.btn.primary kbd{color:var(--ink)}
.link{all:unset;cursor:pointer;color:inherit;text-decoration:underline;text-decoration-color:var(--line-strong);text-underline-offset:3px}
.link:hover{color:var(--text);text-decoration-color:currentColor}
:is(a,button,input,svg):focus-visible{outline:2px solid var(--mauve-light);outline-offset:1px;border-radius:var(--r-ctl)}
.brand{display:inline-flex;align-items:center;gap:var(--s2);font:700 var(--t-m)/20px var(--font-display);letter-spacing:-.01em;
color:var(--mauve-light);text-decoration:none}
.logo{flex:none;display:block}
.top{display:flex;align-items:center;gap:var(--s4);min-height:44px}
.top .tools{display:flex;margin:0}
.ctx{color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;min-width:0}
.acts{display:flex;margin-right:calc(-1*var(--s3))}
.read{color:var(--muted);white-space:nowrap}
.read .ic{margin-right:var(--s2)}
.src-err{color:var(--crit)}
.refused{max-width:100%}
.banner{color:var(--text-soft);padding-bottom:var(--s2)}
.banner:empty{display:none}
.watch{display:flex;flex-wrap:wrap;align-items:baseline;gap:0 var(--s5);padding:var(--s2) 0}
#watch{display:contents}
#watch>*{flex-basis:100%}
#watch>.beside{flex:none;margin-left:auto}
.vline{font:600 var(--t-l)/26px var(--font-display);letter-spacing:-.012em;color:var(--text);overflow-wrap:anywhere}
.vline .ic{margin-right:var(--s2);vertical-align:2px}
.wh{display:flex;flex-wrap:wrap;gap:0 var(--s3)}
.wh .span{color:var(--text)}
.left{display:flex;flex-wrap:wrap;align-items:center;gap:0 var(--s3);padding-top:var(--s1);color:var(--orange-hover)}
.alerts{list-style:none;margin:0;padding:0}
.alert{all:unset;box-sizing:border-box;display:grid;grid-template-columns:10px minmax(0,250px) minmax(0,370px) minmax(0,220px) minmax(0,1fr);
column-gap:var(--s3);align-items:center;width:calc(100% + 2*var(--s2));min-height:24px;margin:0 calc(-1*var(--s2));padding:0 var(--s2);
border-radius:var(--r-ctl);cursor:pointer}
.alert:hover,.alert[aria-pressed=true]{background:var(--ink-high)}
.alert:focus-visible{outline:2px solid var(--mauve-light);outline-offset:-2px}
.alert span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.alert .nums{display:contents}
.alert .site{font-family:var(--font-mono);color:var(--text)}
.alert .fig{color:var(--text);font-weight:600}
.alert.crit .fig{color:var(--crit)}
.causes{display:flex;flex-wrap:wrap;gap:0 var(--s3);padding-top:var(--s2)}
.causes:empty{display:none}
.causes .lead{color:var(--text)}
.causes .link kbd{margin-left:var(--s1)}
.probe.leak{color:var(--crit)}
.probe[aria-pressed=true]{color:var(--text);text-decoration-color:var(--orange)}
.fbar{position:sticky;top:0;z-index:5;display:flex;gap:var(--s2);align-items:center;flex-wrap:wrap;background:var(--ink);
padding:var(--s2) 0;border-top:1px solid var(--line);border-bottom:1px solid var(--line)}
.search{position:relative;flex:0 1 220px;min-width:140px}
.search input{width:100%;height:30px;padding:0;color:var(--text);background:none;border:1px solid transparent;border-radius:var(--r-ctl);
font:400 var(--t-s)/18px var(--font-mono);font-variant-ligatures:none}
.search input:focus{padding:0 var(--s2);border-color:var(--mauve-light);outline:none;background:var(--ink-raised)}
input::placeholder{color:var(--muted);opacity:1}
.sugg{position:absolute;left:0;top:calc(100% + 4px);z-index:20;width:min(460px,calc(100vw - 32px));max-height:300px;overflow:auto;
padding:var(--s1);background:var(--ink-raised);border:1px solid var(--line-strong);border-radius:var(--r-float)}
.sugg button{all:unset;display:flex;gap:var(--s2);width:100%;box-sizing:border-box;padding:var(--s1) var(--s2);border-radius:var(--r-ctl);
cursor:pointer;color:var(--text);white-space:nowrap;overflow:hidden;font-family:var(--font-mono)}
.sugg button[aria-selected=true],.sugg button:hover{background:var(--ink-high)}
.sugg .d{color:var(--muted);min-width:64px;font-family:var(--font-sans)}
.chips{display:flex;gap:var(--s2);flex-wrap:wrap;flex:1;min-width:0}
.fchip{display:inline-flex;align-items:center;height:24px;max-width:420px;border:1px solid transparent;border-radius:var(--r-ctl);
background:var(--mauve);color:var(--text);font:400 var(--t-s)/18px var(--font-mono);overflow:hidden}
.fchip.neg{background:none;border:1px dashed var(--orange)}
.fchip.time{background:var(--ink-high)}
.fchip button{all:unset;cursor:pointer;padding:0 var(--s2);color:var(--text-soft)}
.fchip button:hover{color:var(--text)}
.fchip .pre{padding-right:0}
.fchip .lab{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;padding-left:var(--s2)}
.fchip:focus-within{outline:2px solid var(--mauve-light);outline-offset:1px}
.note b{font-weight:600}
.note:empty{display:none}
#clear{margin-right:calc(-1*var(--s3))}
#clear.off{visibility:hidden}
.kpis{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));column-gap:var(--gut);padding:var(--s3) 0 var(--s2)}
.kpi{grid-column:span 2;min-width:0}
.kpi[data-kpi=errors]{grid-column:span 4}
.kpi:is([data-kpi=volume],[data-kpi=origins]){grid-column:span 3}
.k5 .kpi:is([data-kpi=errors],[data-kpi=origins]){grid-column:span 3}
.k5 .kpi[data-kpi=volume]{grid-column:span 2}
.kpi .v{all:unset;display:block;max-width:100%;font:600 var(--t-l)/28px var(--font-display);font-variant-numeric:tabular-nums;
letter-spacing:-.012em;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.kpi:first-child .v{font-size:var(--t-xl);letter-spacing:-.025em}
.kpi button.v{cursor:pointer;width:fit-content}
.kpi button.v:hover{text-decoration:underline;text-decoration-thickness:1px;text-underline-offset:4px}
.kpi button.v:focus-visible{outline:2px solid var(--mauve-light);outline-offset:1px}
.kpi.k-crit .v{color:var(--crit)}
.kpi .s{display:block;color:var(--muted)}
.tl{position:relative}
#tl-svg{display:block;width:100%;height:116px;touch-action:none;cursor:crosshair;user-select:none;-webkit-user-select:none}
#tl-svg text{font:400 var(--t-xs) var(--font-mono);fill:var(--muted)}
#tl-svg .pk{cursor:pointer}
#tl-svg .pk text{fill:var(--text)}
#tl-svg .pk:hover text{text-decoration:underline}
.readout{position:absolute;left:0;right:0;bottom:0;height:18px;display:none;background:var(--ink);color:var(--text);
font:400 var(--t-xs)/18px var(--font-mono);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;pointer-events:none}
.reading .readout{display:block}
.grid{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:20px var(--gut);margin-top:20px;padding-bottom:68px}
.s3{grid-column:span 3}.s4{grid-column:span 4}.s5{grid-column:span 5}.s8{grid-column:span 8}.s12{grid-column:1/-1}
.facet{min-width:0}
.fhead,.frow{display:grid;grid-template-columns:minmax(0,1fr) 20px 52px 56px 76px;height:24px;align-items:center;column-gap:0}
.nox :is(.fhead,.frow){grid-template-columns:minmax(0,1fr) 20px 52px 56px}
.nox .frow .x,.nox .fhead .cx{display:none}
.sites{--p95:60px;--x:72px}
.sites.nox{--x:0px}
.sites.untimed{--p95:0px}
.sites :is(.fhead,.frow){grid-template-columns:minmax(0,1fr) 20px 60px 56px var(--p95) var(--x)}
.sites .fhead .h{align-items:center}
.sites .frow .hot{color:var(--crit)}
.sites .scroll{max-height:288px;overflow-y:auto}
.find{flex:1;min-width:0;height:22px;margin-right:var(--s2);padding:0 var(--s2);color:var(--text);background:none;border:1px solid var(--line-strong);
border-radius:var(--r-ctl);font:400 var(--t-s)/18px var(--font-sans)}
.sort{all:unset;cursor:pointer;font:400 var(--t-xs)/20px var(--font-mono);color:var(--muted);text-align:right;white-space:nowrap;overflow:hidden}
.sort:hover,.sort[aria-pressed=true]{color:var(--text)}
.sort:focus-visible{outline:2px solid var(--mauve-light);border-radius:var(--r-ctl)}
.slow :is(.fhead,.frow){grid-template-columns:minmax(0,1fr) 20px 72px 72px 60px}
.fv .host{color:var(--muted)}
.fhead .h{display:flex;gap:var(--s2);min-width:0;grid-column:1/3;white-space:nowrap}
.fhead .c{font:400 var(--t-xs)/20px var(--font-mono);color:var(--muted);text-align:right}
.fhead .sub{color:var(--muted);overflow:hidden;text-overflow:ellipsis}
.fhead [title]{cursor:help}
.tog{all:unset;cursor:pointer;color:var(--muted);font:600 var(--t-s)/20px var(--font-sans)}
.tog:hover,.tog[aria-pressed=true]{color:var(--text)}
.tog:focus-visible{outline:2px solid var(--mauve-light);border-radius:var(--r-ctl)}
.frow{cursor:pointer;background:linear-gradient(var(--ghost),var(--ghost)) 0 0/var(--w,0%) 100% no-repeat}
.frow:hover,.frow:focus-within{background-color:var(--ink-high)}
.frow.sub .fv{padding-left:var(--s5)}
.frow.on-inc{background-color:var(--ink-high)}
.frow.on-inc .fv{color:var(--mauve-light)}
.frow.on-exc .fv{color:var(--muted);text-decoration:line-through}
.fv{all:unset;cursor:pointer;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;padding-left:var(--s1);
font:400 var(--t-s)/24px var(--font-mono);color:var(--text)}
.fv:focus-visible{outline:2px solid var(--mauve-light);outline-offset:-2px;border-radius:var(--r-ctl)}
.fv .tag{font-family:var(--font-sans);color:var(--muted);margin-left:var(--s2)}
.fv .sw{display:inline-block;width:8px;height:8px;margin-right:var(--s2)}
.fcell{display:flex;align-items:center;gap:var(--s2);min-width:0}
.unfold{all:unset;flex:none;cursor:pointer;color:var(--muted);padding:0 var(--s1)}
.unfold:hover{color:var(--text)}
.unfold:focus-visible,.who:focus-visible,.more:focus-visible{outline:2px solid var(--mauve-light);border-radius:var(--r-ctl)}
.frow .n,.frow .p,.frow .x{font:400 var(--t-s)/24px var(--font-mono);text-align:right;white-space:nowrap}
.frow .n{color:var(--text)}
.frow .p,.frow .x{color:var(--muted)}
.frow .x.up{color:var(--orange-hover)}
.fx{all:unset;cursor:pointer;visibility:hidden;text-align:center;color:var(--orange-hover);font:600 var(--t-s)/24px var(--font-mono)}
.frow:hover .fx,.frow:focus-within .fx{visibility:visible}
.more{all:unset;cursor:pointer;color:var(--muted);line-height:24px;padding-left:var(--s1)}
.more:hover{color:var(--text)}
.who{all:unset;flex:0 1 auto;min-width:36px;cursor:pointer;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--muted);opacity:0}
.frow:hover .who,.who:focus-visible,.who.known,.who[aria-expanded=true]{opacity:1}
.who:hover,.who[aria-expanded=true]{color:var(--text)}
@media (hover:none){.who{opacity:1}.fx{visibility:visible}}
.who,.fv,.more,.tog,.sort,.find,.alert{scroll-margin:56px 0}
.whois{padding:var(--s1) var(--s1) var(--s2);overflow-wrap:anywhere}
.whois .org{color:var(--text);font-weight:600}
.empty,.zero{color:var(--muted)}
.actionbar{position:fixed;left:0;right:0;bottom:0;z-index:6;background:var(--ink-raised);border-top:1px solid var(--line-strong)}
.actionbar .page{display:flex;align-items:center;gap:var(--s1);min-height:44px}
.actionbar .t{min-width:0;flex:0 1 auto;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text)}
.actionbar .t:focus-visible{outline:2px solid var(--mauve-light)}
.actionbar .lvl{margin-left:var(--s2);color:var(--muted);white-space:nowrap}
.actionbar .primary{margin-left:var(--s2)}
.panel{position:fixed;left:max(var(--edge),calc((100vw - 1176px)/2));right:max(var(--edge),calc((100vw - 1176px)/2));bottom:52px;z-index:7;max-height:60vh;overflow:auto;
background:var(--ink-raised);border:1px solid var(--line-strong);border-radius:var(--r-float);padding:var(--s4);overscroll-behavior:contain}
.panel .hd{display:flex;align-items:center;gap:var(--s2)}
.tabs{display:flex;gap:var(--s1);flex-wrap:wrap;margin:var(--s2) 0}
.tabs button{all:unset;cursor:pointer;height:24px;padding:0 var(--s2);line-height:24px;border-radius:var(--r-ctl);color:var(--muted)}
.tabs button:hover{color:var(--text)}
.tabs button[aria-selected=true]{background:var(--ink-high);color:var(--text)}
.tabs button:focus-visible{outline:2px solid var(--mauve-light)}
pre.code{margin:var(--s1) 0 var(--s3);padding:var(--s3);background:var(--ink);border-radius:var(--r-ctl);color:var(--text);
font:400 var(--t-s)/20px var(--font-mono);font-variant-ligatures:none;white-space:pre-wrap;word-break:break-all}
.warn-l{color:var(--orange-hover)}
.palette{position:fixed;left:50%;top:12vh;transform:translateX(-50%);z-index:30;width:min(560px,calc(100vw - 32px));padding:var(--s2);
background:var(--ink-raised);border:1px solid var(--line-strong);border-radius:var(--r-float)}
.palette input{width:100%;height:30px;padding:0 var(--s2);color:var(--text);background:none;border:0;font:400 var(--t-m)/20px var(--font-sans)}
.palette input:focus{outline:none}
.palette .list{max-height:56vh;overflow:auto;margin-top:var(--s1)}
.palette button{all:unset;display:flex;justify-content:space-between;gap:var(--s4);width:100%;box-sizing:border-box;padding:var(--s1) var(--s2);
border-radius:var(--r-ctl);cursor:pointer}
.palette button[aria-selected=true],.palette button:hover{background:var(--ink-high);color:var(--text)}
.toast{position:fixed;right:var(--edge);bottom:52px;z-index:40;visibility:hidden;padding:var(--s1) var(--s3);color:var(--text);
background:var(--ink-high);border-radius:var(--r-ctl);pointer-events:none}
.toast.on{visibility:visible}
@media (max-width:900px){
:root{--edge:16px}
.top{flex-wrap:wrap;gap:0 var(--s4);padding-top:var(--s2)}.top .grow{display:none}.ctx,.acts{flex-basis:100%;white-space:normal}
.acts{margin:0 calc(-1*var(--s3));flex-wrap:wrap}.acts .btn{padding:0 var(--s3)}.acts kbd,#clear kbd,.actionbar kbd,#zgrep-btn{display:none}
.search{flex-grow:1}.chips{order:3;flex-basis:100%}.note{order:4;flex-basis:100%}#watch>.beside{flex-basis:100%}.chips:empty{display:none}
.kpis,.k5{grid-template-columns:repeat(2,minmax(0,1fr));row-gap:var(--s3)}.kpis.kpis .kpi.kpi{grid-column:span 1}.kpis.kpis .kpi.kpi:first-child{grid-column:1/-1}
.grid{grid-template-columns:minmax(0,1fr);padding-bottom:68px}.grid>*{grid-column:1/-1}
.slow :is(.fhead,.frow){grid-template-columns:minmax(0,1fr) 20px 60px 56px 48px;height:auto;align-items:start}
.slow .fhead .h{grid-column:1/-1;flex-wrap:wrap}.slow .fhead .h+.c{grid-column:3}.slow .fv{white-space:normal;overflow-wrap:anywhere}
.alert{grid-template-columns:10px minmax(0,1fr);row-gap:0;padding:var(--s1) var(--s2)}.alert span{grid-column:2;white-space:normal;overflow-wrap:anywhere}
.alert .nums{display:block}.alert .fig{margin-right:var(--s2)}
.sites :is(.fhead,.frow){grid-template-columns:minmax(0,1fr) 20px 50px 50px 56px}.sites.untimed :is(.fhead,.frow){grid-template-columns:minmax(0,1fr) 20px 50px 50px 0}
.sites :is(.x,.cx){display:none}.sites .fhead{height:44px}.sites .find{height:36px}.sites .sort{line-height:44px}
.sites .frow{height:auto;min-height:36px}.sites .fv{white-space:normal;overflow-wrap:anywhere}.sites .scroll{max-height:60vh}
.actionbar .lvl{display:none}.actionbar .t{flex:1 1 auto}.actionbar .grow{flex:0}}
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
function icon(level) {                                                      // états dessinés : jamais un glyphe de repli système
  const d = (UI.icons || {})[level]; if (!d) return null;
  const g = sv("svg", {class: "ic g-" + level, viewBox: "0 0 10 10", "aria-hidden": "true"}); g.append(sv("path", {d})); return g;
}
const DIM_LABEL = {vhost: "vhost", cls: "classe", fam: "famille", agent: "agent", ua: "UA", ip: "IP", uri: "page", status: "code", method: "méthode", probe: "sondes", node: "nœud", q: "texte"};
const PROBE_LABEL = {"*": "toutes", secret: "fichiers secrets", exploit: "failles connues", auth: "admin refusée", leak: "à ne jamais servir", doubt: "noms ambigus"};
const NO_VHOST = "—";
const EMPTY_LABEL = {status: {"-": "sans code"}, ip: {"—": "IP non lue"}, vhost: {"—": "sans vhost"}};       // champ absent de la ligne
const valLabel = (dim, v) => (dim === "probe" && PROBE_LABEL[v]) || (EMPTY_LABEL[dim] || {})[v] || v;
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
const errorLevel = (errors, n) => ((UI.limits || []).find(([, share, min]) => errors >= min && errors / n >= share) || ["ok"])[0];      // comme watch.error_level
const NEAR = UI.near || {pct: [], ms: []};
function pct(s) {                                                           // comme analyzer.fmt_pct : jamais un seuil affiché à la place d'une part voisine
  const p = s * 100, near = NEAR.pct.filter((t) => Math.abs(p - t) > 1e-9 && Math.abs(p - t) < 1);
  if (p > 0 && p < 0.05) return "< 0,1\u00a0%";
  let d = (p >= 10 && !near.length) || p === 0 ? 0 : 1;
  while (d < 6 && near.some((t) => +p.toFixed(d) === t)) d++;
  return p.toFixed(d).replace(".", ",") + "\u00a0%";
}
const share = (k, n) => pct(n ? k / n : 0) + " (" + nf(k) + ")";             // jamais une part sans son nombre de requêtes
function rpm(v) { if (v > 0 && v < 0.1) return "< 0,1"; return v >= 10 || v === Math.round(v) ? nf(v) : v.toFixed(1).replace(".", ",").replace(/,0$/, ""); }      // comme analyzer.fmt_rpm
function dur(ms) {                                                          // comme latency.fmt_ms
  if (ms < 1) return "< 1\u00a0ms";
  if (NEAR.ms.some((t) => ms < t && durText(ms) === durText(t))) { const u = ms >= 9950 ? 1000 : ms >= 1000 ? 100 : 10; ms = Math.floor(ms / u) * u; }
  return durText(ms);
}
function durText(ms) {
  if (ms >= 995) return (ms / 1000).toFixed(ms >= 9950 ? 0 : 1).replace(".", ",") + "\u00a0s";
  return (ms < 100 ? ms.toFixed(0) : String(Math.round(ms / 10) * 10)) + "\u00a0ms";
}
function fx(x) { if (x === null || x === undefined) return ""; if (x === Infinity) return "absent"; if (x >= 1000) return "≈ absent"; return "×" + (x >= 10 ? x.toFixed(0) : x.toFixed(1).replace(".", ",")); }
const pad = (x) => String(x).padStart(2, "0");
const dt = (ts) => new Date((ts + TZ) * 1000);
const hm = (ts) => { const d = dt(ts); return pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()); };
const dm = (ts) => { const d = dt(ts); return pad(d.getUTCDate()) + "/" + pad(d.getUTCMonth() + 1); };
const tsOf = (i) => T0 + i * STEP;
const span = (a, b) => hm(tsOf(a)) + " à " + hm(tsOf(b + 1));
const isTyping = (t) => t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable);
let toastTimer = 0;
function toast(text) {                                                     // refus et indisponibilités seulement
  const t = $("toast"); t.textContent = text; t.classList.add("on");
  clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove("on"), 1600);
}
function copied(b) {                                                       // « Copié » sur place, 1,2 s, sans décaler la barre
  if (!b || !b.isConnected || b.dataset.copied) return;
  const kids = [...b.childNodes]; b.style.minWidth = b.offsetWidth + "px"; b.dataset.copied = "1"; b.replaceChildren("Copié");
  setTimeout(() => { b.replaceChildren(...kids); b.style.minWidth = ""; delete b.dataset.copied; }, 1200);
}
function copy(text, b) {
  if (navigator.clipboard && window.isSecureContext !== false) navigator.clipboard.writeText(text).then(() => copied(b), () => fallbackCopy(text, b));
  else fallbackCopy(text, b);
}
function fallbackCopy(text, b) {
  const ta = el("textarea", null); ta.value = text; ta.setAttribute("readonly", ""); document.body.append(ta); ta.select();
  let ok = false; try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
  ta.remove(); if (ok) copied(b); else toast("Copie refusée par le navigateur : sélectionne le texte");
}

// ------------------------------------------------------------------ état (fragment d'URL partageable)
let st = {inc: {}, exc: {}, from: null, to: null, q: "", net: "ip"};
let order = [];                 // LIFO des chips : "inc|dim|val", "exc|dim|val", "time", "q"
const undoStack = [];
let WATCH = (UI.view || {}).watch || null;                                   // « À regarder » : toute la période, jamais la vue
let R = null, seq = 0, pollTimer = 0, sortBy = "base";
const open = {facets: {}, fams: {}, slow: null};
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
  if (!prev) { toast("Rien à annuler"); return; }
  const s = JSON.parse(prev); st = s.st; order = s.order; saveHash(); refresh();
}
function dropOrder(key) { order = order.filter((k) => k !== key); }
function addFilter(dim, value, neg) {
  if (value === null || value === undefined || value === "" || value === "non-IP") return;
  commit(() => {
    const side = neg ? "exc" : "inc", other = neg ? "inc" : "exc";
    if (st[other][dim]) { st[other][dim] = st[other][dim].filter((v) => v !== value); if (!st[other][dim].length) delete st[other][dim]; dropOrder(other + "|" + dim + "|" + value); }
    const list = st[side][dim] = st[side][dim] || [];
    if (list.includes(value)) { st[side][dim] = list.filter((v) => v !== value); if (!st[side][dim].length) delete st[side][dim]; dropOrder(side + "|" + dim + "|" + value); return; }
    if (list.length >= 20) { toast("20 valeurs au plus par filtre"); return; }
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
function clearAll() { commit(() => { st = {inc: {}, exc: {}, from: null, to: null, q: "", net: st.net}; order = []; }); }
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
    UI.lost = true;                                                         // l'attente du bloc s'arrête ; le clic suivant redemande
    banner("UI locale injoignable : vue figée du rapport"); R = localQuery(); renderAll(); return;
  }
  if (my !== seq) return;
  UI.lost = false;
  if (res.status === 503) {
    if (data.disabled || data.failed) { UI.disabled = true; banner("" + (data.error || "filtres dynamiques indisponibles") + " : vue du rapport (vhost et codes seulement)"); }
    else { const p = data.progress || {}; banner("Moteur de filtres en préparation (" + (p.step || "…") + ") : vue du rapport en attendant"); pollTimer = setTimeout(refresh, 700); }
    R = localQuery(); renderAll(); return;
  }
  if (!res.ok) { toast("" + (data.error || "requête refusée")); return; }
  if (data.partial) { banner("Résultat partiel (budget 1,5 s dépassé) : affine (vhost, bot ou plage)"); return; }
  banner(data.truncated ? "Base pleine (4 Go) : vue tronquée" : "");
  if (data.watch && JSON.stringify(data.watch) !== JSON.stringify(WATCH)) WATCH = data.watch;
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
  const sorted = series.slice(a, b + 1).sort((x, y) => x - y), mid = Math.floor(sorted.length / 2), med = sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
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
    for (const c of cells) if (c[0] >= a && c[0] <= b && c[4] === 3 && pv(c)) per.set(c[1], (per.get(c[1]) || 0) + c[5]);
    facets.vhost = {total: tot, rows: [...m].sort((x, y) => y[1] - x[1]).map(([k, v]) => ({v: C.vhosts[k], n: v, b: selected ? bm.get(k) || null : null, share: tot ? v / tot : 0, c5: per.get(k) || 0}))};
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
  const lvl5 = errorLevel(cls[3], n);
  const xv = ratio(n, bn), xr = selected && bMin && bn ? maxRpm / (bn / bMin) : (med ? maxRpm / (med / (STEP / 60)) : null);
  const kpis = [
    {id: "errors", title: "Erreurs", value: pct(sh5) + " de 5xx", level: lvl5, click: {status: "5xx"}, sub: nf(cls[3]) + " sur " + nf(n) + " req, 4xx : " + share(cls[2], n), ratio_label: b5 ? fx(sh5 / b5) + " vs " + baseLabel : ""},
    {id: "rate", title: "Débit", value: rpm(maxRpm) + " req/min", level: "info", sub: "au pic, médiane " + rpm(med / (STEP / 60)), ratio_label: xr === null ? "" : fx(xr) + " vs " + (selected && bn ? baseLabel : "médiane")},
    {id: "volume", title: "Volume", value: nf(n) + " req", level: "info", sub: g && n < g ? pct(n / g) + " des " + nf(g) + " req" : "", ratio_label: xv === null ? "" : fx(xv) + " vs " + baseLabel},
    {id: "origins", title: "Origines", value: nf(D.totals.ips || 0) + " IP", level: "info", click: {cls: "bot-*"}, alt_click: {cls: "human-*"}, sub: C.fallback ? "bots : base en préparation" : pct(n ? bots / n : 0) + " bots (" + nf(bots) + " req)", ratio_label: ""},
  ];
  if (lvl5 === "ok") kpis.unshift(kpis.splice(1, 1)[0]);
  const peaks = (D.peaks || []).map((p) => ({id: p.id, a: p.a, b: p.b, label: p.label, level: p.level}));
  const view = UI.view;
  return {local: true, ignored: [...ignored], window: {a, b, selected, from: tsOf(a), to: tsOf(b + 1), label: span(a, b)},
    baseline: {label: baseLabel, a: ref.length ? Math.min(...ref) : null, b: ref.length ? Math.max(...ref) : null},
    totals: {n, cls, global_n: g}, timeline: {cls: tl, ghost, peaks, global_peaks: peaks}, facets, kpis,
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
  renderWatch(); renderChips(); renderCauses(); renderKpis(); draw(); renderFacets(); renderActionBar();
  if (panelState) renderPanel();
}
const only = (f, neg) => Object.fromEntries(Object.entries(f).filter(([d]) => d.startsWith("no_") === neg).map(([d, l]) => [neg ? d.slice(3) : d, l]));
const alertState = (a) => ({inc: only(a.filter, false), exc: only(a.filter, true), from: null, to: null, q: "", net: st.net});
const alertOn = (a) => qsOf(st) === qsOf(alertState(a));
function applyAlert(a) {                                                    // remplace les filtres : la vue montre alors les chiffres de l'alerte
  if (alertOn(a)) { clearAll(); return; }
  commit(() => { st = JSON.parse(JSON.stringify(alertState(a))); order = ["inc", "exc"].flatMap((side) => Object.entries(st[side]).flatMap(([d, l]) => l.map((v) => side + "|" + d + "|" + v))); });
}
let watchShown = null;
const cover = D.coverage || {whole: true};
function leftOut() {                                                        // ce que le bloc n'a pas contrôlé, et le clic qui contrôle tout
  if (cover.whole) return null;
  const older = WATCH.truncated ? cover.older : cover.seen - WATCH.n;
  const what = [older ? nf(older) + (older > 1 ? " lignes plus anciennes" : " ligne plus ancienne") + (cover.first ? ", depuis le " + cover.first : "") : "",
    cover.unread ? nf(cover.unread) + (cover.unread > 1 ? " fichiers plus anciens" : " fichier plus ancien") : "",
    cover.garbled ? nf(cover.skipped) + (cover.skipped > 1 ? " lignes illisibles sur " : " ligne illisible sur ") + nf(cover.lines) : "",
    cover.failed ? nf(cover.failed) + (cover.failed > 1 ? " sources ou fichiers illisibles" : " source ou fichier illisible") : ""].filter(Boolean).join(", ");
  const p = el("p", "left", cover.cut ? "Lecture arrêtée par --max-lines : la suite n'est pas contrôlée." : "Non contrôlé : " + what + ".");
  const form = $("refresh-form");
  if (form && !cover.cut && (cover.older || cover.unread)) p.append(btn("btn edge", "Contrôler " + cover.everything, (ev) => {
    const whole = el("input"); whole.type = "hidden"; whole.name = "whole"; whole.value = "1"; form.append(whole);
    ev.currentTarget.disabled = true; ev.currentTarget.textContent = "Lecture…"; form.requestSubmit();
  }, "Relit " + cover.everything + ", sans limite de temps"));
  return p;
}
function renderWatch() {
  const head = $("headline"), box = $("watch"), w = WATCH;
  if (!w) {
    const pending = R.local && MODE === "live" && !UI.disabled && !UI.lost;
    head.textContent = pending ? "Recherche de ce qu'il faut regarder…" : UI.lost ? "Sites non contrôlés : logpeek ne répond plus" : "Sites non contrôlés : la base de filtres manque";
    if (!pending) box.replaceChildren(el("p", "left", "Aucune règle n'a été vérifiée : ni 5xx, ni temps, ni IP, ni fichier sensible. Seuls les pics de trafic sont connus."));
    return;
  }
  if (watchShown !== w) {                                                   // reconstruit seulement si les logs ont changé : le focus reste en place
    watchShown = w;
    if (w.n === cover.seen && !cover.unread && !cover.cut && !cover.failed && !cover.garbled) { cover.whole = true; cover.on = "sur " + cover.everything; }      // barres entières : tout y était
    const first = w.rows[0], rest = w.total - w.rows.length, crit = w.crit - w.rows.filter((a) => a.level === "crit").length;
    head.replaceChildren(...(first ? [icon(first.level), first.title] : ["Rien de critique" + (w.truncated ? " sur la partie chargée" : cover.whole ? "" : " " + cover.on)]));
    document.title = head.textContent + ", logpeek";
    const list = el("ol", "alerts");
    for (const a of w.rows) {
      const b = btn("alert " + a.level, null, () => applyAlert(a), a.label + " " + a.phrase + ". Clic : filtrer, second clic : tout");
      b.append(icon(a.level), el("span", "site", a.label), el("span", null, a.phrase), el("span", "nums", el("span", "fig", a.figure), el("span", null, a.basis)));
      list.append(el("li", null, b));
    }
    const span = el("span", "span", cover.on ? cover.on.charAt(0).toUpperCase() + cover.on.slice(1) + ", " + cover.period + (cover.skipped && !cover.garbled ? ", " + nf(cover.skipped) + (cover.skipped > 1 ? " lignes illisibles" : " ligne illisible") : "") : "");
    const sites = w.sites > 1 ? "Aucun des " + nf(w.sites) + " sites ne dépasse un seuil, sur " : "Aucun seuil dépassé, sur ";
    box.replaceChildren(el("div", first ? "wh beside" : "wh", first ? el("h2", null, "À regarder") : el("span", null, sites + nf(w.n) + " requêtes."), span), list);
    const left = leftOut(); if (left) box.append(left);
    if (rest) box.append(el("p", "q", nf(rest) + (rest > 1 ? " autres alertes non affichées" : " autre alerte non affichée") + (crit ? ", dont " + nf(crit) + " critique" + (crit > 1 ? "s" : "") : "")));
  }
  const note = document.querySelector(".note"); note.replaceChildren();
  if (order.length) note.append(el("b", null, "À regarder"), " Sur tous les logs chargés, le filtre actif n'y change rien");
  box.querySelectorAll(".alert").forEach((b, k) => b.setAttribute("aria-pressed", String(alertOn(w.rows[k]))));
}
const lower = (text) => text.charAt(0).toLowerCase() + text.slice(1);
function renderCauses() {                                                   // ce qui explique la vue affichée : ni gravité, ni titre
  const box = $("causes"), all = R.causes || [], c = all[0]; box.replaceChildren();
  if (R.totals && R.totals.n === 0) {
    const last = order[order.length - 1];
    box.append(el("span", "lead", "Aucune requête pour cette combinaison."));
    if (last) box.append(el("span", "q", "Dernier filtre : " + chipName(last)), btn("link", "Retirer (Esc)", () => removeLast()));
  }
  if (c) {
    box.append(el("span", "lead", "Vue : " + lower(c.headline) + "."), el("span", null, c.detail));
    if (!Object.entries(c.filter).every(([d, x]) => (st.inc[d] || []).includes(x))) { const b = btn("link", "Isoler", isolate, "Ajouter le filtre de cette cause"); b.append(el("kbd", null, "↵")); box.append(b); }
  }
  if (all.some((s) => s.unverified) || ["cls", "fam", "agent", "ua"].some((d) => st.inc[d])) { const t = el("span", "q", "UA non vérifié."); t.title = R.unverified || UI.unverified; box.append(t); }
  for (const o of all.slice(1, 3)) box.append(el("span", null, "Aussi : " + lower(o.headline) + "."));
  if (!R.causes && D.verdict.line) box.append(el("span", "q", "Pics de trafic seulement : " + D.verdict.line));
  const pt = probeTag(); if (pt) box.append(pt);
  if (R.ignored && R.ignored.length) box.append(el("span", "warn-l", "Filtres non appliqués ici : " + R.ignored.join(", ")));
}
const probesSeen = () => (R.sensitive ? R.sensitive.probes : R.local ? D.probes : null) || null;
const topProbes = () => (R.sensitive ? R.sensitive.hits : ((D.probes || {}).paths || []).map(([v, n, ok, leak]) => ({v, n, ok, secret: leak}))) || [];
function probeTag() {                                                      // absent s'il n'y a aucune sonde
  const p = probesSeen(), on = (st.inc.probe || []).includes("*");
  if (!p || !p.n) return null;
  const leak = !WATCH && topProbes().find((h) => h.secret && h.ok), s = p.n > 1 ? "s" : "";
  const text = nf(p.n) + " sonde" + s + (p.ips ? " depuis " + (p.ips_capped ? "≥ " : "") + nf(p.ips) + " IP" : "") + (leak ? ", " + nf(leak.ok) + " réponses 200 ou 206 sur " + leak.v + ", à vérifier" : "");      // sinon « À regarder » le dit déjà
  const tip = "Chemins sensibles visés : " + topProbes().slice(0, 5).map((h) => h.v + " ×" + nf(h.n)).join(", ");
  if (R.local) { const t = el("span", "probe" + (leak ? " leak" : ""), text); t.title = tip; return t; }     // vue figée : pas de filtre
  const b = btn("link probe" + (leak ? " leak" : ""), text, () => addFilter("probe", "*", false), tip + ". Clic : " + (on ? "retirer le filtre" : "voir seulement les sondes"));
  b.setAttribute("aria-pressed", String(on));
  return b;
}
function unverShort() { return String(R && R.unverified || UI.unverified || "").replace(/\s*\(.*\)\s*$/, "").replace(" · ", ", ") + "."; }
function chipName(key) {
  if (key === "time") return "période";
  if (key === "q") return "texte « " + st.q + " »";
  const [side, dim, ...v] = key.split("|");
  return (side === "exc" ? "− " : "+ ") + DIM_LABEL[dim] + ": " + valLabel(dim, v.join("|"));
}
function isolate() {
  const f = R && R.causes && R.causes[0] && R.causes[0].filter;
  if (!f) return;
  commit(() => { for (const [dim, v] of Object.entries(f)) { const l = st.inc[dim] = st.inc[dim] || []; if (!l.includes(v)) { l.push(v); order.push("inc|" + dim + "|" + v); } } });
}
function renderChips() {
  const box = $("chips"); box.replaceChildren();
  const seen = new Set();
  for (const key of order) {
    if (key === "time") {
      const w = R.window || {};
      const c = el("span", "fchip time", el("span", "lab", (w.label || "période").replace("–", " à ")));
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
  if (!box.childNodes.length) box.append(el("span", "q", "Clique une ligne pour filtrer, − pour exclure"));
}
function renderKpis() {
  const box = $("kpis"); box.replaceChildren();
  box.classList.toggle("k5", (R.kpis || []).length === 5);                 // latence : seulement si elle est loggée
  for (const k of R.kpis || []) {
    const crit = k.id === "errors" && k.level === "crit", card = el("div", "kpi" + (crit ? " k-crit" : ""));
    card.dataset.kpi = k.id;
    if (k.click) card.append(btn("v", k.value, (ev) => { const f = ev.altKey && k.alt_click ? k.alt_click : k.click; for (const [d, v] of Object.entries(f)) addFilter(d, v, false); },
      k.id === "origins" ? "Voir les bots seuls, Alt+clic : humains seuls" : "Voir seulement les 5xx"));
    else card.append(el("span", "v", k.value));
    const ratio = k.ratio_label && !k.ratio_label.startsWith("—") ? k.ratio_label : "";
    // la durée de comparaison n'est écrite qu'une fois, sous le volume ; ailleurs elle est au survol
    const line = el("span", "s", [k.sub, k.id === "volume" ? ratio : ""].filter(Boolean).join(", "));
    line.title = [k.sub, ratio, k.note].filter(Boolean).join(", ");
    card.append(line); box.append(card);
  }
}

// ------------------------------------------------------------------ timeline (silhouette fantôme)
const svg = $("tl-svg");
let geo = null, gSel = null, drag = null;
function draw() {
  const W = Math.max(260, Math.round(svg.getBoundingClientRect().width || 600)), H = Math.round(svg.clientHeight || 116);
  const L = 0, Rr = 0, T = 24, B = 20, bw = (W - L - Rr) / N;
  svg.setAttribute("viewBox", "0 0 " + W + " " + H);
  svg.replaceChildren();
  const tl = R.timeline.cls, ghost = R.timeline.ghost;
  let max = 1; for (let i = 0; i < N; i++) max = Math.max(max, ghost[i] || 0, tl[i].reduce((s, x) => s + x, 0));
  const y = (v) => T + (H - T - B) * (1 - v / max);
  geo = {W, H, L, T, B, bw};
  gSel = sv("g", {}); svg.append(gSel);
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
  svg.append(sv("line", {x1: 0, x2: W, y1: H - B + 0.5, y2: H - B + 0.5, stroke: "#b999c7", "stroke-opacity": 0.34}));
  // graduations « rondes » (heures pleines, demi-heures…) : jamais de 12:59
  const spanS = N * STEP, room = Math.max(2, Math.floor((W - L) / 95));
  const every = [300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800].find((s) => spanS / s <= room) || 604800;
  let lastX = -1e9, lastDay = "";
  for (let ts = Math.ceil((T0 + TZ) / every) * every - TZ; ts < T0 + spanS; ts += every) {
    const x = L + ((ts - T0) / STEP) * bw;
    if (x - lastX < 70 || x > W - Rr - 20) continue;
    const day = dm(ts), lab = sv("text", {x, y: H - 4, "text-anchor": x - L < 30 ? "start" : "middle"});
    lab.textContent = day !== lastDay && (lastDay || spanS > 86400) ? day + " " + hm(ts) : hm(ts);
    lastDay = day; lastX = x; svg.append(lab);
  }
  drawSel(); drawPeaks(max, y);
}
function drawSel() {
  if (!gSel || !geo) return;
  gSel.replaceChildren();
  const {L, T, H, B, bw} = geo, w = R.window || {}, bl = R.baseline || {};
  if (bl.a !== null && bl.a !== undefined) gSel.append(sv("rect", {x: L + bl.a * bw, y: H - B + 1, width: Math.max(2, (bl.b - bl.a + 1) * bw), height: 2, fill: "#aaa1ae", "fill-opacity": 0.7}));
  const a = drag && drag.moved ? drag.a : w.a, b = drag && drag.moved ? drag.b : w.b;
  if (!(w.selected || (drag && drag.moved))) return;
  gSel.append(sv("rect", {x: L + a * bw, y: 4, width: Math.max(2, (b - a + 1) * bw), height: H - 4 - B, fill: "#69407b", "fill-opacity": 0.45}));
}
function idxAt(ev) {
  const r = svg.getBoundingClientRect(), x = ((ev.clientX - r.left) * geo.W) / r.width;
  return Math.max(0, Math.min(N - 1, Math.floor((x - geo.L) / geo.bw)));
}
function readout(i) {
  svg.closest(".tl").classList.add("reading");
  const v = R.timeline.cls[i], t = v.reduce((s, x) => s + x, 0), g = R.timeline.ghost[i] || 0, m = STEP / 60;
  $("readout").textContent = dm(tsOf(i)) + " " + span(i, i) + "   " + rpm(t / m) + " req/min" + (g > t ? " sur " + rpm(g / m) : "") + (t ? HCLS.map((c, k) => (v[k] ? "   " + c + " " + share(v[k], t) : "")).join("") : "");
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
svg.addEventListener("pointerleave", () => { if (!drag) { svg.closest(".tl").classList.remove("reading"); } });
svg.addEventListener("blur", () => { svg.closest(".tl").classList.remove("reading"); });
svg.addEventListener("dblclick", () => clearTime());
svg.addEventListener("keydown", (ev) => {
  if (ev.key !== "ArrowLeft" && ev.key !== "ArrowRight") return;
  ev.preventDefault(); ev.stopPropagation();
  const w = R.window, d = ev.key === "ArrowLeft" ? -1 : 1;
  const a = Math.max(0, Math.min(N - 1, w.a + d)), b = Math.max(0, Math.min(N - 1, w.b + d));
  setTime(a, b); readout(a);
});
function drawPeaks(max, y) {                                                // pics nommés sur le graphe : cible de 24 px, touches 1–9
  const w = R.window || {}, {W, bw} = geo, m = STEP / 60;
  const sums = R.timeline.cls.map((c, i) => Math.max(R.timeline.ghost[i] || 0, c.reduce((s, x) => s + x, 0)));
  let used = [], peaks = peaksShown().slice(0, 9);
  if (!peaks.length) {                                                      // aucun pic : l'échelle se lit sur le maximum
    const i = sums.indexOf(Math.max(...sums)); if (!sums[i]) return;
    const t = sv("text", {x: Math.max(60, Math.min(W - 60, (i + 0.5) * bw)), y: 14, "text-anchor": "middle"}); t.textContent = "max " + rpm(sums[i] / m) + " req/min"; svg.append(t); return;
  }
  peaks.forEach((p, k) => {
    const x0 = p.a * bw, x1 = (p.b + 1) * bw, top = rpm(Math.max(...sums.slice(p.a, p.b + 1)) / m);
    for (const label of ["Pic " + (k + 1) + ", " + top + " req/min", String(k + 1)]) {
      const len = label.length * 6.7 + 8, left = x0 - len >= 0;
      const a = left ? x0 - len : x1, b = a + len;
      if (b > W || used.some(([c, d]) => a < d && b > c)) continue;
      used.push([a, b]);
      const on = w.selected && w.a === p.a && w.b === p.b;
      const g = sv("g", {class: "pk", role: "button", "aria-pressed": String(on)}), t = sv("text", {x: left ? x0 - 8 : x1 + 8, y: 14, "text-anchor": left ? "end" : "start"}), tip = sv("title", {});
      t.textContent = label; tip.textContent = (on ? "Voir toute la période" : p.label) + " (touche " + (on ? 0 : k + 1) + ")";
      g.append(sv("rect", {x: a, y: 0, width: len, height: 24, fill: "transparent"}), t, tip);
      g.addEventListener("pointerdown", (ev) => ev.stopPropagation());
      g.addEventListener("pointerup", (ev) => { ev.stopPropagation(); if (on) clearTime(); else setTime(p.a, p.b); });
      svg.append(g); break;
    }
  });
}

// ------------------------------------------------------------------ facettes
const FACETS = [                                                          // rang 1 : 4 / 3 / 5, rang 2 : 8 / 4
  {id: "bot", title: "Bots et agents", dim: "agent", none: "tous absents avant"},
  {id: "status", title: "Codes", dim: "status", none: "tous absents avant"},
  {id: "vhost", title: "Vhosts", dim: "vhost"},
  {id: "uri", title: "Pages", dim: "uri", none: "toutes absentes avant",
    tip: "Les adresses qui ne diffèrent que par un numéro ou un paramètre comptent pour une seule page : /produit/12?page=2 et /produit/98?page=7 donnent /produit/{n}?page=*"},
  {id: "ip", title: "IP", dim: "ip", none: "toutes absentes avant"},
  {id: "node", title: "Nœuds", dim: "node", none: "tous absents avant"},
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
  v.title = value + ". Clic : inclure, Alt+clic ou − : exclure";
  const pick = (ev) => { if (extra && extra.pick) extra.pick(ev.altKey); else addFilter(dim, value, ev.altKey); };
  v.addEventListener("click", pick);
  const x = ratioOf(r);
  const minus = btn("fx", "−", () => addFilter(dim, value, true), "Exclure (−)");
  minus.tabIndex = -1;
  row.append(v, minus, ...(extra && extra.cells || [el("span", "n", nf(r.n)), el("span", "p", pct(r.share || 0)), el("span", "x" + (x !== null && x >= 10 ? " up" : ""), fx(x))]));
  row.addEventListener("click", (ev) => { if (!ev.target.closest("button")) pick(ev); });      // toute la ligne filtre
  return row;
}
function facetCard(f) {
  const data = (R.facets || {})[f.id] || {rows: [], total: 0};
  if (!(data.rows || []).length) return null;                    // zéro bloc vide
  if ((f.id === "vhost" || f.id === "ip") && data.rows.length === 1 && data.rows[0].v === NO_VHOST) return null;       // log sans vhost : rien à comparer
  if (f.id === "vhost") return sitesCard(data);
  const card = el("section", "facet");
  card.dataset.facet = f.id;
  const limit = open.facets[f.id] ? 50 : 5;
  const rows = f.id === "bot" ? botGroups(data) : sortRows(data.rows || [], data.total || 0), shown = rows.slice(0, limit);
  const h = el("h2", null, f.title), title = el("div", "h");
  if (f.tip) h.title = f.tip;
  if (f.id === "bot") h.title = R.unverified || UI.unverified;
  if (f.id === "ip" && !R.local) {                               // grain réseau : IP, /24 (IPv6 /64), /16 (IPv6 /48)
    h.replaceChildren();
    for (const [k, lab, tip] of [["ip", "IP", "Par adresse"], ["24", "/24", "Par réseau /24, IPv6 /64"], ["16", "/16", "Par réseau /16, IPv6 /48"]]) {
      const t = btn("tog", lab, () => commit(() => { st.net = k; }), tip);
      t.setAttribute("aria-pressed", String(st.net === k)); h.append(t, " ");
    }
  }
  title.append(h);
  if (data.note) title.append(el("span", "sub", data.note));
  const compared = rows.some((r) => ratioOf(r) !== null), gone = (list) => list.length > 1 && list.every((r) => ratioOf(r) === Infinity);
  const allGone = compared && gone(shown);                       // toute la colonne dirait « absent » : le titre le dit une fois
  if (allGone) title.append(el("span", "sub", gone(rows) ? f.none : "absentes avant"));
  if (!compared || allGone) card.classList.add("nox");
  const cx = el("span", "c cx", "avant"); if (compared) cx.title = "Débit comparé à la période de référence (" + R.baseline.label + ")";
  card.append(el("div", "fhead", title, el("span", "c", "req"), el("span", "c", "part"), cx));
  const body = el("div", "rows");
  if (f.id === "bot") renderBot(body, shown);
  else for (const r of shown) {
    let prefix = null;
    if (f.id === "status") {
      const k = r.v === "-" ? 4 : /^\dxx$/.test(r.v) ? HCLS.indexOf(r.v) : Math.max(0, Math.min(4, Math.floor(+r.v / 100) - 2));
      prefix = el("i", "sw"); prefix.style.background = HCOL[k];
    }
    const row = frow(f.dim, r.v, valLabel(f.dim, r.v), r, {prefix, suffix: r.probe ? el("span", "tag", "sonde") : null});
    if (f.id === "uri" && r.variants) row.firstChild.title = r.v + ", " + nf(r.variants) + " variantes. Clic : inclure, − : exclure";
    if (f.id === "ip" && r.v !== NO_VHOST) addWhois(row, r.v);
    body.append(row);
  }
  if (rows.length > 5) body.append(btn("more", open.facets[f.id] ? "Réduire" : (rows.length - 5) + (rows.length > 6 ? " autres" : " autre"), () => { open.facets[f.id] = !open.facets[f.id]; renderFacets(); }));
  card.append(body);
  return card;
}
// Vhosts : tous les sites de la vue, cherchés et triés dans la page. Ni la recherche ni le tri ne touchent aux filtres.
const SITE_STEP = 100;                                                      // lignes ajoutées à la fois : 2 000 sites ne figent pas la page
const SITE_SORTS = [["n", "req", "requêtes", (r) => r.n], ["c5", "5xx", "part de 5xx", (r) => r.c5 / r.n], ["p95", "p95", "p95 (±12 %)", (r) => (r.p95 === null || r.p95 === undefined ? -1 : r.p95)]];
let siteSort = "n", siteShown = SITE_STEP, siteTop = 0;
const siteFind = el("input", "find"); siteFind.type = "search"; siteFind.placeholder = "Chercher un site"; siteFind.maxLength = 120; siteFind.dataset.keep = "find";
siteFind.setAttribute("aria-label", "Chercher un site, sans changer le filtre"); siteFind.spellcheck = false; siteFind.autocomplete = "off";
function repaintSites() { siteShown = SITE_STEP; siteTop = 0; renderFacets(); }
function sortSites(key) { siteSort = key; repaintSites(); }
siteFind.addEventListener("input", repaintSites);
siteFind.addEventListener("keydown", (ev) => {
  if (ev.key === "ArrowDown" || ev.key === "Enter") { ev.preventDefault(); const f = document.querySelector(".sites .fv"); if (f) f.focus(); }
  else if (ev.key === "Escape" && !ev.shiftKey && !ev.metaKey) { ev.preventDefault(); ev.stopPropagation(); if (siteFind.value) { siteFind.value = ""; repaintSites(); } else siteFind.blur(); }
});
// selon les sites du log, pas ceux de la vue : le champ ne disparaît pas quand un filtre raccourcit la liste, une recherche reste donc effaçable
const canFind = () => !!siteFind.value || Math.max((R.totals || {}).vhosts_total || (C.vhosts || []).length, (((R.facets || {}).vhost || {}).rows || []).length) > 5;
const hasTimes = (rows) => rows.some((r) => r.p95 !== null && r.p95 !== undefined);
function siteRow(r) {
  const x = ratioOf(r), s5 = el("span", "p" + (errorLevel(r.c5, r.n) === "crit" ? " hot" : ""), pct(r.c5 / r.n)), p95 = el("span", "p", r.p95 === null || r.p95 === undefined ? "" : dur(r.p95));
  if (r.c5) s5.title = nf(r.c5) + " sur " + nf(r.n) + " requêtes";
  const row = frow("vhost", r.v, valLabel("vhost", r.v), r, {cells: [el("span", "n", nf(r.n)), s5, p95, el("span", "x" + (x !== null && x >= 10 ? " up" : ""), fx(x))]});
  row.firstChild.title = r.v + ", " + pct(r.share || 0) + " des requêtes (" + nf(r.n) + "). Clic : inclure, Alt+clic ou − : exclure";
  return row;
}
function sitesCard(data) {
  const all = data.rows, card = el("section", "facet sites"), title = el("div", "h", el("h2", null, "Vhosts")), timed = hasTimes(all), find = siteFind.value.trim().toLowerCase();
  const by = (SITE_SORTS.find(([k]) => k === siteSort && (k !== "p95" || timed)) || SITE_SORTS[0]), name = (v) => valLabel("vhost", v).toLowerCase();
  const rows = (find ? all.filter((r) => name(r.v).includes(find)) : [...all]).sort((p, q) => by[3](q) - by[3](p) || q.n - p.n || (p.v < q.v ? -1 : 1));
  const wide = !!(find || open.facets.vhost), compared = all.some((r) => ratioOf(r) !== null);
  card.dataset.facet = "vhost"; card.classList.toggle("nox", !compared); card.classList.toggle("untimed", !timed);
  if (canFind()) title.append(siteFind);
  const head = el("div", "fhead", title);
  for (const [k, lab, tip] of SITE_SORTS) {
    if (k === "p95" && !timed) { head.append(el("span")); continue; }      // aucune durée dans les logs : ni colonne ni tri
    const b = btn("sort", lab + (k === by[0] ? " ↓" : ""), () => sortSites(k), "Trier par " + tip); b.dataset.keep = "sort-" + k; b.setAttribute("aria-pressed", String(k === by[0])); head.append(b);
  }
  const cx = el("span", "c cx", "avant"); if (compared) cx.title = "Débit comparé à la période de référence (" + R.baseline.label + ")";
  head.append(cx);
  const body = el("div", "rows" + (wide ? " scroll" : ""));
  const grow = (to) => { for (const r of rows.slice(body.childElementCount, to)) body.append(siteRow(r)); };
  grow(wide ? siteShown : 5);
  card.grow = () => { if (!wide || siteShown >= rows.length) return false; siteShown += SITE_STEP; grow(siteShown); return true; };
  if (wide) body.addEventListener("scroll", () => { siteTop = body.scrollTop; if (body.scrollTop + body.clientHeight > body.scrollHeight - 200) card.grow(); });
  card.append(head, body);
  const count = (n) => nf(n) + (n > 1 ? " sites" : " site");
  if (find) { const s = el("p", "q", rows.length ? count(rows.length) + " sur " + nf(all.length) : "Aucun site ne contient « " + siteFind.value.trim() + " »"); s.setAttribute("role", "status"); card.append(s); }
  else if (all.length > 5) { const b = btn("more", wide ? "Réduire" : "Voir les " + count(all.length), () => { open.facets.vhost = !wide; repaintSites(); }); b.dataset.keep = "more"; card.append(b); }
  return card;
}
function botGroups(data) {
  const fams = new Map();
  for (const r of data.rows || []) {
    const key = r.cls + "|" + r.fam;
    const g = fams.get(key) || {cls: r.cls, fam: r.fam, n: 0, b: 0, hasB: false, share: 0, agents: []};
    g.n += r.n; g.share += r.share || 0; if (r.b) { g.b += r.b; g.hasB = true; }
    if (!r.famOnly) g.agents.push(r);
    fams.set(key, g);
  }
  return sortRows([...fams.values()].map((g) => ({...g, v: g.fam, b: g.hasB ? g.b : null})), data.total || 0);
}
function renderBot(body, groups) {
  for (const g of groups) {
    const key = g.cls + "|" + g.fam, opened = !!open.fams[key];
    const row = frow("fam", g.fam, g.fam, g, {suffix: el("span", "tag", g.cls)}), label = row.firstChild;
    if (g.agents.length > 1 || (g.agents.length === 1 && g.agents[0].v !== g.fam)) {
      const tog = btn("unfold", opened ? "▾" : "▸", (ev) => { ev.stopPropagation(); open.fams[key] = !opened; renderFacets(); }, "Voir les agents"), cell = el("span", "fcell");
      tog.setAttribute("aria-expanded", String(opened)); label.replaceWith(cell); cell.append(label, tog);
    }
    body.append(row);
    if (opened) for (const a of g.agents) body.append(frow("agent", a.v, a.v, a, {sub: true}));
  }
}
function slowCard() {                                                      // seulement si les logs portent une durée
  const s = R.slow, card = el("section", "facet slow"), h = el("h2", null, "Les plus lents"), title = el("div", "h", h);
  if (!s) return null;
  card.dataset.facet = "slow";
  if (s.partial) { card.append(title, el("p", "q", "Trop de lignes pour classer cette vue : choisis un site ou une période.")); return card; }
  const kinds = [["vhost", "Sites"], ["uri", "Pages"]].filter(([k]) => (s[k] || []).length);
  if (!kinds.length) return null;
  const kind = (kinds.find(([k]) => k === open.slow) || (s.vhost.length > 1 ? kinds[0] : kinds[kinds.length - 1]))[0], rows = s[kind], max = Math.max(1, ...rows.map((r) => r.p95));
  for (const [k, lab] of kinds) {
    const t = btn("tog", lab, () => { open.slow = k; renderFacets(); }, k === "uri" ? "Pages, comptées par site" : "Sites");
    t.setAttribute("aria-pressed", String(k === kind)); title.append(t);
  }
  title.append(el("span", "sub", "médiane et p95 approchés (±12 %), " + s.min + " requêtes au moins"));
  h.title = "Triés par p95. Médiane et p95 sont lus dans un histogramme : à ±12 % de la vraie mesure";
  card.append(el("div", "fhead", title, el("span", "c", "médiane"), el("span", "c", "p95"), el("span", "c", "req")));
  const limit = open.facets.slow ? 50 : 5, many = new Set((s.uri || []).map((r) => r.vhost)).size > 1, body = el("div", "rows");
  for (const r of rows.slice(0, limit)) {
    const site = kind === "uri" && r.vhost !== NO_VHOST ? r.vhost : null;
    const cells = [el("span", "p", dur(r.p50)), el("span", "n", dur(r.p95)), el("span", "p", nf(r.n))];
    const row = frow(kind, r.v, valLabel(kind, r.v), {n: r.n, share: r.p95 / max}, {cells, prefix: many && site ? el("span", "host", site) : null, pick: (neg) => {
      if (neg || !site || (st.inc.vhost || []).includes(site)) { addFilter(kind, r.v, neg); return; }
      commit(() => { for (const [d, x] of [["vhost", site], ["uri", r.v]]) { const l = st.inc[d] = st.inc[d] || []; if (!l.includes(x)) { l.push(x); order.push("inc|" + d + "|" + x); } } });
    }});
    if (site) row.firstChild.title = site + r.v + ". Clic : ce site et cette page, Alt+clic ou − : exclure la page";
    body.append(row);
  }
  if (rows.length > 5) body.append(btn("more", open.facets.slow ? "Réduire" : (rows.length - 5) + (rows.length > 6 ? " autres" : " autre"), () => { open.facets.slow = !open.facets.slow; renderFacets(); }));
  card.append(body);
  return card;
}
function facetSpans(ids) {                                                 // largeurs selon le contenu, rangs toujours pleins (12 colonnes)
  const slow = ids.includes("slow"), node = ids.includes("node"), third = slow ? (node ? [8, 4] : [12]) : [];
  if (slow || node) {
    const rest = facetSpans(ids.filter((d) => d !== "slow" && d !== "node"));
    if (slow) return [...rest, ...third];
    return ids.includes("uri") && ids.includes("ip") ? [...rest.slice(0, -2), 5, 4, 3] : [...rest, 12];
  }
  const up = ids.filter((d) => d !== "uri" && d !== "ip"), low = ids.length - up.length;
  const first = up.length === 3 ? [4, 3, 5] : up.length === 2 ? (up[0] === "status" ? [4, 8] : [8, 4]) : up.map(() => 12);
  return [...first, ...(low === 2 ? [8, 4] : low === 1 ? [12] : [])];
}
function renderFacets() {
  const box = $("facets"), kept = document.activeElement && document.activeElement.dataset.keep;
  const focus = document.activeElement && document.activeElement.classList && document.activeElement.classList.contains("fv") ? [document.activeElement.dataset.dim, document.activeElement.dataset.val, document.activeElement.closest(".facet").dataset.facet] : null;
  const cards = FACETS.map(facetCard).filter(Boolean), slow = slowCard();
  if (slow) cards.splice(cards.length && cards[cards.length - 1].dataset.facet === "node" ? -1 : cards.length, 0, slow);
  for (const [i, span] of facetSpans(cards.map((c) => c.dataset.facet)).entries()) cards[i].classList.add("s" + span);
  box.replaceChildren(...cards);
  const list = box.querySelector(".sites .scroll"); if (list) list.scrollTop = siteTop;
  if (kept) { const t = box.querySelector('[data-keep="' + kept + '"]'); if (t) t.focus({preventScroll: true}); }
  if (who) { if (whoisBtn(who) && WHO.has(who)) showWhois(who, WHO.get(who)); else if (!whoisBtn(who)) closeWhois(); }
  if (focus) { const t = [...box.querySelectorAll(".fv")].find((b) => b.dataset.dim === focus[0] && b.dataset.val === focus[1] && b.closest(".facet").dataset.facet === focus[2]); if (t) t.focus({preventScroll: true}); }
}

// ------------------------------------------------------------------ « Qui possède cette IP ? » (RDAP, une requête par clic)
const WHO = new Map();          // réponses déjà obtenues (mémoire de la page seulement, jamais exportées)
let who = null;                 // IP du popover ouvert
const whoBox = el("div", "whois"); whoBox.id = "whois"; whoBox.setAttribute("role", "status"); whoBox.hidden = true;      // déplié sous la ligne
const whoisBtn = (ip) => [...document.querySelectorAll("#facets .who")].find((b) => b.dataset.ip === ip) || null;
function whoLabel(ip) {
  const w = WHO.get(ip);
  if (!w) return "whois";
  return w.state === "private" ? "réseau privé" : w.state === "doc" ? "documentation" : w.org.split(" ")[0].replace(/,$/, "") + (w.country ? ", " + w.country : "");
}
function addWhois(row, value) {
  if (!UI.whois || MODE === "export" || st.net === "16" || value === "non-IP") return;      // /16 : plusieurs titulaires
  const ip = value.split("/")[0], label = row.firstChild, cell = el("span", "fcell");
  const b = btn("who" + (WHO.has(ip) ? " known" : ""), whoLabel(ip), (ev) => { ev.stopPropagation(); askWhois(ip); },
    "Qui possède cette IP ? (w) Interroge le registre officiel, pour cette adresse seulement");
  b.dataset.ip = ip; b.setAttribute("aria-expanded", "false"); b.setAttribute("aria-controls", "whois");
  label.replaceWith(cell); cell.append(label, b);
}
function closeWhois() {
  const b = who && whoisBtn(who); if (b) b.setAttribute("aria-expanded", "false");
  who = null; whoBox.hidden = true; whoBox.remove();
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
  const b = whoisBtn(ip); if (!b) return;
  const place = [w.country && countryName(w.country), w.range, w.asn, w.net].filter(Boolean).join(", ");
  whoBox.replaceChildren(el("span", "org", w.org), place ? ", " + place : "");
  // démo : annoncée une seule fois, en tête de page
  const src = w.state === "demo" ? "" : [w.detail, w.source && "source " + w.source, (w.state === "private" || w.state === "doc") && "aucune requête envoyée"].filter(Boolean).join(", ");
  if (src) whoBox.append(el("div", "q src", src));
  whoBox.hidden = false; b.setAttribute("aria-expanded", "true"); b.closest(".frow").after(whoBox);
}

// ------------------------------------------------------------------ actions (mitigation)
function primary() { return (R && R.actions || [])[0] || null; }
function defaultTab(a) { const names = a.tabs.map((t) => t.name); return names.includes("Nginx") ? "Nginx" : names[0]; }
function actionText(a) {                                                    // « Bloquer x (Nginx 444) » → ce que fait la règle, puis où
  const m = /^(.*) \((.*)\)$/.exec(a.title);
  return m ? [m[1], m[2].replace(/^(\S+) (\d{3})$/, "$1, réponse $2")] : [a.title, a.level];
}
function renderActionBar() {
  const box = $("actionbar"); box.replaceChildren();
  const a = primary(), key = (b, k, id) => { b.append(el("kbd", null, k)); if (id) b.id = id; return b; };
  if (!a) box.append(el("span", "q", MODE === "live" && !UI.disabled ? "Préparation des filtres…" : "Règle disponible pour la vue exportée seulement"));
  else {
    const [what, where] = actionText(a), t = btn("link t", what, () => togglePanel(a), "Voir la règle, le test et le retour arrière");
    t.setAttribute("aria-expanded", String(!!panelState)); box.append(t, el("span", "lvl", where));
  }
  box.append(el("span", "grow"), key(btn("btn", "Commande zgrep ", copyZgrep, "Copier la vérification dans les logs"), MODK + " ⇧ L", "zgrep-btn"),
    key(btn("btn", "Actions ", togglePalette, "Toutes les actions et l'aide"), MODK + " K"));
  if (a) box.append(key(btn("btn primary", "Copier la règle ", () => copyPrimary(), "Copier (c)"), "c", "rule-btn"));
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
  const head = el("div", "hd", el("h2", null, actionText(act)[0]), el("span", "q", actionText(act)[1]), el("span", "grow"));
  const close = btn("btn", "Fermer ", () => togglePanel()); close.append(el("kbd", null, "Esc")); head.append(close);
  const list = el("div", "tabs");
  for (const other of R.actions || []) if (other !== act) list.append(btn(null, other.title, () => { panelState = {action: other, tab: null}; renderPanel(); }));
  const tabs = el("div", "tabs");
  tabs.setAttribute("role", "tablist");
  for (const t of act.tabs) { const b = btn(null, t.name, () => { s.tab = t.name; renderPanel(); }); b.setAttribute("role", "tab"); b.setAttribute("aria-selected", String(t.name === tab)); tabs.append(b); }
  const cur = act.tabs.find((t) => t.name === tab);
  p.append(head);
  if (act.warning) p.append(el("div", "warn-l", act.warning));
  p.append(tabs);
  if (cur) {
    const cp = btn("btn edge", "Copier", () => copy(cur.code, cp));
    p.append(el("div", "hd", el("span", "q", cur.note || ""), el("span", "grow"), cp), el("pre", "code", cur.code));
  }
  if (act.test) p.append(el("div", "q", "Tester"), el("pre", "code", act.test));
  if (act.rollback && act.rollback !== "—") p.append(el("div", "q", "Retour arrière : " + act.rollback));
  if (list.childNodes.length) p.append(el("div", "q", "Autres actions"), list);
  p.hidden = false;
}
function copyPrimary() {
  const a = panelState ? panelState.action : primary();
  if (!a) { toast("Pas d'action pour cette vue"); return; }
  const tab = panelState && panelState.tab ? panelState.tab : defaultTab(a);
  const t = a.tabs.find((x) => x.name === tab) || a.tabs[0];
  copy(t.code, $("rule-btn"));
}
function findTab(name) {
  for (const a of R.actions || []) { const t = a.tabs.find((x) => x.name === name); if (t) return [a, t]; }
  return [null, null];
}
function copyZgrep() { const [a, t] = findTab("Vérifier"); if (t) copy(t.code, $("zgrep-btn")); else toast("Pas de commande de vérification"); }
function openSample() { const [a] = findTab("Échantillon"); if (a) togglePanel(a, "Échantillon"); else toast("Échantillon : disponible avec la base de filtres"); }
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
  const w = R.window || {}, causes = R.causes || [], c = causes[0], F = R.facets || {}, tot = R.totals || {}, out = [];
  const day = (ts) => dm(ts) + "/" + dt(ts).getUTCFullYear(), tz = (TZ < 0 ? "-" : "+") + pad(Math.floor(Math.abs(TZ) / 3600)) + ":" + pad(Math.floor(Math.abs(TZ) % 3600 / 60));
  const from = w.from || T0, to = w.to || tsOf(N), sameDay = day(from) === day(to - 1);
  const when = day(from) + " " + hm(from) + " → " + (sameDay ? "" : day(to) + " ") + hm(to) + " (UTC" + tz + ")";
  const top = (title, rows, line, n) => { if (rows.length) out.push("", "**" + title + "**", ...rows.slice(0, n || 5).map((r) => "- " + line(r))); };
  const part = (r) => " : " + nf(r.n) + " req (" + pct(r.share || 0) + ")";
  out.push("## Post-mortem · " + when, "");
  if (c) { out.push("- **Cause** : " + mdCode(c.cause)); if (c.effects) out.push("- **Effets** : " + mdCode(c.effects)); }
  else if (!R.causes) out.push("- **Constat** : " + mdCode(D.verdict.line || "aucune requête"));
  for (const o of causes.slice(1, 3)) out.push("- **Aussi** : " + mdCode(o.cause));
  for (const f of causes.filter((s) => s.name !== "scanner").flatMap((s) => s.facts || []).slice(0, 4)) out.push("- Détail : " + mdCode(f));
  out.push("- Référence : " + ((R.baseline || {}).label || "aucune"));
  out.push("- Filtres : " + (order.filter((k) => k !== "time").map((k) => mdCode(chipName(k))).join(" · ") || "aucun"));
  if (!D.demo) out.push("- Sources : " + (D.nodes || []).map(mdCode).join(", ")); else out.push("- Sources : démo, données fictives");
  if (R.ignored && R.ignored.length) out.push("- Attention : filtres non appliqués à cette vue figée : " + R.ignored.join(", "));
  if (!WATCH) out.push("- À regarder : sites non contrôlés, la base de filtres manque");
  if (WATCH && cover.on) out.push("- Période contrôlée : " + cover.period + ", " + cover.on.replace(/^sur /, "") + (cover.whole ? "" : " ; le reste n'est pas contrôlé"));
  if (WATCH && !WATCH.total) out.push("- À regarder : rien de critique " + (cover.on || "sur tous les logs chargés"));
  if (WATCH) top("À regarder, sur tous les logs chargés" + (WATCH.total > WATCH.rows.length ? " (" + WATCH.rows.length + " alertes sur " + nf(WATCH.total) + ")" : ""), WATCH.rows, (a) => (a.level === "crit" ? "critique : " : "à surveiller : ") + mdCode(a.title) + ", " + a.figure + ", " + a.basis);
  out.push("", "**Chiffres**");
  for (const k of R.kpis || []) out.push("- " + k.title + " : " + [k.value, k.sub, k.ratio_label && !k.ratio_label.startsWith("—") ? k.ratio_label : ""].filter(Boolean).join(", "));
  const note = (f) => (F[f] && F[f].note ? " (" + F[f].note + ")" : "");
  top("Sites touchés", ((F.vhost || {}).rows || []).filter((r) => r.v !== NO_VHOST), (r) => mdCode(r.v) + part(r) + (r.c5 ? " · 5xx " + share(r.c5, r.n) : ""));
  top("Bots et User-Agents (" + unverShort().replace(/\.$/, "") + ")", (F.bot || {}).rows || [], (r) => mdCode(r.v) + " " + r.cls + part(r));
  top("Codes HTTP", (F.status || {}).rows || [], (r) => mdCode(r.v) + part(r), 6);
  top("Pages les plus appelées" + note("uri"), (F.uri || {}).rows || [], (r) => mdCode(r.v) + part(r));
  top("IP / réseaux" + note("ip"), (F.ip || {}).rows || [], (r) => mdCode(r.v) + part(r) + (WHO.has(r.v) ? " · " + mdCode(whoLabel(r.v)) : ""));
  const slow = R.slow || {}, times = (r) => " : médiane " + dur(r.p50) + ", p95 " + dur(r.p95) + ", " + nf(r.n) + " req";
  if ((slow.vhost || []).length > 1) top("Sites les plus lents (durées à ±12 %)", slow.vhost, (r) => mdCode(r.v) + times(r));
  top("Pages les plus lentes (durées à ±12 %)", slow.uri || [], (r) => mdCode((r.vhost === NO_VHOST ? "" : r.vhost) + r.v) + times(r));
  const p = probesSeen();
  if (p && p.n) {
    top("Sondes de chemins sensibles : " + nf(p.n) + " req, " + (p.ips_capped ? "≥ " : "") + nf(p.ips) + " IP, " + nf(p.ok) + " en 200 ou 206" + (R.sensitive ? "" : " (toute la période)"), topProbes(),
      (h) => mdCode(h.v) + " : " + nf(h.n) + " req" + (h.ok ? " · **" + nf(h.ok) + " en 200 ou 206" + (h.secret ? ", à vérifier" : "") + "**" : " · aucun 200"));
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
function copyPostmortem() { if (R) copy(postmortem(), $("pm-btn")); }
function reloadLogs() { const f = $("refresh-form"); if (f) f.requestSubmit(); else toast("Relecture : UI locale seulement"); }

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
  for (const r of ((F.vhost || {}).rows || []).filter((r) => r.v.toLowerCase().includes(t)).slice(0, 10)) add("vhost", r.v);
  for (const r of (F.node || {}).rows || []) add("node", r.v);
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
      for (const facet of ["vhost", "node", "agent", "uri", "ip"]) {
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
  {keys: "↵", label: "Inclure la ligne focalisée, sinon isoler la cause de la vue", run: isolate},
  {keys: "-  Alt ↵", label: "Exclure la ligne focalisée", run: () => excludeFocused()},
  {keys: "↑ ↓ ← →", label: "Se déplacer dans une facette, entre facettes"},
  {keys: "w", label: "Qui possède l'IP focalisée ? (registre officiel)", run: () => whoisFocused()},
  {keys: "i", label: "Inverser le chip focalisé (+ ⇄ −)", run: () => invertFocused()},
  {keys: "Esc", label: "Reculer d'une couche (panneau, recherche, dernier chip)", run: () => escLayer()},
  {keys: IS_MAC ? "⌘Esc" : "⇧Esc", label: "Tout effacer", run: clearAll},
  {keys: MODK + " Z", label: "Annuler", run: undo},
  {keys: "1–9  0", label: "Aller au pic N, tout", run: null},
  {keys: "c", label: "Copier la mitigation", run: () => copyPrimary()},
  {keys: MODK + " ⇧ L", label: "Copier la vérification zgrep", run: copyZgrep},
  {keys: MODK + " ⇧ M", label: "Copier le post-mortem Markdown (ticket Linear, Jira, Slack)", run: copyPostmortem},
  {keys: "r", label: "Relire (UI locale)", run: reloadLogs},
  {keys: "l", label: "Échantillon de lignes brutes (commande, 10 lignes)", run: openSample},
  {keys: MODK + " K", label: "Actions et aide", run: null},
];
let palSel = 0, palItems = [];
function paletteItems(text) {
  const items = KEYMAP.filter((k) => k.run).map((k) => ({label: k.label, keys: k.keys, run: k.run}));
  items.push({label: sortBy === "base" ? "Trier les facettes par volume" : "Trier les facettes par ×baseline", keys: "", run: () => { sortBy = sortBy === "base" ? "n" : "base"; renderFacets(); }});
  const sites = ((R && R.facets || {}).vhost || {}).rows || [];
  if (siteFind.isConnected) items.push({label: "Chercher un site", keys: "", run: () => siteFind.focus()});
  if (sites.length > 1) for (const [k, , tip] of SITE_SORTS) if (k !== "p95" || hasTimes(sites)) items.push({label: "Trier les sites par " + tip, keys: "", run: () => sortSites(k)});
  peaksShown().slice(0, 9).forEach((p, k) => items.push({label: "Aller au pic " + (k + 1) + ", " + p.label, keys: String(k + 1), run: () => setTime(p.a, p.b)}));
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
    const fill = () => {
    palItems = paletteItems(inp.value); palSel = Math.min(palSel, Math.max(0, palItems.length - 1));
    list.replaceChildren(...palItems.map((it, k) => { const b = btn(null, null, () => runPal(k)); b.append(el("span", null, it.label), el("kbd", null, it.keys || "↵")); b.setAttribute("aria-selected", String(k === palSel)); b.tabIndex = -1; return b; }));
  };
  inp.addEventListener("input", () => { palSel = 0; fill(); });
  inp.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") { ev.preventDefault(); palSel = (palSel + (ev.key === "ArrowDown" ? 1 : -1) + palItems.length) % Math.max(1, palItems.length); fill(); }
    else if (ev.key === "Enter") { ev.preventDefault(); runPal(palSel); }
  });
  p.append(inp, list); p.hidden = false; fill(); inp.focus();
}
function runPal(k) { const it = palItems[k]; $("palette").hidden = true; if (it && it.run) it.run(); }

// ------------------------------------------------------------------ clavier (AZERTY sans Vim, Item 32)
function focusedRow() { const a = document.activeElement; return a && a.classList && a.classList.contains("fv") ? a : null; }
function excludeFocused() { const f = focusedRow(); if (f) addFilter(f.dataset.dim, f.dataset.val, true); }
function whoisFocused() {
  const f = focusedRow(), b = f && f.dataset.dim === "ip" ? f.parentNode.querySelector(".who") : document.querySelector("#facets .who");
  if (b) { if (!f) b.focus(); askWhois(b.dataset.ip); } else toast("Pas d'IP dans cette vue");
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
  if (ev.key === "ArrowDown" && !rows[i + 1] && card.grow && card.grow()) rows.push(...[...card.querySelectorAll(".fv")].slice(i + 1));
  if (ev.key === "ArrowDown" && rows[i + 1]) rows[i + 1].focus();
  else if (ev.key === "ArrowUp" && rows[i - 1]) rows[i - 1].focus();
  else if (ev.key === "ArrowUp" && card.contains(siteFind)) siteFind.focus();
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
    else { const p = peaksShown()[k - 1]; if (p) setTime(p.a, p.b); else toast("Pas de pic " + k); }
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
$("pm-btn").addEventListener("click", copyPostmortem);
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
new ResizeObserver(() => { cancelAnimationFrame(rz); rz = requestAnimationFrame(() => { if (R) draw(); }); }).observe(svg);
})();
"""


# --------------------------------------------------------------------------- écran d'accueil (logpeek sans argument)

def render_home(*, nonce: str, csrf: str, error: str | None = None, value: str = "", current: bool = False,
                cwd: str = "", refused: str | None = None, presence: str | None = None) -> str:
    """Accueil : un seul champ (chemin local ou ``serveur:/chemin``), les sources récentes, la démo.

    Le serveur reconnaît la forme saisie (``kind=source``). ``value`` : saisie refusée, laissée en place sous
    l'erreur. ``cwd`` sert seulement à mémoriser un chemin relatif en absolu dans les récents (``localStorage``).
    """
    token = _e(csrf)
    flash = f'{_icon("crit")}<span>{_e(error[:1].upper() + error[1:])}</span>' if error else ""
    back = '<a class="btn" href="/">Revenir à l\'analyse</a>' if current else ""
    body = f"""
<header class="top">{BRAND}<span class="grow"></span><div class="acts">{back}</div></header>
<main class="home">
  <div>
    <h1>Ouvrir des logs</h1>
    <form method="post" action="/load" id="open">
      <input type="hidden" name="csrf" id="csrf" value="{token}"><input type="hidden" name="kind" id="kind" value="source">
      <div class="omni"><input name="value" id="path" type="text" maxlength="1024" placeholder="Chemin, dossier ou serveur:/chemin…"
        value="{_e(value)}" autocomplete="off" autocapitalize="off" spellcheck="false" autofocus role="combobox" aria-expanded="true"
        aria-controls="list" aria-autocomplete="list" data-cwd="{_e(cwd)}"
        aria-label="Fichier, dossier ou serveur:/chemin, Tab pour compléter">
        <button type="submit" class="btn primary">Analyser</button></div>
    </form>
    <p class="say{' err' if error else ''}" id="status" role="status" aria-live="polite">{flash}</p>
    {_refused(refused)}
    <div id="list" role="listbox" aria-label="Sources"></div>
    <noscript><form method="post" action="/load"><input type="hidden" name="csrf" value="{token}"><input type="hidden"
      name="kind" value="demo"><button type="submit" class="btn">Incident de démonstration</button></form></noscript>
  </div>
  <aside>
    <h2>Ce que logpeek sait lire</h2>
    <dl><dt>Dossier</dt><dd>/var/log/nginx/</dd><dt>Fichier</dt><dd>access.log.2.gz</dd>
      <dt>Serveur</dt><dd>web1:/var/log/nginx/</dd></dl>
    <p>Un fichier peut aussi être déposé n'importe où dans cette fenêtre, ou
      <button type="button" class="link" id="pick">choisi sur le disque</button>.</p>
    <input type="file" id="file" multiple accept=".log,.gz,.txt,.1,.2,.3" hidden>
  </aside>
</main>
<footer class="keys"><span><kbd>Tab</kbd> compléter</span><span><kbd>↑ ↓</kbd> choisir</span><span><kbd>↵</kbd> ouvrir</span></footer>"""
    return f"""<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{_e(csp(nonce, forms=True, connect=True, live=presence))}">
<meta name="referrer" content="same-origin">
<meta name="color-scheme" content="dark">
{FAVICON}
<title>Ouvrir des logs, logpeek</title>
<style nonce="{_e(nonce)}">{font_css()}{_CSS}{_HOME_CSS}</style>
</head>
<body>
<div class="page">
{body}
</div>
<script nonce="{_e(nonce)}">{_HOME_JS}</script>{_presence_script(nonce, presence)}
</body>
</html>
"""


_HOME_CSS = """
.home{display:grid;grid-template-columns:minmax(0,7fr) minmax(0,4fr);column-gap:72px;padding:72px 0 var(--s6)}
.home h1{font:600 var(--t-l)/26px var(--font-display);letter-spacing:-.012em;color:var(--text);margin-bottom:var(--s3)}
.omni{display:flex;align-items:center;height:44px;padding:0 6px 0 14px;border:1px solid var(--line-strong);border-radius:var(--r-ctl)}
.omni:focus-within{border-color:var(--mauve-light);outline:1px solid var(--mauve-light)}
.omni input{all:unset;flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;color:var(--text);font:400 var(--t-m)/20px var(--font-mono);font-variant-ligatures:none}
.say{display:flex;align-items:baseline;gap:var(--s2);padding:var(--s2) 14px 0;overflow-wrap:anywhere}
.say:empty{display:none}
.say.err{color:var(--text)}
.home .refused{padding:var(--s4) 14px 0}
.home .refused .code{margin-bottom:0;background:var(--ink-raised)}
.g{display:flex;justify-content:space-between;padding:var(--s4) 14px var(--s1);color:var(--muted)}
.row{display:grid;grid-template-columns:minmax(0,1fr) auto;column-gap:var(--s4);align-items:center;height:32px;padding:0 14px;
border-radius:var(--r-ctl);cursor:pointer;color:var(--text-soft);scroll-margin:var(--s2)}
.row .nm{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.row .mono{font-family:var(--font-mono);font-variant-ligatures:none}
.row:hover{color:var(--text)}
.row[aria-selected=true]{background:var(--ink-high);color:var(--text)}
.row .end{color:var(--muted)}
.row[aria-selected=true] .when,.row:not([aria-selected=true]) kbd{display:none}
.comp{max-height:352px;overflow:auto;margin-top:var(--s2);overscroll-behavior:contain}
.home aside{padding-top:46px}
.home dl{display:grid;grid-template-columns:72px minmax(0,1fr);row-gap:var(--s2);margin:var(--s2) 0 var(--s4)}
.home dt{color:var(--muted)}
.home dd{font-family:var(--font-mono);font-variant-ligatures:none;overflow-wrap:anywhere}
.home aside p{max-width:38ch}
.keys{position:fixed;bottom:var(--s4);display:flex;gap:var(--s4);color:var(--muted)}
.keys kbd{color:var(--text-soft);margin-right:var(--s1)}
body.over::after{content:"";position:fixed;inset:var(--s1);border:2px solid var(--mauve-light);border-radius:var(--r-float);pointer-events:none}
@media (max-width:900px){.home{grid-template-columns:minmax(0,1fr);padding-top:var(--s5)}.home aside{padding-top:var(--s5)}.keys{display:none}}
"""

_HOME_JS = r"""
(() => {
"use strict";
const $ = (id) => document.getElementById(id);
const say = $("status"), csrf = $("csrf").value, form = $("open"), field = $("path"), kind = $("kind"), list = $("list");
function el(tag, cls, ...kids) { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids); return e; }
function tell(text, err) { say.textContent = text; say.classList.toggle("err", !!err); }
let locked = false;
function busy(text) { locked = true; for (const b of document.querySelectorAll("button, input")) b.disabled = true; tell(text); }
window.addEventListener("pageshow", (ev) => { if (ev.persisted) location.reload(); });      // retour arrière : champs réactivés

// ------------------------------------------------------------------ sources récentes (ce navigateur seulement)
const RECENT = "logpeek.recents", PENDING = "logpeek.pending";
function stored(key) { try { return JSON.parse(localStorage.getItem(key)); } catch (e) { return null; } }
function store(key, value) { try { if (value === null) localStorage.removeItem(key); else localStorage.setItem(key, JSON.stringify(value)); } catch (e) { /* stockage refusé : pas de récents */ } }
const valid = (r) => !!r && typeof r.value === "string" && r.value.length > 0 && r.value.length <= 1024;
const recents = () => { const l = stored(RECENT); return Array.isArray(l) ? l.filter(valid).slice(0, 5) : []; };
const isServer = (v) => /^ssh:\/\//.test(v) || /^[A-Za-z0-9_][\w.@-]*:(?!$)/.test(v);
function remember(value) {
  if (!isServer(value) && !/^[/~]/.test(value) && field.dataset.cwd) value = field.dataset.cwd.replace(/\/$/, "") + "/" + value.replace(/^\.\//, "");
  store(PENDING, {value, at: Date.now()});           // confirmé au prochain accueil, si la lecture a réussi
}
{
  const last = stored(PENDING);
  if (valid(last) && !say.classList.contains("err")) store(RECENT, [last, ...recents().filter((r) => r.value !== last.value)].slice(0, 5));
  store(PENDING, null);
}
function when(at) {
  if (typeof at !== "number") return "";             // entrée d'une version sans date
  const day = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime(), n = Math.round((day(new Date()) - day(new Date(at))) / 864e5);
  return n <= 0 ? "aujourd'hui" : n === 1 ? "hier" : new Date(at).toLocaleDateString("fr-FR", {day: "numeric", month: "short"});
}

// ------------------------------------------------------------------ une seule liste sous le champ : récents et démo, ou complétion
let rows = [], sel = -1, found = null, seq = 0, timer = 0, dismissed = false;     // dismissed : complétion fermée par Esc
const completing = () => !!found && !dismissed && field.value !== "";
function paint() {
  rows.forEach((r, k) => { r.node.setAttribute("aria-selected", String(k === sel)); });
  if (sel >= 0) { field.setAttribute("aria-activedescendant", rows[sel].node.id); rows[sel].node.scrollIntoView({block: "nearest"}); } else field.removeAttribute("aria-activedescendant");
}
function addRow(box, label, mono, end, run) {
  const node = el("div", "row", el("span", "nm" + (mono ? " mono" : ""), label), el("span", "end", el("span", "when", end), el("kbd", null, "↵")));
  node.id = "row-" + rows.length; node.title = label; node.setAttribute("role", "option"); node.addEventListener("click", run);
  rows.push({node, run}); box.append(node);
}
function showSources() {
  rows = []; list.replaceChildren(); const past = recents();
  if (past.length) {
    const forget = el("button", "link", "Oublier"); forget.type = "button"; forget.id = "forget"; forget.title = "Effacer cette liste (elle n'existe que dans ce navigateur)";
    forget.addEventListener("click", () => { store(RECENT, null); showSources(); field.focus(); });
    list.append(el("div", "g", el("span", null, "Récents"), forget));
    for (const r of past) addRow(list, r.value, true, when(r.at), () => send("source", r.value));
  }
  list.append(el("div", "g", "Sans logs sous la main"));
  addRow(list, "Incident de démonstration", false, "9 500 lignes fictives", () => send("demo", ""));
  sel = field.value ? -1 : 0; paint();
}
function showCompletion() {
  const items = found.items;
  if (items.length === 1 && items[0].path === found.prefix) { rows = []; sel = -1; list.replaceChildren(); return; }      // chemin complet
  rows = []; sel = -1; list.replaceChildren(); const box = el("div", "comp"); list.append(box);
  if (!items.length) box.append(el("div", "g", "Aucun dossier ni log lisible à cet endroit"));
  items.forEach((it) => addRow(box, it.name, true, it.dir ? "dossier" : "", () => { field.focus(); setPath(it.path); }));
  if (found.more) box.append(el("div", "g", "et " + found.more + " autres"));
  paint();
}
function refresh() {
  if (!field.value || dismissed) showSources(); else if (isServer(field.value)) { rows = []; sel = -1; list.replaceChildren(); } else if (found) showCompletion();
}
async function complete() {
  clearTimeout(timer);
  const value = field.value, my = ++seq;
  if (!value || isServer(value)) { found = null; refresh(); return false; }
  let data = null;
  try {
    const res = await fetch("/api/complete?prefix=" + encodeURIComponent(value), {headers: {"X-Logpeek": "1"}, credentials: "same-origin", cache: "no-store"});
    if (res.ok) data = await res.json();
  } catch (e) { data = null; }
  if (my !== seq || field.value !== value || locked) return false;
  found = data; if (data) refresh();
  return !!data;
}
function guarantee() { tell(isServer(field.value) ? "Lecture seule par SSH, limitée à 5 Mo/s." : ""); }      // affichée au moment où elle compte
function setPath(value) { field.value = value; field.setSelectionRange(value.length, value.length); field.scrollLeft = field.scrollWidth; dismissed = false; sel = -1; paint(); guarantee(); return complete(); }
const canAdvance = () => found.common !== field.value || found.items.length > 1;
function advance() { if (found.common !== field.value) setPath(found.common); else { sel = 0; paint(); } }
function move(d) { const n = rows.length; if (n) { sel = sel < 0 ? (d > 0 ? 0 : n - 1) : (sel + d + n) % n; paint(); } }
list.addEventListener("pointerdown", (ev) => { if (ev.target.closest(".row")) ev.preventDefault(); });      // le champ garde le focus
field.addEventListener("input", () => { dismissed = false; guarantee(); clearTimeout(timer); if (field.value) { sel = -1; paint(); } if (!field.value) { found = null; refresh(); } else timer = setTimeout(complete, 50); });
field.addEventListener("keydown", (ev) => {
  if (ev.ctrlKey || ev.metaKey || ev.altKey || ev.shiftKey || ev.isComposing) return;
  const fresh = found && found.prefix === field.value;
  if (ev.key === "Tab") {
    if (!field.value || dismissed || isServer(field.value)) return;          // rien à compléter : Tab change de champ
    if (sel >= 0) { ev.preventDefault(); rows[sel].run(); return; }
    if (fresh) { if (canAdvance()) { ev.preventDefault(); advance(); } return; }
    ev.preventDefault();                                                    // frappe plus rapide que la réponse
    complete().then((ok) => { if (ok && canAdvance()) advance(); });
  } else if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
    ev.preventDefault();
    const d = ev.key === "ArrowDown" ? 1 : -1;
    if (!field.value || dismissed || fresh) move(d); else complete().then((ok) => { if (ok) move(d); });      // liste périmée : la rafraîchir d'abord
  } else if (ev.key === "Enter" && sel >= 0) { ev.preventDefault(); rows[sel].run(); }
  else if (ev.key === "Escape" && completing()) { ev.preventDefault(); dismissed = true; refresh(); }
});

// ------------------------------------------------------------------ ouvrir : champ, récents, démo, dépôt n'importe où
function send(what, value) { if (locked) return; kind.value = what; field.value = value; form.requestSubmit(); }
form.addEventListener("submit", (ev) => {
  const value = field.value.trim();
  if (kind.value === "source" && !value) { ev.preventDefault(); if (sel >= 0) rows[sel].run(); return; }
  if (kind.value === "source") remember(value);
  const text = kind.value === "demo" ? "Génération de l'incident…" : isServer(value) ? "Lecture par SSH, limitée à 5 Mo/s…" : "Lecture…";
  setTimeout(() => busy(text), 0);
});
const OK = /^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/, EXT = /(\.log|\.txt|\.gz|\.log\.\d{1,3})$/i;
async function upload(files) {
  files = [...files];
  if (!files.length || locked) return;
  for (const f of files) if (!OK.test(f.name) || !EXT.test(f.name)) { tell(f.name + " : .log, .gz ou .txt seulement (nom sans espace)", true); return; }
  const total = files.reduce((s, f) => s + f.size, 0);
  if (total > 256 * 1024 * 1024) { tell("Plus de 256 Mo : indique plutôt le chemin dans le champ", true); return; }
  busy("Envoi local de " + files.length + " fichier" + (files.length > 1 ? "s" : "") + "…");
  for (let k = 0; k < files.length; k++) {
    let res, data;
    try {
      res = await fetch("/upload", {method: "POST", body: files[k], credentials: "same-origin", headers: {
        "Content-Type": "application/octet-stream", "X-Logpeek": "1", "X-Logpeek-Csrf": csrf,
        "X-Logpeek-Name": encodeURIComponent(files[k].name), "X-Logpeek-Batch": (k + 1) + "/" + files.length}});
      data = await res.json();
    } catch (e) { data = {error: "UI locale injoignable"}; res = {ok: false}; }
    if (!res.ok && data.next) { location.href = data.next; return; }      // lu mais rien de reconnu : l'accueil montre pourquoi
    if (!res.ok) { tell(data.error || "envoi refusé", true); setTimeout(() => location.reload(), 2600); return; }
    if (data.next) { location.href = data.next; return; }
  }
}
const file = $("file");
$("pick").addEventListener("click", () => file.click());
file.addEventListener("change", () => upload(file.files));
document.addEventListener("dragover", (ev) => { ev.preventDefault(); document.body.classList.add("over"); });
document.addEventListener("dragleave", (ev) => { if (!ev.relatedTarget) document.body.classList.remove("over"); });
document.addEventListener("drop", (ev) => { ev.preventDefault(); document.body.classList.remove("over"); upload(ev.dataTransfer.files); });

refresh(); if (field.value) { field.setSelectionRange(field.value.length, field.value.length); showSources(); }
})();
"""
