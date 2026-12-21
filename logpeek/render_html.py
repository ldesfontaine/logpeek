"""Rendu HTML autonome : UI locale et rapport exporté (même moteur, aucune ressource externe).

Mise en page : verdict sur une ligne, chiffres clés, timeline SVG interactive (clic sur une barre
ou un pic, glisser pour sélectionner), puis 2 colonnes dès 700 px : à gauche « Ce qui a changé »
et les filtres, à droite (sticky) les fiches de la fenêtre ou le profil d'une IP / d'un vhost.
Aucun saut de scroll : tout se met à jour sur place.

Sécurité (les logs sont des données hostiles : User-Agent et URL contrôlés par n'importe qui) :
- côté Python, toute valeur passe par ``_e`` (``html.escape``, guillemets compris) ;
- les données sont embarquées en JSON inerte (``<``, ``>``, ``&``, U+2028/9 échappés) ;
- côté JS, construction DOM uniquement (``textContent`` / ``createElement``), jamais ``innerHTML`` ;
- CSP ``default-src 'none'`` + style et script à nonce, aucun ``style=`` inline ;
- en export : aucun chemin local, aucun utilisateur SSH, aucune requête possible vers l'extérieur.
"""

from __future__ import annotations

import copy
import html
import json
import time

from .analyzer import fmt_factor, fmt_int, fmt_pct

PALETTE = {"ink": "#18131f", "ink-raised": "#201927", "ink-high": "#2a2132", "mauve": "#69407b",
           "mauve-light": "#b999c7", "orange": "#d96542", "orange-hover": "#ed7752", "red": "#f05a5a",
           "text": "#f5f1f4", "text-soft": "#ded6e0", "muted": "#aaa1ae"}


def _e(value: object) -> str:
    return html.escape("—" if value is None else str(value), quote=True)


def csp(nonce: str, *, forms: bool = False) -> str:
    """CSP stricte ; ``forms`` n'autorise l'envoi de formulaires que vers l'UI locale elle-même."""
    return (f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; img-src data:; "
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


def _header(report: dict, toolbar: dict | None) -> str:
    nodes = report.get("nodes", [])
    totals = report.get("totals", {})
    chips = [f'<span class="chip" title="{_e(", ".join(nodes))}">{len(nodes)} nœud{"s" if len(nodes) > 1 else ""}</span>']
    if totals.get("vhosts"):
        chips.append(f'<span class="chip">{totals["vhosts"]} vhosts</span>')
    chips.append(f'<span class="chip">{_e(_window_label(report))}</span>')
    chips.append(f'<span class="chip">{_e(report.get("format", "?"))}</span>')
    for src in report.get("sources", []):
        if src.get("error"):
            chips.append(f'<span class="chip chip-crit" title="{_e(src["error"])}">{_e(src["node"])} : '
                         f'{_e(src["error"][:60])}</span>')
    tools = ""
    if toolbar:
        tools = (f'<form method="post" action="/refresh" class="tools"><input type="hidden" name="csrf" '
                 f'value="{_e(toolbar["csrf"])}"><button type="submit" class="btn">Relire les logs</button>'
                 f'<a class="btn" href="/export">Exporter</a></form>')
    return (f'<header class="top"><span class="brand">logpeek</span>{"".join(chips)}'
            f'<span class="grow"></span>{tools}</header>')


def _verdict(report: dict) -> str:
    v = report["verdict"]
    badges = "".join(f'<span class="badge b-{_e(v["level"])}">{_e(b)}</span>' for b in v["badges"])
    return f'<section class="verdict" aria-label="Verdict">{badges}<span class="vline">{_e(v["line"])}</span></section>'


def _kpis(report: dict) -> str:
    t = report.get("totals") or {}
    if not t.get("requests"):
        return ""
    peaks = report.get("peaks", [])
    worst = max((p["factor"] or 0 for p in peaks), default=0)
    items = [(fmt_int(t["requests"]), "requêtes", ""), (fmt_int(t["ips"]), "IPs uniques", ""),
             (fmt_pct(t["rate_5xx"]), "réponses 5xx", "crit" if t["rate_5xx"] >= 0.05 else ""),
             (fmt_int(t["median_rpm"]), "req/min médian", ""),
             (str(len(peaks)), "pic" + ("s" if len(peaks) > 1 else ""), "warn" if peaks else ""),
             (fmt_factor(worst) if worst else "—", "pire pic", "warn" if worst else "")]
    cells = "".join(f'<div class="kpi{" k-" + cls if cls else ""}"><b>{_e(v)}</b><span>{_e(label)}</span></div>'
                    for v, label, cls in items)
    return f'<section class="kpis">{cells}</section>'


def render(report: dict, *, nonce: str, export: bool = False, toolbar: dict | None = None) -> str:
    """Page complète. ``export=True`` : fichier autonome expurgé, sans formulaire."""
    if export:
        report, toolbar = redact_for_export(report), None
    title = f"logpeek · {' + '.join(report['verdict']['badges'])}"
    body = _header(report, toolbar) + _verdict(report) + _kpis(report)
    if report.get("series"):
        body += f"""
<section class="card tl" aria-label="Timeline">
  <div class="tl-head"><h2>Requêtes / min</h2><div id="peaks" class="peaks"></div><span class="grow"></span>
    <div class="legend" id="legend"></div></div>
  <div id="tl"><svg id="tl-svg" role="img" aria-label="Timeline des requêtes" tabindex="0"></svg></div>
  <div class="readout" id="readout"></div>
</section>
<div class="grid">
  <div class="left">
    <section class="card" id="changes" aria-live="polite"></section>
    <section class="card" id="filters"></section>
  </div>
  <aside class="right" id="detail" aria-label="Détail" aria-live="polite"></aside>
</div>"""
    tz = _tz_label(report.get("tz", 0))
    body += (f'<footer>logpeek {_e(report.get("version"))} · lecture seule · heure des logs {tz}'
             f' · seuil pic ×{_e(report.get("factor"))} médiane</footer>')
    meta_csp = csp(nonce, forms=bool(toolbar))
    referrer = "same-origin" if toolbar else "no-referrer"
    return f"""<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{_e(meta_csp)}">
<meta name="referrer" content="{referrer}">
<meta name="color-scheme" content="dark">
<title>{_e(title)}</title>
<style nonce="{_e(nonce)}">{_CSS}</style>
</head>
<body>
<div class="wrap">
{body}
</div>
<script type="application/json" id="lp-data">{json_for_html(report)}</script>
<script nonce="{_e(nonce)}">{_JS}</script>
</body>
</html>
"""


_CSS = """
:root{--ink:#18131f;--ink-raised:#201927;--ink-high:#2a2132;--mauve:#69407b;--mauve-light:#b999c7;
--orange:#d96542;--orange-hover:#ed7752;--red:#f05a5a;--text:#f5f1f4;--text-soft:#ded6e0;--muted:#aaa1ae;
--line:rgb(185 153 199 / 0.16);--line-strong:rgb(185 153 199 / 0.34);--radius:14px;
--font-display:"Bricolage Grotesque Variable",ui-sans-serif,system-ui,sans-serif;
--font-sans:"DM Sans Variable",ui-sans-serif,system-ui,sans-serif;--font-mono:"JetBrains Mono",ui-monospace,monospace;
color-scheme:dark}
*{box-sizing:border-box}
html{overflow-anchor:none;scroll-behavior:auto}
body{margin:0;background:var(--ink);color:var(--text);font:14px/1.45 var(--font-sans)}
.wrap{max-width:1280px;margin:0 auto;padding:14px 16px 24px}
.grow{flex:1}
.top{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.brand{font:700 19px/1 var(--font-display);letter-spacing:-.01em;margin-right:4px}
.chip{display:inline-flex;align-items:center;gap:4px;padding:2px 9px;border:1px solid var(--line-strong);
border-radius:999px;color:var(--text-soft);font-size:12px;background:var(--ink-raised);white-space:nowrap}
.chip-crit{border-color:var(--red);color:var(--red)}
.tools{display:flex;gap:6px;margin:0}
.btn{font:600 12px var(--font-sans);color:var(--text);background:var(--ink-high);border:1px solid var(--line-strong);
border-radius:8px;padding:5px 10px;cursor:pointer;text-decoration:none}
.btn:hover{border-color:var(--mauve-light)}
.badge{display:inline-block;padding:1px 7px;border-radius:6px;font-size:11.5px;font-weight:700;white-space:nowrap}
.b-ok{background:var(--mauve);color:var(--text)}
.b-info{background:var(--ink-high);color:var(--text-soft)}
.b-warn{background:var(--orange);color:var(--ink)}
.b-crit{background:var(--red);color:var(--ink)}
.b-tag{background:transparent;border:1px solid var(--line-strong);color:var(--text-soft);font-weight:600}
.verdict{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:14px 0 10px}
.vline{font:600 16px/1.3 var(--font-display)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:8px}
.kpi{background:var(--ink-raised);border:1px solid var(--line);border-radius:var(--radius);padding:8px 12px}
.kpi b{display:block;font:700 21px/1.2 var(--font-display)}
.kpi span{color:var(--muted);font-size:12px}
.k-warn b{color:var(--orange)}
.k-crit b{color:var(--red)}
.card{background:var(--ink-raised);border:1px solid var(--line);border-radius:var(--radius);padding:12px 14px;margin-top:12px}
.card h2,.card h3{font:600 11.5px var(--font-sans);text-transform:uppercase;letter-spacing:.07em;color:var(--muted);margin:0 0 8px}
.card h3{margin-top:12px}
.tl-head{display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-height:28px}
.tl-head h2{margin:0}
.peaks{display:flex;gap:6px;flex-wrap:wrap}
.pk{font:600 12px var(--font-sans);border-radius:999px;padding:2px 10px;cursor:pointer;background:var(--ink-high);
color:var(--text-soft);border:1px solid var(--line-strong)}
.pk.warn{border-color:var(--orange)}
.pk.crit{border-color:var(--red)}
.pk[aria-pressed=true]{background:var(--text);color:var(--ink)}
.legend{display:flex;gap:10px;font-size:11.5px;color:var(--muted)}
.legend i{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:4px;vertical-align:-1px}
#tl{margin-top:6px}
#tl-svg{display:block;width:100%;height:170px;touch-action:none;cursor:crosshair;user-select:none;-webkit-user-select:none}
#tl-svg:focus-visible{outline:2px solid var(--mauve-light);outline-offset:2px;border-radius:6px}
.readout{height:18px;margin-top:4px;font:12px/18px var(--font-mono);color:var(--text-soft);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.grid{display:grid;gap:0 12px;grid-template-columns:minmax(0,1fr)}
@media (min-width:700px){.grid{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}
.right{position:sticky;top:0;align-self:start;max-height:100vh;overflow:auto;overscroll-behavior:contain}}
.selhead{display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-bottom:6px}
.selhead .t{font:600 15px var(--font-display)}
.muted{color:var(--muted)}
.mono{font-family:var(--font-mono);font-size:12.5px}
.fact{padding:7px 0;border-top:1px solid var(--line)}
.fact-l{display:grid;grid-template-columns:86px minmax(0,1fr) auto;gap:4px 10px;align-items:center}
.fact-l .badge{justify-self:start}
@media (max-width:520px){.fact-l{grid-template-columns:86px minmax(0,1fr)}.fact-l .nums{grid-column:2;text-align:left;white-space:normal}}
.val{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.nums{text-align:right;white-space:nowrap;font-size:12.5px}
.nums b{font-weight:700}
.nums span{color:var(--muted);margin-left:6px}
button.lk{all:unset;cursor:pointer;color:var(--mauve-light);min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
font-family:var(--font-mono);font-size:12.5px;border-bottom:1px dotted var(--line-strong);justify-self:start;max-width:100%}
button.lk:hover{color:var(--text)}
button.lk:focus-visible,.pk:focus-visible,.fchip:focus-visible,.btn:focus-visible,summary:focus-visible{outline:2px solid var(--mauve-light);outline-offset:2px}
.tags{display:inline-flex;gap:4px;margin-left:6px}
details.verify{margin-top:4px}
details.verify summary{cursor:pointer;color:var(--muted);font-size:12px;list-style:none;width:max-content}
details.verify summary::-webkit-details-marker{display:none}
details.verify summary:hover{color:var(--mauve-light)}
.cmd{margin:6px 0 4px}
.cmd .cl{font-size:12px;color:var(--text-soft);display:flex;justify-content:space-between;gap:8px;align-items:center}
.cmd pre{margin:3px 0 0;font:12px/1.45 var(--font-mono);background:var(--ink);border:1px solid var(--line);border-radius:8px;
padding:6px 8px;white-space:pre-wrap;word-break:break-all;color:var(--text)}
.copy{all:unset;cursor:pointer;font-size:11.5px;color:var(--mauve-light)}
.fchips{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:8px}
.fchip{font:12px var(--font-sans);border-radius:999px;padding:2px 9px;cursor:pointer;background:var(--ink-high);
color:var(--text-soft);border:1px solid var(--line);max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fchip[aria-pressed=true]{background:var(--mauve);border-color:var(--mauve-light);color:var(--text)}
.rows{display:grid;gap:2px}
.row{display:grid;grid-template-columns:minmax(0,1fr) 64px 46px;gap:8px;align-items:center;padding:3px 0}
.row .n{text-align:right;font-size:12.5px;font-variant-numeric:tabular-nums}
.row .s{text-align:right;font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
.bar{grid-column:1/-1;height:3px;background:var(--ink-high);border-radius:2px;overflow:hidden;margin-top:-1px}
.bar i{display:block;height:100%;background:var(--mauve-light)}
.bar.crit i{background:var(--red)}
.bar.warn i{background:var(--orange)}
.kv{display:grid;grid-template-columns:auto minmax(0,1fr);gap:3px 12px;font-size:13px}
.kv dt{color:var(--muted)}
.kv dd{margin:0;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dhead{display:flex;align-items:center;gap:8px;margin-bottom:8px;min-width:0}
.dhead .t{font:600 15px var(--font-display);min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.codes{display:flex;flex-wrap:wrap;gap:6px}
.code{display:inline-flex;gap:6px;align-items:center;font-size:12.5px;padding:2px 8px;border-radius:6px;background:var(--ink-high)}
.code i{width:8px;height:8px;border-radius:2px;display:inline-block}
.empty{color:var(--muted);font-size:13px;padding:6px 0}
footer{margin-top:18px;color:var(--muted);font-size:11.5px}
"""

_JS = r"""
(() => {
"use strict";
const D = JSON.parse(document.getElementById("lp-data").textContent);
if (!D.series) return;
const S = D.series, step = S.step, stepMin = step / 60, tz = D.tz || 0, N = S.n;
const NS = "http://www.w3.org/2000/svg";
const COLORS = ["#b999c7", "#69407b", "#d96542", "#f05a5a", "#aaa1ae"];
const CLS = ["2xx", "3xx", "4xx", "5xx", "autre"];
const MON = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
const KEYS = {ip: "IP", req: "URL", vhost: "Vhost", ua: "User-Agent", status: "Code", node: "Nœud"};
const LIMITS = {ip: 3, req: 3, vhost: 2, ua: 2, status: 3, node: 1};
const ORDER = {crit: 0, warn: 1, info: 2, ok: 3};
const SENSITIVE = /wp-login|xmlrpc|\/wp-admin|\/\.env|\/\.git|phpmyadmin|\/admin|\/login|\/user\/login|\/administrator|\/api\/auth|\/signin|\/cgi-bin|\.php\b/i;
const BOT = /bot|crawl|spider|slurp|python|curl|wget|go-http|java\/|okhttp|libwww|scrapy|httpclient|zgrab|masscan|nmap|nikto|sqlmap|nuclei|headless|^-$/i;
const $ = (id) => document.getElementById(id);
const st = {a: 0, b: N - 1, peak: null, vhost: null, cls: null, prof: null};

// ------------------------------------------------------------------ utilitaires (DOM sûr uniquement)
function el(tag, cls, ...kids) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  for (const k of kids) if (k !== null && k !== undefined && k !== false) e.append(k);
  return e;
}
function sv(tag, attrs) {
  const e = document.createElementNS(NS, tag);
  for (const k in attrs) e.setAttribute(k, String(attrs[k]));
  return e;
}
const nf = (v) => Math.round(v).toLocaleString("fr-FR").replace(/\s/g, "\u202f");
function pct(s) { const p = s * 100; return (p >= 10 || p === 0 ? p.toFixed(0) : p.toFixed(1).replace(".", ",")) + "\u00a0%"; }
const pad = (x) => String(x).padStart(2, "0");
const dt = (ts) => new Date((ts + tz) * 1000);
const hm = (ts) => { const d = dt(ts); return pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()); };
const dm = (ts) => { const d = dt(ts); return pad(d.getUTCDate()) + "/" + pad(d.getUTCMonth() + 1); };
const tsOf = (i) => S.t0 + i * step;
const span = (a, b) => hm(tsOf(a)) + "–" + hm(tsOf(b + 1));
const shq = (s) => s === "" ? "''" : /^[A-Za-z0-9_@%+=:,.\/-]+$/.test(s) ? s : "'" + s.replace(/'/g, "'\"'\"'") + "'";
const isIP = (v) => (/^(\d{1,3}\.){3}\d{1,3}$/.test(v) && v.split(".").every((x) => +x <= 255)) || (/^[0-9a-fA-F:.]+$/.test(v) && v.includes(":"));
function badge(text, level) { return el("span", "badge b-" + level, text); }

function fill(key, v) {
  const t = D.commands[key];
  return t ? {label: t.label, cmd: t.cmd.split("{v}").join(shq(v))} : null;
}
function commandsFor(kind, v) {
  const json = D.format === "json";
  let out = [];
  if (kind === "ip") {
    out = [fill("ip_count", json ? '"' + v + '"' : v), fill("ip_urls", v)];
    if (isIP(v)) for (const k of ["ip_deny", "ip_opn"]) out.push({label: D.commands[k].label, cmd: D.commands[k].cmd.replace("{v}", v)});
  } else if (kind === "req") {
    let path = v.includes(" ") ? v.slice(v.indexOf(" ") + 1) : v;
    if (path.endsWith("?…")) path = path.slice(0, -2);
    out = [fill("req_who", path)];
  } else if (kind === "status" || kind === "conc") {
    const c = v.split("/")[0];
    if (/^\d+$/.test(c)) out = [fill("status_where", json ? '"status": ?' + c : c)];
  } else if (kind === "ua") out = [fill("ua_who", v)];
  else if (kind === "vhost" && v !== "—") out = [fill("vhost_codes", json ? '"' + v + '"' : v)];
  return out.filter(Boolean);
}
function verifyBlock(cmds) {
  if (!cmds.length) return null;
  const d = el("details", "verify");
  d.append(el("summary", null, "Comment vérifier ▸"));
  for (const c of cmds) {
    const copy = el("button", "copy", "Copier");
    copy.type = "button";
    const pre = el("pre", null, c.cmd);
    copy.addEventListener("click", () => {
      const done = () => { copy.textContent = "Copié"; setTimeout(() => { copy.textContent = "Copier"; }, 1200); };
      if (navigator.clipboard) navigator.clipboard.writeText(c.cmd).then(done, () => selectText(pre));
      else selectText(pre);
    });
    d.append(el("div", "cmd", el("div", "cl", el("span", null, c.label), copy), pre));
  }
  return d;
}
function selectText(node) { const r = document.createRange(); r.selectNodeContents(node); const s = getSelection(); s.removeAllRanges(); s.addRange(r); }
function lk(text, onClick) {
  const b = el("button", "lk", text);
  b.type = "button"; b.title = text;
  b.addEventListener("click", onClick);
  return b;
}

// ------------------------------------------------------------------ agrégats côté navigateur
function range(a, b) { const r = []; for (let i = a; i <= b; i++) r.push(i); return r; }
function sumDim(d, idx) {
  const m = new Map(), B = D.dims[d].b;
  for (const i of idx) { const f = B[i]; for (let k = 0; k < f.length; k += 2) m.set(f[k], (m.get(f[k]) || 0) + f[k + 1]); }
  const L = D.dims[d].l, out = new Map();
  for (const [j, c] of m) out.set(L[j], c);
  return out;
}
const sorted = (m) => [...m.entries()].sort((x, y) => y[1] - x[1]);
const total = (idx) => idx.reduce((s, i) => s + S.total[i], 0);
function clsSum(idx) { const c = [0, 0, 0, 0, 0]; for (const i of idx) for (let k = 0; k < 5; k++) c[k] += S.cls[i][k]; return c; }
function refWindow(a, b) {
  const want = Math.max(4 * (b - a + 1), Math.ceil(1800 / step));
  let r = [];
  for (let i = Math.max(0, a - want); i < a; i++) if (!S.flag[i]) r.push(i);
  if (r.length) return [r, "avant"];
  for (let i = b + 1; i < Math.min(N, b + 1 + want); i++) if (!S.flag[i]) r.push(i);
  return [r, "après"];
}
function diffJS(a, b) {
  const idx = range(a, b), [ref, side] = refWindow(a, b);
  const pt = total(idx), rt = total(ref), pm = idx.length * stepMin, rm = ref.length * stepMin;
  const out = [];
  if (!pt) return {findings: out, ref, side, cls: clsSum(idx), pt};
  for (const d of ["ip", "req", "vhost", "ua", "status", "node"]) {
    if (d === "node" && (D.nodes || []).length < 2) continue;
    const P = sumDim(d, idx), R = sumDim(d, ref);
    let kept = 0;
    for (const [label, count] of sorted(P).slice(0, 12)) {
      if (d === "status" && +label < 400) continue;
      const share = count / pt, prev = R.get(label) || 0, sb = rt ? prev / rt : 0;
      const rate = count / pm, rb = rm ? prev / rm : 0;
      const surge = d === "vhost" && rate >= 3 * Math.max(rb, 0.5) && share >= 0.2;
      if (share < 0.1 || !(share - sb >= (d === "node" ? 0.2 : 0.1) || surge)) continue;
      const tags = [];
      if (d === "req" && SENSITIVE.test(label)) tags.push("sensible");
      if (d === "ua" && BOT.test(label)) tags.push("bot");
      const level = d === "status" && +label >= 500 ? "crit" : "warn";
      const main = d === "vhost" ? "+" + nf(rate - rb) + " req/min" : pct(share) + " du pic";
      const sub = d === "vhost" ? pct(share) + " du pic" : pct(sb) + " " + side;
      out.push({kind: d, key: KEYS[d], label, main, sub, level, tags, share});
      if (++kept >= LIMITS[d]) break;
    }
  }
  const C = sumDim("conc", idx);
  let t5 = 0; const byV = new Map(), codes = new Map();
  for (const [k, c] of C) {
    const cut = k.lastIndexOf("|"), v = k.slice(0, cut), code = k.slice(cut + 1);
    t5 += c; byV.set(v, (byV.get(v) || 0) + c);
    if (!codes.has(v)) codes.set(v, new Map());
    codes.get(v).set(code, (codes.get(v).get(code) || 0) + c);
  }
  if (t5 >= 10) {
    const [v, c] = sorted(byV)[0];
    if (c / t5 >= 0.6 && v !== "—") out.push({kind: "conc", key: "5xx", label: sorted(codes.get(v)).slice(0, 2).map((x) => x[0]).join("/"),
      main: pct(c / t5) + " sur " + v, sub: nf(c) + " réponses", level: "crit", tags: [], share: c / t5, vhost: v});
  }
  const cls = clsSum(idx);
  const ips = out.filter((f) => f.kind === "ip" && f.share >= 0.3);
  const ham = out.filter((f) => f.kind === "req" && f.share >= 0.3 && (f.tags.includes("sensible") || f.label.startsWith("POST ")));
  const badges = [];
  if (ips.length && cls[2] / pt >= 0.5) badges.push("Scan probable");
  else if (ips.length && ham.length) badges.push("Brute-force probable");
  if (badges.length) for (const f of ips.concat(ham)) f.level = "crit";
  else if (out.some((f) => f.kind === "ua" && f.tags.includes("bot") && f.share >= 0.3)) badges.push("Bot");
  if (cls[3] / pt >= 0.15) badges.push("Erreurs 5xx");
  out.sort((x, y) => ORDER[x.level] - ORDER[y.level] || y.share - x.share);
  for (const f of out) f.verify = commandsFor(f.kind, f.label);
  const level = out.some((f) => f.level === "crit") || cls[3] / pt >= 0.15 ? "crit" : out.length ? "warn" : "ok";
  return {findings: out.slice(0, 7), ref, side, cls, pt, badges: badges.length ? badges : [out.length ? "Écart" : "Rien de saillant"], level};
}

// ------------------------------------------------------------------ timeline
const svg = $("tl-svg");
const vIndex = (v) => S.vhosts.indexOf(v);
let geo = null, gSel = null, drag = null;
function bucket(i) {
  let arr = S.cls[i];
  if (st.vhost !== null) {
    const j = vIndex(st.vhost); arr = [0, 0, 0, 0, 0];
    for (const row of S.vcls[i]) if (row[0] === j) { arr = row.slice(1); break; }
  }
  if (st.cls !== null) arr = arr.map((c, k) => (k === st.cls ? c : 0));
  return arr;
}
function draw() {
  const W = Math.max(260, Math.round(svg.getBoundingClientRect().width || 600)), H = 170;
  const L = 40, R = 6, T = 8, B = 22, bw = (W - L - R) / N;
  svg.setAttribute("viewBox", "0 0 " + W + " " + H);
  svg.replaceChildren();
  const vals = []; let max = 1;
  for (let i = 0; i < N; i++) { const v = bucket(i); vals.push(v); const t = v[0] + v[1] + v[2] + v[3] + v[4]; if (t > max) max = t; }
  max *= 1.08;
  const y = (v) => T + (H - T - B) * (1 - v / max);
  geo = {W, H, L, R, T, B, bw, y};
  for (const p of D.peaks) svg.append(sv("rect", {x: L + p.a * bw, y: T, width: Math.max(2, (p.b - p.a + 1) * bw), height: H - T - B, fill: "#d96542", "fill-opacity": 0.13}));
  for (const f of [0, 0.5, 1]) {
    const v = (max / 1.08) * f, yy = y(v);
    svg.append(sv("line", {x1: L, x2: W - R, y1: yy, y2: yy, stroke: "#b999c7", "stroke-opacity": 0.14}));
    const t = sv("text", {x: L - 6, y: yy + 4, "text-anchor": "end", fill: "#aaa1ae", "font-size": 10.5});
    t.textContent = nf(v / stepMin); svg.append(t);
  }
  const paths = ["", "", "", "", ""], w = Math.max(0.6, bw - (bw > 3 ? 1 : 0));
  for (let i = 0; i < N; i++) {
    let base = 0; const x = (L + i * bw).toFixed(2);
    for (let k = 0; k < 5; k++) {
      const c = vals[i][k]; if (!c) continue;
      const y0 = y(base), y1 = y(base + c); base += c;
      paths[k] += "M" + x + " " + y1.toFixed(2) + "h" + w.toFixed(2) + "V" + y0.toFixed(2) + "h" + (-w).toFixed(2) + "Z";
    }
  }
  paths.forEach((d, k) => { if (d) svg.append(sv("path", {d, fill: COLORS[k]})); });
  if (st.vhost === null && st.cls === null && S.threshold && S.threshold < max) {
    const yy = y(S.threshold);
    svg.append(sv("line", {x1: L, x2: W - R, y1: yy, y2: yy, stroke: "#d96542", "stroke-dasharray": "4 4", "stroke-opacity": 0.8}));
  }
  const ticks = Math.max(2, Math.floor((W - L) / 120));
  for (let t = 0; t <= ticks; t++) {
    const i = Math.min(N - 1, Math.round((t / ticks) * (N - 1)));
    const lab = sv("text", {x: L + i * bw + bw / 2, y: H - 6, "text-anchor": t === 0 ? "start" : t === ticks ? "end" : "middle", fill: "#aaa1ae", "font-size": 10.5});
    const ts = tsOf(i);
    lab.textContent = (t === 0 || hm(ts) < hm(tsOf(Math.max(0, Math.round(((t - 1) / ticks) * (N - 1)))))) ? dm(ts) + " " + hm(ts) : hm(ts);
    svg.append(lab);
  }
  gSel = sv("g", {}); svg.append(gSel);
  drawSel();
}
function drawSel() {
  if (!gSel) return;
  gSel.replaceChildren();
  const {L, T, H, B, bw} = geo;
  if (st.ref && st.ref.length) {
    const a = Math.min(...st.ref), b = Math.max(...st.ref);
    gSel.append(sv("rect", {x: L + a * bw, y: H - B + 1, width: Math.max(2, (b - a + 1) * bw), height: 3, fill: "#aaa1ae", "fill-opacity": 0.7}));
  }
  if (st.a === 0 && st.b === N - 1 && !drag) return;
  gSel.append(sv("rect", {x: L + st.a * bw, y: T, width: Math.max(2, (st.b - st.a + 1) * bw), height: H - T - B,
    fill: "#f5f1f4", "fill-opacity": 0.07, stroke: "#f5f1f4", "stroke-opacity": 0.8, "stroke-width": 1, "stroke-dasharray": "3 3"}));
}
function idxAt(ev) {
  const r = svg.getBoundingClientRect(), x = ((ev.clientX - r.left) * geo.W) / r.width;
  return Math.max(0, Math.min(N - 1, Math.floor((x - geo.L) / geo.bw)));
}
function readout(i) {
  const v = bucket(i), t = v.reduce((s, x) => s + x, 0);
  $("readout").textContent = dm(tsOf(i)) + " " + span(i, i) + " · " + nf(t / stepMin) + " req/min · 4xx " + (t ? pct(v[2] / t) : "—") + " · 5xx " + (t ? pct(v[3] / t) : "—");
}
const peakAt = (i) => D.peaks.find((p) => i >= p.a && i <= p.b) || null;
svg.addEventListener("pointerdown", (ev) => {
  if (ev.button !== 0) return;
  ev.preventDefault();
  drag = {start: idxAt(ev), moved: false};
  svg.setPointerCapture(ev.pointerId);
});
svg.addEventListener("pointermove", (ev) => {
  const i = idxAt(ev); readout(i);
  if (!drag) return;
  if (i !== drag.start) drag.moved = true;
  if (drag.moved) { st.a = Math.min(i, drag.start); st.b = Math.max(i, drag.start); drawSel(); }
});
svg.addEventListener("pointerup", (ev) => {
  if (!drag) return;
  const i = idxAt(ev), d = drag; drag = null;
  if (d.moved) select(Math.min(i, d.start), Math.max(i, d.start), null);
  else { const p = peakAt(i); if (p) select(p.a, p.b, p); else select(i, i, null); }
});
svg.addEventListener("pointercancel", () => { drag = null; drawSel(); });
svg.addEventListener("keydown", (ev) => {
  if (ev.key !== "ArrowLeft" && ev.key !== "ArrowRight") return;
  ev.preventDefault();
  const i = Math.max(0, Math.min(N - 1, (ev.key === "ArrowLeft" ? st.a - 1 : st.b + 1)));
  select(i, i, null); readout(i);
});

// ------------------------------------------------------------------ sélection & panneaux
function select(a, b, peak) {
  st.a = a; st.b = b; st.peak = peak; st.prof = null;
  renderLeft(); renderRight(); drawSel(); renderPeakChips();
}
function renderPeakChips() {
  const box = $("peaks"); box.replaceChildren();
  for (const p of D.peaks) {
    const b = el("button", "pk " + p.level, "Pic " + p.id + " · " + p.label);
    b.type = "button"; b.setAttribute("aria-pressed", String(st.peak === p));
    b.addEventListener("click", () => select(p.a, p.b, p));
    box.append(b);
  }
  const all = el("button", "pk", "Tout");
  all.type = "button"; all.setAttribute("aria-pressed", String(!st.peak && st.a === 0 && st.b === N - 1));
  all.addEventListener("click", () => select(0, N - 1, null));
  box.append(all);
}
function factLine(f) {
  const val = f.kind === "ip" || f.kind === "vhost" || f.kind === "conc"
    ? lk(f.label, () => openProfile(f.kind === "conc" ? "vhost" : f.kind, f.kind === "conc" ? f.vhost : f.label))
    : el("span", "val mono", f.label);
  if (val.tagName === "SPAN") val.title = f.label;
  const tags = f.tags && f.tags.length ? el("span", "tags", ...f.tags.map((t) => el("span", "badge b-tag", t))) : null;
  const left = el("span", "val", val, tags);
  const row = el("div", "fact-l", badge(f.key, f.level), left, el("span", "nums", el("b", null, f.main), el("span", null, f.sub)));
  return el("div", "fact", row, verifyBlock(f.verify || []));
}
function renderLeft() {
  const box = $("changes"); box.replaceChildren();
  const whole = !st.peak && st.a === 0 && st.b === N - 1;
  if (whole) {
    box.append(el("h2", null, D.peaks.length ? "Ce qui a changé pendant le pic" : "Fenêtre entière"));
    box.append(el("div", "selhead", badge(D.peaks.length ? "Choisir un pic" : "Aucun pic", D.peaks.length ? "info" : "ok"),
      el("span", "muted", D.peaks.length ? "clic sur une zone orange ou glisser" : "glisser pour comparer une période")));
    st.ref = null;
    return;
  }
  let res;
  if (st.peak) {
    const p = st.peak;
    res = {findings: p.findings, side: p.ref.side, badges: p.badges, level: p.level, pt: p.requests,
           ref: p.ref.a === null ? [] : range(p.ref.a, p.ref.b), cls: p.cls};
  } else res = diffJS(st.a, st.b);
  st.ref = res.ref;
  box.append(el("h2", null, st.peak ? "Ce qui a changé pendant le pic" : "Ce qui a changé sur la sélection"));
  const rpm = Math.max(...range(st.a, st.b).map((i) => S.total[i])) / stepMin;
  const head = el("div", "selhead", ...res.badges.map((b) => badge(b, res.level)), el("span", "t", span(st.a, st.b)));
  if (st.peak && st.peak.factor) head.append(el("span", "muted", "×" + String(st.peak.factor).replace(".", ",")));
  head.append(el("span", "muted", nf(rpm) + " req/min max"));
  box.append(head);
  box.append(el("div", "muted", "vs " + (res.ref.length ? span(Math.min(...res.ref), Math.max(...res.ref)) : "—") + " (" + res.side + ")"));
  if (!res.findings.length) box.append(el("div", "empty", "Rien de saillant vs la période de référence"));
  for (const f of res.findings) box.append(factLine(f));
  if (st.peak && st.peak.verify && st.peak.verify.length) box.append(el("div", "fact", el("span", "muted", "Minute la plus chargée"), verifyBlock(st.peak.verify)));
}
function renderFilters() {
  const box = $("filters"); box.replaceChildren();
  box.append(el("h2", null, "Filtrer la timeline"));
  const vrow = el("div", "fchips"), crow = el("div", "fchips");
  const chip = (label, pressed, onClick, title) => {
    const b = el("button", "fchip", label); b.type = "button"; b.setAttribute("aria-pressed", String(pressed));
    if (title) b.title = title;
    b.addEventListener("click", onClick); return b;
  };
  vrow.append(chip("Tous vhosts", st.vhost === null, () => { st.vhost = null; renderFilters(); draw(); }));
  for (const v of S.vhosts.slice(0, 10)) vrow.append(chip(v, st.vhost === v, () => { st.vhost = st.vhost === v ? null : v; renderFilters(); draw(); }, v));
  crow.append(chip("Tous codes", st.cls === null, () => { st.cls = null; renderFilters(); draw(); }));
  CLS.slice(0, 4).forEach((c, k) => crow.append(chip(c, st.cls === k, () => { st.cls = st.cls === k ? null : k; renderFilters(); draw(); })));
  box.append(vrow, crow);
}
function rowsCard(title, d, idx, n, clickable) {
  const card = el("section", "card");
  card.append(el("h2", null, title));
  const m = sumDim(d, idx), t = total(idx), rows = el("div", "rows");
  const list = sorted(m).slice(0, n);
  if (!list.length) rows.append(el("div", "empty", "—"));
  for (const [label, c] of list) {
    const share = t ? c / t : 0;
    const name = clickable ? lk(label, () => openProfile(d, label)) : el("span", "val mono", label);
    if (!clickable) name.title = label;
    const bar = el("div", "bar" + (d === "status" ? (+label >= 500 ? " crit" : +label >= 400 ? " warn" : "") : share >= 0.3 ? " warn" : ""), el("i"));
    bar.firstChild.style.width = Math.max(1, share * 100).toFixed(1) + "%";
    rows.append(el("div", "row", name, el("span", "n", nf(c)), el("span", "s", pct(share)), bar));
  }
  card.append(rows);
  if (list.length) card.append(verifyBlock(commandsFor(d, list[0][0])));
  return card;
}
function codesCard(idx) {
  const card = el("section", "card");
  card.append(el("h2", null, "Codes HTTP"));
  const m = sumDim("status", idx), t = total(idx), box = el("div", "codes");
  for (const [code, c] of sorted(m).slice(0, 12)) {
    const sw = el("i"); sw.style.background = COLORS[Math.max(0, Math.min(4, Math.floor(+code / 100) - 2))];
    box.append(el("span", "code", sw, el("b", null, code), el("span", "muted", pct(t ? c / t : 0))));
  }
  card.append(box);
  const top5 = sorted(m).find(([code]) => +code >= 500);
  if (top5) card.append(verifyBlock(commandsFor("status", top5[0])));
  return card;
}
function renderRight() {
  const box = $("detail"); box.replaceChildren();
  if (st.prof) return renderProfile(box);
  const idx = range(st.a, st.b), t = total(idx), cls = clsSum(idx);
  const head = el("section", "card");
  head.append(el("h2", null, st.a === 0 && st.b === N - 1 ? "Fenêtre entière" : "Fenêtre " + span(st.a, st.b)));
  const kv = el("dl", "kv");
  const add = (k, v) => kv.append(el("dt", null, k), el("dd", null, v));
  add("Requêtes", nf(t));
  add("Débit moyen", nf(t / (idx.length * stepMin)) + " req/min");
  add("4xx · 5xx", (t ? pct(cls[2] / t) : "—") + " · " + (t ? pct(cls[3] / t) : "—"));
  add("Période", dm(tsOf(st.a)) + " " + span(st.a, st.b));
  head.append(kv);
  box.append(head, rowsCard("Top IPs", "ip", idx, 8, true), rowsCard("Top URLs", "req", idx, 8, false),
    rowsCard("Top vhosts", "vhost", idx, 8, true), codesCard(idx));
}
function openProfile(kind, label) {
  st.prof = {kind, label};
  renderRight();
}
function miniList(title, rows, tot, kind) {
  const frag = el("div");
  frag.append(el("h3", null, title));
  const box = el("div", "rows");
  for (const [label, c] of rows) {
    const name = kind ? lk(label, () => openProfile(kind, label)) : el("span", "val mono", label);
    if (!kind) name.title = label;
    box.append(el("div", "row", name, el("span", "n", nf(c)), el("span", "s", pct(tot ? c / tot : 0))));
  }
  if (!rows.length) box.append(el("div", "empty", "—"));
  frag.append(box);
  return frag;
}
function renderProfile(box) {
  const {kind, label} = st.prof;
  const card = el("section", "card");
  const back = el("button", "btn", "← Fenêtre"); back.type = "button";
  back.addEventListener("click", () => { st.prof = null; renderRight(); });
  card.append(el("div", "dhead", back, badge(kind === "ip" ? "IP" : "Vhost", "info"), el("span", "t", label)));
  const p = ((D.profiles || {})[kind] || {})[label];
  const kv = el("dl", "kv");
  const add = (k, v) => kv.append(el("dt", null, k), el("dd", null, v));
  if (!p) {
    const idx = range(st.a, st.b), m = sumDim(kind, idx), c = m.get(label) || 0;
    add("Sur la fenêtre", nf(c) + " req");
    card.append(kv, el("div", "empty", "Profil complet non calculé (hors top)"));
  } else if (kind === "ip") {
    add("Requêtes", nf(p.total) + " · " + pct(p.share));
    add("Première vue", dm(p.first) + " " + hm(p.first));
    add("Dernière vue", dm(p.last) + " " + hm(p.last));
    add("Nœuds", p.node.map((x) => x[0]).join(", "));
    card.append(kv, miniList("URLs", p.req, p.total), miniList("Codes", p.status, p.total),
      miniList("User-Agents", p.ua, p.total), miniList("Vhosts", p.vhost, p.total, "vhost"));
  } else {
    add("Requêtes", nf(p.total) + " · " + pct(p.share));
    const e5 = p.status.filter((x) => +x[0] >= 500).reduce((s, x) => s + x[1], 0);
    add("5xx", nf(e5) + " · " + pct(p.total ? e5 / p.total : 0));
    add("Nœuds", p.node.map((x) => x[0]).join(", "));
    card.append(kv, miniList("Codes", p.status, p.total), miniList("Top IPs", p.ip, p.total, "ip"), miniList("Top URLs", p.req, p.total));
  }
  card.append(verifyBlock(commandsFor(kind, label)));
  box.append(card);
}

// ------------------------------------------------------------------ démarrage
const legend = $("legend");
CLS.slice(0, 4).forEach((c, k) => { const i = el("i"); i.style.background = COLORS[k]; legend.append(el("span", null, i, c)); });
renderFilters();
draw();
const first = D.peaks.find((p) => p.id === D.verdict.peak);
if (first) select(first.a, first.b, first); else select(0, N - 1, null);
readout(first ? first.a : N - 1);
let rz = 0;
new ResizeObserver(() => { cancelAnimationFrame(rz); rz = requestAnimationFrame(draw); }).observe($("tl"));
})();
"""
