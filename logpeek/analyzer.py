"""Agrégation, détection de pics et diff « pic vs avant ».

- Séries par pas de temps (1 min par défaut, élargi pour rester ≤ 720 barres) : total et
  classes 2xx/3xx/4xx/5xx, plus vhost × classe pour les filtres de la timeline.
- Pic : barre > ``factor`` × médiane (volume) ou rafale de 5xx ; barres voisines fusionnées.
- Diff : sur la fenêtre du pic, part et débit de chaque IP / URL / vhost / UA / code / nœud
  comparés à la période précédente (4 × la durée du pic, 30 min minimum, hors autres pics).
- Chaque constat porte ses commandes de vérification prêtes à copier (valeurs échappées).

Mémoire bornée : les enregistrements ne sont jamais conservés. ``Aggregator`` les agrège au fil
de l'eau dans des créneaux de temps (1 min, élargis au-delà de ``MAX_SLOTS``) qui ne gardent
que des compteurs et un top-K élagué par dimension, et dans des blocs horaires (top global,
profils, cardinalités). La RAM reste plate quel que soit le nombre de lignes lues.
"""

from __future__ import annotations

import ipaddress
import math
import re
import shlex
import statistics
import threading
import time
from collections import Counter
from operator import itemgetter

from . import __version__, formats, latency, probes, thresholds
from .parser import IP, METHOD, NODE, NO_VALUE, NO_VHOST, PATH, RT, STATUS, TS, UA, UT, VHOST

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


LIMITS = tuple(round(100 * s, 6) for s in (thresholds.ERR_CRIT_SHARE, thresholds.ERR_WARN_SHARE, thresholds.IP_SHARE))


def fmt_pct(share: float) -> str:
    """Entier à partir de 10 %, une décimale en dessous et à moins d'un point d'un seuil de ``thresholds.py`` ; davantage
    si l'arrondi tombait pile sur le seuil : une part qui le dépasse, ou ne l'atteint pas, ne s'affiche jamais comme lui."""
    pct = share * 100
    if 0 < pct < 0.05:
        return "< 0,1\u00a0%"  # peu, mais pas zéro
    near = [t for t in LIMITS if 1e-9 < abs(pct - t) < 1]
    digits = 0 if (pct >= 10 and not near) or pct == 0 else 1
    while digits < 6 and any(round(pct, digits) == t for t in near):
        digits += 1
    return f"{pct:.{digits}f}\u00a0%".replace(".", ",")


def fmt_share(k: float, n: float) -> str:
    """« 94 % (3 581 sur 3 810) » : jamais une part sans son nombre de requêtes."""
    return f"{fmt_pct(k / n if n else 0)} ({fmt_int(k)} sur {fmt_int(n)})"


def fmt_rpm(value: float) -> str:
    """Débit par minute : une décimale sous 10, jamais « 0 » s'il y a eu des requêtes."""
    if 0 < value < 0.1:
        return "< 0,1"
    return fmt_int(value) if value >= 10 or value == round(value) else f"{value:.1f}".replace(".", ",").removesuffix(",0")


def fmt_factor(value: float) -> str:
    return f"×{value:.0f}" if value >= 10 else f"×{value:.1f}".replace(".", ",")


def hhmm(ts: int, tz: int) -> str:
    return time.strftime("%H:%M", time.gmtime(ts + tz))


MONTHS = ("janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc.")


def day_hour(ts: int, tz: int, year: bool = False) -> str:
    """« 19 déc. 08:00 », heure des logs ; ``year`` : « 19 déc. 2026 08:00 »."""
    t = time.gmtime(ts + tz)
    return f"{t.tm_mday} {MONTHS[t.tm_mon - 1]} {f'{t.tm_year} ' if year else ''}{t.tm_hour:02d}:{t.tm_min:02d}"


def _years(tz: int, *stamps: int) -> bool:
    """Ces dates tombent-elles dans des années différentes ? L'année est alors écrite."""
    return len({time.gmtime(ts + tz).tm_year for ts in stamps}) > 1


def period(start: int, end: int, tz: int) -> str:
    """« 19 déc. 08:00–16:59 » ou « 19 déc. 08:00 au 20 déc. 07:59 »."""
    if (start + tz) // 86400 == (end + tz) // 86400:
        return f"{day_hour(start, tz)}–{hhmm(end, tz)}"
    year = _years(tz, start, end)
    return f"{day_hour(start, tz, year)} au {day_hour(end, tz, year)}"


def coverage(sources: list[dict], window: dict, seen: int, kept: int, tz: int) -> dict:
    """Ce que l'analyse couvre, dit à côté de tout constat : ``whole`` seulement si rien de lisible n'a été laissé de côté.

    ``older`` : lignes lues (``seen``) mais antérieures à la fenêtre ; ``unread`` : fichiers sautés, car plus anciens ;
    ``failed`` : sources ou fichiers illisibles ; ``garbled`` : trop de lignes illisibles parmi les autres (``skipped``) ; ``cut`` : lecture arrêtée par ``--max-lines``. ``on`` complète une phrase (« Rien de critique {on} »).
    """
    older = max(0, seen - kept)
    files = [f for s in sources for f in s.get("files") or []]
    cut = any(s.get("truncated") for s in sources)
    unread = 0 if cut else sum(bool(f.get("unread")) for f in files)
    failed = sum(bool(s.get("error")) for s in sources) + sum(bool(f.get("lines")) and not f.get("parsed") for f in files)
    readable = [f for f in files if f.get("parsed")]
    skipped, lines = (sum(f.get(k) or 0 for f in readable) for k in ("skipped", "parsed"))
    lines += skipped
    garbled = skipped > 0 and skipped / lines >= thresholds.UNREADABLE_SHARE
    whole = not (older or unread or cut or failed or garbled)
    firsts = [f["min"] for f in files if f.get("min") is not None]
    everything = "tout le fichier" if len(files) < 2 else "tous les fichiers"
    last, since = window.get("last"), window.get("since")
    if whole:
        on = "sur " + everything
    elif cut:
        on = "sur les lignes lues"
    elif not (older or unread):
        on = "sur les lignes lues" if garbled else "sur les fichiers lus"
    elif since is not None:
        on = "depuis le " + day_hour(since, tz, _years(tz, since, window.get("end") or since))
    else:
        hours = (last or 0) / 3600
        on = "sur la dernière heure" if hours == 1 else "sur les dernières " + (f"{hours:.0f} h" if hours >= 1 and hours % 1 == 0 else f"{(last or 0) / 60:.0f} min")
    return {"whole": whole, "cut": cut, "on": on, "everything": everything, "seen": seen, "older": older, "unread": unread, "failed": failed,
            "garbled": garbled, "skipped": skipped, "lines": lines,
            "first": day_hour(min(firsts), tz, _years(tz, min(firsts), window.get("end") or min(firsts))) if older and firsts else None,
            "period": period(window["start"], window["end"], tz) if window.get("start") is not None else ""}


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


# --------------------------------------------------------------------------- commandes

def command_templates(fmt: str, logs: str) -> dict:
    """Modèles ``{v}`` (valeur déjà échappée) ; ``logs`` = motif validé (chemin sûr, glob)."""
    cols = formats.columns(fmt)
    if cols:
        i, m, p, c = f"${cols.ip}", f"${cols.method}", f"${cols.path}", f"${cols.status}"
        code = f'"{cols.status_prefix}"c' if cols.status_prefix else "c"
        where = f"${cols.vhost}" if cols.vhost else p
        z = f"zcat -f {logs}"
        fixed = f"{z} | {formats.get(fmt).normalize}" if formats.get(fmt).normalize else z  # colonnes jamais décalées
        top = "sort | uniq -c | sort -rn | head"
        tpl = {
            "ip_count": ("Compter ses requêtes", f"{z} | awk -v ip={{v}} '{i}==ip' | wc -l"),
            "ip_urls": ("Voir les URLs visées", f"{fixed} | awk -v ip={{v}} '{i}==ip {{print {m}, {p}}}' | {top}"),
            "req_who": ("Voir qui appelle cette URL", f"{fixed} | awk -v u={{v}} 'index({p}, u)==1 {{print {i}}}' | {top}"),
            "status_where": ("Voir où tombe ce code",
                             f"{fixed} | awk -v c={{v}} '{c}=={code} {{print {where}}}' | {top}"),
            "ua_who": ("Voir les IPs derrière cet UA", f"{z} | grep -F -- {{v}} | awk '{{print {i}}}' | {top}"),
            "minute": ("Compter les requêtes de la minute", f"zgrep -c -F -- {{v}} {logs}"),
        }
        if cols.vhost:
            tpl["vhost_codes"] = ("Codes HTTP de ce vhost",
                                  f"{fixed} | awk -v h={{v}} '{{split(${cols.vhost}, a, \":\")}} a[1]==h {{print {c}}}' | {top}")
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
        path = value.split(" ", 1)[-1].split("?", 1)[0]
        out = [_fill(tpl, "req_who", path)]
    elif kind in ("status", "conc"):
        code = value.split("/")[0]
        if code.isdigit():
            out = [_fill(tpl, "status_where", f'"status": ?{code}' if json_fmt else code if formats.columns(fmt)
                         else rf"(^|[^0-9]){code}([^0-9]|$)")]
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
    if kind == "req" and probes.kind(value.partition(" ")[2]) in (probes.SECRET, probes.EXPLOIT, probes.AUTH, probes.DOUBT):
        tags.append("sonde")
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
            if (dim == "status" and int(label) < 400) or (dim == "ip" and label == NO_VALUE):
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
                main, sub = f"+{fmt_rpm(rate - rate_b)} req/min", f"{fmt_pct(share)} du pic, {fmt_int(count)} req"
            else:
                main = f"{fmt_pct(share)} du pic, {fmt_int(count)} req"
                sub = f"{fmt_pct(share_b)} {side}, {fmt_int(prev)} req"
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
                                 "main": f"{fmt_pct(share)} sur {vhost}", "sub": f"{fmt_int(count)} réponses sur {fmt_int(total_5xx)}",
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

def median(values: list[int]) -> float:
    return float(statistics.median(values)) if values else 0.0


def _pick_step(span_s: int) -> int:
    for minutes in STEPS_MIN:
        if span_s / (minutes * 60) < MAX_BUCKETS:
            return minutes * 60
    return STEPS_MIN[-1] * 60


def detect_peaks(total: list[int], c5: list[int], step_min: float, factor: float) -> tuple[list[tuple[int, int]], float, float]:
    """Fenêtres [a, b] (indices inclus) ; retourne aussi la base (médiane) et le seuil par barre."""
    if len(total) < 10:
        return [], median(total), 0.0
    base = max(median(total), step_min)
    threshold = max(factor * base, base + 20 * step_min)
    base5 = median(c5)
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




# --------------------------------------------------------------------------- agrégation en flux

SLOT_WIDTHS = (60, 300, 900, 3600, 10800, 43200, 86400)  # chaque largeur divise les pas d'affichage suivants
MAX_SLOTS = 1500  # créneaux vivants au plus (24 h à la minute)
SLOT_CAP, SLOT_KEEP = 32, 16  # top-K par créneau et par dimension : élagué à KEEP au-delà de CAP
VCLS_CAP = 64  # vhosts suivis par créneau (timeline filtrable)
BLOCK_WIDTH, MAX_BLOCKS = 3600, 48  # blocs du top global / profils, doublés au-delà de MAX_BLOCKS
TOP_CAP, TOP_KEEP = 384, 192
PROF_IP_CAP, PROF_IP_KEEP = 96, 48
PROF_VH_CAP, PROF_VH_KEEP = 64, 32
PROF_CAP, PROF_KEEP = 16, 8
PROBE_CAP, PROBE_KEEP = 64, 32  # chemins sondés suivis par bloc
DISTINCT_EXACT = 4096  # cardinalité exacte jusque-là, HyperLogLog (≈1,6 %) au-delà
HLL_P = 12
_VALUE = itemgetter(1)


def _prune(counts: dict, keep: int) -> None:
    """Garde les ``keep`` plus gros compteurs (heavy hitters) ; à égalité, les plus récents."""
    for key, _ in sorted(counts.items(), key=_VALUE)[: len(counts) - keep]:
        del counts[key]


def _bump(counts: dict, key, cap: int, keep: int, n: int = 1) -> None:
    counts[key] = counts.get(key, 0) + n
    if len(counts) > cap:
        _prune(counts, keep)


def _merge(dst: dict, src: dict, cap: int | None = None, keep: int = 0) -> None:
    for key, n in src.items():
        dst[key] = dst.get(key, 0) + n
    if cap is not None and len(dst) > cap:
        _prune(dst, keep)


def _hll_add(reg: bytearray, value) -> None:
    h = hash(value) & 0xFFFFFFFFFFFFFFFF
    idx = h & ((1 << HLL_P) - 1)
    rank = 64 - HLL_P - (h >> HLL_P).bit_length() + 1
    if rank > reg[idx]:
        reg[idx] = rank


class Distinct:
    """Nombre de valeurs distinctes : ensemble exact, puis HyperLogLog (4 Ko) passé ``DISTINCT_EXACT``."""

    __slots__ = ("exact", "reg")

    def __init__(self):
        self.exact: set | None = set()
        self.reg: bytearray | None = None

    def add(self, value) -> None:
        if self.exact is not None:
            self.exact.add(value)
            if len(self.exact) > DISTINCT_EXACT:
                self._to_hll()
        else:
            _hll_add(self.reg, value)

    def _to_hll(self) -> None:
        if self.reg is None:
            self.reg = bytearray(1 << HLL_P)
            for value in self.exact:
                _hll_add(self.reg, value)
            self.exact = None

    def merge(self, other: "Distinct") -> None:
        if self.exact is not None and other.exact is not None:
            self.exact |= other.exact
            if len(self.exact) > DISTINCT_EXACT:
                self._to_hll()
            return
        self._to_hll()
        if other.exact is not None:
            for value in other.exact:
                _hll_add(self.reg, value)
        else:
            self.reg = bytearray(map(max, self.reg, other.reg))

    def __len__(self) -> int:
        if self.exact is not None:
            return len(self.exact)
        m = len(self.reg)
        estimate = 0.7213 / (1 + 1.079 / m) * m * m / sum(2.0 ** -r for r in self.reg)
        zeros = self.reg.count(0)
        if estimate <= 2.5 * m and zeros:
            estimate = m * math.log(m / zeros)
        return int(round(estimate))


class _Slot:
    """Créneau de la timeline : compteurs exacts + top-K élagué par dimension."""

    __slots__ = ("total", "cls", "vcls", "conc", "dims", "tmin", "tmax")

    def __init__(self, ts: int):
        self.total = 0
        self.cls = [0] * 5
        self.vcls: dict = {}
        self.conc: dict = {}
        self.dims = tuple({} for _ in DIMS)
        self.tmin = self.tmax = ts

    def absorb(self, other: "_Slot") -> None:
        self.total += other.total
        for k in range(5):
            self.cls[k] += other.cls[k]
        for vhost, row in other.vcls.items():
            mine = self.vcls.get(vhost)
            if mine is None:
                if len(self.vcls) < VCLS_CAP:
                    self.vcls[vhost] = row[:]
            else:
                for k in range(5):
                    mine[k] += row[k]
        _merge(self.conc, other.conc, SLOT_CAP, SLOT_KEEP)
        for mine, theirs in zip(self.dims, other.dims):
            _merge(mine, theirs, SLOT_CAP, SLOT_KEEP)
        self.tmin = min(self.tmin, other.tmin)
        self.tmax = max(self.tmax, other.tmax)

    def compact(self) -> None:
        for counts in (*self.dims, self.conc):
            if len(counts) > SLOT_KEEP:
                _prune(counts, SLOT_KEEP)


class _Block:
    """Bloc horaire : top global, cardinalités, profils (fiches IP / vhost), sondes et latence de la période."""

    __slots__ = ("dims", "ips", "vhosts", "ip_prof", "vh_prof", "tmax", "probe_n", "probe_ips", "probe_paths", "doubts",
                 "rt", "ut")

    def __init__(self, ts: int):
        self.dims = tuple({} for _ in DIMS)
        self.ips, self.vhosts = Distinct(), Distinct()
        self.ip_prof: dict = {}  # ip → [total, first, last, req, status, ua, vhost, node]
        self.vh_prof: dict = {}  # vhost → [total, status, ip, req, node]
        self.tmax = ts
        self.probe_n = [0, 0]  # requêtes de sonde, dont servies
        self.probe_ips = Distinct()
        self.probe_paths: dict = {}  # (chemin, servi) → n
        self.doubts: dict = {}  # chemin au nom ambigu servi → n ; pas une sonde
        self.rt: dict = {}  # histogrammes de latence (vides si elle n'est pas loggée)
        self.ut: dict = {}

    def absorb(self, other: "_Block") -> None:
        for mine, theirs in zip(self.dims, other.dims):
            _merge(mine, theirs, TOP_CAP, TOP_KEEP)
        self.ips.merge(other.ips)
        self.vhosts.merge(other.vhosts)
        _merge_profiles(self.ip_prof, other.ip_prof, 3, PROF_IP_CAP, PROF_IP_KEEP)
        _merge_profiles(self.vh_prof, other.vh_prof, 1, PROF_VH_CAP, PROF_VH_KEEP)
        self.absorb_extras(other)
        self.tmax = max(self.tmax, other.tmax)

    def absorb_extras(self, other: "_Block") -> None:
        self.probe_n = [a + b for a, b in zip(self.probe_n, other.probe_n)]
        self.probe_ips.merge(other.probe_ips)
        _merge(self.probe_paths, other.probe_paths, PROBE_CAP, PROBE_KEEP)
        _merge(self.doubts, other.doubts, PROBE_CAP, PROBE_KEEP)
        _merge(self.rt, other.rt)
        _merge(self.ut, other.ut)


def _merge_profiles(dst: dict, src: dict, first_counter: int, cap: int | None, keep: int) -> None:
    for key, theirs in src.items():
        mine = dst.get(key)
        if mine is None:
            dst[key] = [*theirs[:first_counter], *(dict(c) for c in theirs[first_counter:])]
            continue
        mine[0] += theirs[0]
        if first_counter == 3:
            mine[1], mine[2] = min(mine[1], theirs[1]), max(mine[2], theirs[2])
        for a, b in zip(mine[first_counter:], theirs[first_counter:]):
            _merge(a, b, PROF_CAP if cap is not None else None, PROF_KEEP)
    if cap is not None and len(dst) > cap:
        for key, _ in sorted(dst.items(), key=lambda kv: kv[1][0])[: len(dst) - keep]:
            del dst[key]


class Aggregator:
    """Agrège des enregistrements en flux, mémoire bornée, fenêtre ``since`` / ``last`` / ``until``.

    ``add_many`` est sûr entre threads (un verrou par lot). ``last`` est relatif à l'horodatage le
    plus récent vu : les créneaux sortis de la fenêtre sont libérés au fil de la lecture.
    """

    def __init__(self, *, tz: int | None = None, last: int | None = None, since: int | None = None,
                 until: int | None = None):
        self.tz = tz
        self.last, self.since, self.until = last, since, until
        self.lo = since if since is not None else -math.inf
        self.hi = until if until is not None else math.inf
        self.end: int | None = None
        self.seen = 0
        self.width = SLOT_WIDTHS[0]
        self.slots: dict[int, _Slot] = {}
        self.current: _Slot | None = None
        self.bwidth = BLOCK_WIDTH
        self.blocks: dict[int, _Block] = {}
        self.lock = threading.Lock()

    # ---------------------------------------------------------------- ingestion

    def add_many(self, records, tz: int | None = None) -> None:
        with self.lock:
            if self.tz is None:
                self.tz = tz or 0
            add = self._add
            for r in records:
                add(r)

    def _add(self, r) -> None:
        ts = r[TS]
        self.seen += 1
        if ts > self.hi:
            return
        if self.end is None or ts > self.end:
            self.end = ts
            if self.last is not None and ts - self.last > self.lo:
                self.lo = ts - self.last
        if ts < self.lo:
            return
        tz = self.tz
        slot = self.slots.get((ts + tz) // self.width)
        if slot is None:
            slot = self._new_slot(ts)
        elif ts < slot.tmin:
            slot.tmin = ts
        elif ts > slot.tmax:
            slot.tmax = ts
        block = self.blocks.get((ts + tz) // self.bwidth)
        if block is None:
            block = self._new_block(ts)
        elif ts > block.tmax:
            block.tmax = ts

        code, vhost, ip, ua, node = r[STATUS], r[VHOST], r[IP], r[UA], r[NODE]
        req = f"{r[METHOD]} {r[PATH]}"
        k = code // 100 - 2 if 200 <= code < 600 else 4
        slot.total += 1
        slot.cls[k] += 1
        row = slot.vcls.get(vhost)
        if row is None and len(slot.vcls) < VCLS_CAP:
            row = slot.vcls[vhost] = [0] * 5
        if row is not None:
            row[k] += 1
        if code >= 500:
            _bump(slot.conc, (vhost, code), SLOT_CAP, SLOT_KEEP)
        values = (ip, req, vhost, ua, code, node)
        for counts, value in zip(slot.dims, values):
            counts[value] = counts.get(value, 0) + 1
            if len(counts) > SLOT_CAP:
                _prune(counts, SLOT_KEEP)
        for counts, value in zip(block.dims, values):
            counts[value] = counts.get(value, 0) + 1
            if len(counts) > TOP_CAP:
                _prune(counts, TOP_KEEP)
        if ip != NO_VALUE:
            block.ips.add(ip)
        block.vhosts.add(vhost)
        kind = probes.sort(r[PATH])[0]
        if kind and probes.counts(kind, code):
            served = probes.served(code, r[METHOD])
            block.probe_n[0] += 1
            block.probe_n[1] += served
            if ip != NO_VALUE:
                block.probe_ips.add(ip)
            _bump(block.probe_paths, (r[PATH], served), PROBE_CAP, PROBE_KEEP)
        elif kind == probes.DOUBT and probes.served(code, r[METHOD]):
            _bump(block.doubts, r[PATH], PROBE_CAP, PROBE_KEEP)
        if len(r) > RT:
            for hist, value in ((block.rt, r[RT]), (block.ut, r[UT])):
                if value is not None:
                    b = latency.bin_of(value)
                    hist[b] = hist.get(b, 0) + 1

        prof = block.ip_prof.get(ip)
        if prof is None:
            prof = block.ip_prof[ip] = [0, ts, ts, {}, {}, {}, {}, {}]
        prof[0] += 1
        if ts < prof[1]:
            prof[1] = ts
        elif ts > prof[2]:
            prof[2] = ts
        for counts, value in zip(prof[3:], (req, code, ua, vhost, node)):
            _bump(counts, value, PROF_CAP, PROF_KEEP)
        if len(block.ip_prof) > PROF_IP_CAP:
            _merge_profiles(block.ip_prof, {}, 3, PROF_IP_CAP, PROF_IP_KEEP)
        vp = block.vh_prof.get(vhost)
        if vp is None:
            vp = block.vh_prof[vhost] = [0, {}, {}, {}, {}]
        vp[0] += 1
        for counts, value in zip(vp[1:], (code, ip, req, node)):
            _bump(counts, value, PROF_CAP, PROF_KEEP)
        if len(block.vh_prof) > PROF_VH_CAP:
            _merge_profiles(block.vh_prof, {}, 1, PROF_VH_CAP, PROF_VH_KEEP)

    def _evict(self, bins: dict, width: int) -> None:
        """Libère les créneaux / blocs entièrement antérieurs à la fenêtre."""
        if self.lo == -math.inf or not bins:
            return
        tz = self.tz
        for key in [key for key in bins if (key + 1) * width - tz <= self.lo]:
            del bins[key]

    def _new_slot(self, ts: int) -> _Slot:
        if self.current is not None:
            self.current.compact()  # le temps avance : le créneau précédent passe au top-K réduit
        self._evict(self.slots, self.width)
        key = (ts + self.tz) // self.width
        keys = (min(self.slots, default=key), max(self.slots, default=key))
        while max(keys[1], key) - min(keys[0], key) + 1 > MAX_SLOTS and self.width < SLOT_WIDTHS[-1]:
            self._coarsen_slots()
            key = (ts + self.tz) // self.width
            keys = (min(self.slots, default=key), max(self.slots, default=key))
        slot = self.slots.get(key)
        if slot is None:
            slot = self.slots[key] = _Slot(ts)
        self.current = slot
        return slot

    def _coarsen_slots(self) -> None:
        old, new = self.width, SLOT_WIDTHS[SLOT_WIDTHS.index(self.width) + 1]
        merged: dict[int, _Slot] = {}
        for key in sorted(self.slots):
            slot = self.slots.pop(key)
            nkey = key * old // new
            if nkey in merged:
                merged[nkey].absorb(slot)
            else:
                merged[nkey] = slot
        for slot in merged.values():
            slot.compact()
        self.slots, self.width, self.current = merged, new, None

    def _new_block(self, ts: int) -> _Block:
        self._evict(self.blocks, self.bwidth)
        key = (ts + self.tz) // self.bwidth
        while self.blocks and max(max(self.blocks), key) - min(min(self.blocks), key) + 1 > MAX_BLOCKS:
            old = self.bwidth
            self.bwidth *= 2
            merged: dict[int, _Block] = {}
            for k in sorted(self.blocks):
                block = self.blocks.pop(k)
                nk = k * old // self.bwidth
                if nk in merged:
                    merged[nk].absorb(block)
                else:
                    merged[nk] = block
            self.blocks = merged
            key = (ts + self.tz) // self.bwidth
        block = self.blocks.get(key)
        if block is None:
            block = self.blocks[key] = _Block(ts)
        return block

    # ---------------------------------------------------------------- restitution

    def finalize(self) -> dict | None:
        """Séries par pas d'affichage et agrégats globaux ; ``None`` si rien dans la fenêtre.

        Consomme l'agrégateur (les créneaux sont libérés au fur et à mesure).
        """
        with self.lock:
            if self.end is None:
                return None
            tz = self.tz or 0
            end = self.end
            bound = self.since
            if self.last is not None:
                bound = end - self.last if bound is None else max(bound, end - self.last)
            if bound is not None:
                self.lo = bound
                self._evict(self.slots, self.width)
                self._evict(self.blocks, self.bwidth)
            if not self.slots:
                return None
            width = self.width
            start = min(s.tmin for s in self.slots.values())
            if bound is not None:
                start = max(start, bound)
            want = _pick_step(end - start)
            step = next((m * 60 for m in STEPS_MIN if m * 60 >= want and m * 60 % width == 0), STEPS_MIN[-1] * 60)
            t0 = (start + tz) // step * step - tz
            n = (end - t0) // step + 1
            total = [0] * n
            cls = [[0] * 5 for _ in range(n)]
            vcls: list[dict] = [{} for _ in range(n)]
            dims = {d: [Counter() for _ in range(n)] for d in DIMS}
            conc = [Counter() for _ in range(n)]
            for key in sorted(self.slots):
                slot = self.slots.pop(key)
                i = (key * width - tz - t0) // step
                if not 0 <= i < n:
                    continue
                total[i] += slot.total
                for k in range(5):
                    cls[i][k] += slot.cls[k]
                for vhost, row in slot.vcls.items():
                    mine = vcls[i].get(vhost)
                    if mine is None:
                        vcls[i][vhost] = row
                    else:
                        for k in range(5):
                            mine[k] += row[k]
                _merge(conc[i], slot.conc, SLOT_CAP, SLOT_KEEP)
                for d, counts in zip(DIMS, slot.dims):
                    _merge(dims[d][i], counts, SLOT_CAP, SLOT_KEEP)
            self.current = None

            glob = _Block(end)
            ip_prof: dict = {}
            vh_prof: dict = {}
            for key in sorted(self.blocks):
                block = self.blocks.pop(key)
                if bound is not None and block.tmax < bound:
                    continue
                for mine, theirs in zip(glob.dims, block.dims):
                    _merge(mine, theirs)
                glob.ips.merge(block.ips)
                glob.vhosts.merge(block.vhosts)
                glob.absorb_extras(block)
                _merge_profiles(ip_prof, block.ip_prof, 3, None, 0)
                _merge_profiles(vh_prof, block.vh_prof, 1, None, 0)
            return {"start": start, "end": end, "step": step, "t0": t0, "n": n, "total": total, "cls": cls,
                    "vcls": vcls, "dims": dims, "conc": conc, "top": {d: Counter(c) for d, c in zip(DIMS, glob.dims)},
                    "ips": len(glob.ips), "vhosts": len(glob.vhosts), "ip_prof": ip_prof, "vh_prof": vh_prof,
                    "probes": _probe_summary(glob), "doubts": sorted(glob.doubts.items(), key=lambda d: (-d[1], d[0])), "latency": latency.summary(glob.rt, glob.ut)}


def _probe_summary(block: _Block) -> dict | None:
    """``{n, ok, ips, paths: [[chemin, n, servies, fuite]]}`` ; ``None`` sans aucune sonde."""
    if not block.probe_n[0]:
        return None
    paths: dict = {}
    for (path, served), n in block.probe_paths.items():
        row = paths.setdefault(path, [path, 0, 0, probes.level(path) == probes.SURE])
        row[1] += n
        row[2] += n if served else 0
    return {"n": block.probe_n[0], "ok": block.probe_n[1], "ips": len(block.probe_ips),
            "paths": sorted(paths.values(), key=lambda p: (not (p[2] and p[3]), -p[1]))[:10]}


def _nodes(source: dict) -> set:
    """Nœuds d'une source : ceux écrits dans ses lignes (``vhost_node``), sinon le nom de la source."""
    return {n for f in source.get("files") or [] for n in f.get("nodes") or []} or {source["node"]}


def reading(sources: list[dict], fmt: str) -> dict:
    """Ce qui a été lu : formats détectés (le plus lu d'abord), lignes lues et ignorées, motifs des rejets."""
    files = [f for s in sources for f in s.get("files") or [] if not f.get("unread")]
    lines: dict = {}
    reasons: Counter = Counter()
    for f in files:
        if f.get("parsed"):
            lines[f["format"]] = lines.get(f["format"], 0) + f["parsed"]
        reasons.update(f.get("reasons") or {})
    names = sorted(lines, key=lines.get, reverse=True) or ([] if files else [fmt])
    return {"formats": [formats.label(n) for n in names], "approx": any(formats.get(n).approx for n in names),
            "parsed": sum(lines.values()), "skipped": sum(f.get("skipped", 0) for f in files),
            "reasons": [list(r) for r in reasons.most_common()],
            "unknown_files": sum(f.get("format") == formats.UNKNOWN for f in files)}


def _sum(counters: list[Counter], idx) -> Counter:
    total: Counter = Counter()
    for i in idx:
        total.update(counters[i])
    return total


def analyze(data, *, sources: list[dict], window: dict, factor: float = 3.0, fmt: str = "combined",
            logs_hint: str = "/var/log/nginx/access.log*", tz: int | None = None) -> dict:
    """Rapport complet (dict sérialisable JSON).

    ``data`` : un ``Aggregator`` déjà alimenté (lecture en flux) ou une liste d'enregistrements.
    """
    if isinstance(data, Aggregator):
        agg = data
    else:
        agg = Aggregator(tz=tz or 0, last=window.get("last"), since=window.get("since"), until=window.get("until"))
        agg.add_many(data)
    tz = agg.tz if agg.tz is not None else (tz or 0)
    nodes = sorted({n for s in sources if not s.get("error") for n in _nodes(s)}) or sorted({s["node"] for s in sources})
    report = {"tool": "logpeek", "version": __version__,
              "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "format": fmt, "logs_hint": logs_hint, "factor": factor, "sources": sources,
              "nodes": nodes, "tz": tz, "reading": reading(sources, fmt)}
    tpl = command_templates(fmt, logs_hint)
    report["commands"] = tpl
    seen = agg.seen
    view = agg.finalize()
    if view is None:
        line = "Aucune ligne dans la fenêtre" if seen else "Aucune ligne exploitable"
        report.update({"empty": True, "window": {**window, "start": None, "end": agg.end, "step": 60},
                       "verdict": {"level": "info", "badges": ["Aucune donnée"], "line": line},
                       "totals": {"requests": 0}, "peaks": [], "top": {}, "series": None})
        return report
    start, end, step, t0, n = view["start"], view["end"], view["step"], view["t0"], view["n"]
    step_min = step / 60
    total, cls, vcls, dims, conc, top = (view[k] for k in ("total", "cls", "vcls", "dims", "conc", "top"))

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
            "verify": [c for c in [_fill(tpl, "minute", minute_key)] if c and formats.columns(fmt)],
        })

    # verdict
    requests = sum(total)
    cover = coverage(sources, {**window, "start": t0 if requests < seen else start, "end": end}, seen, requests, tz)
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
        unread = f"{fmt_int(cover['skipped'])} ligne{'s' if cover['skipped'] > 1 else ''} illisible{'s' if cover['skipped'] > 1 else ''} sur {fmt_int(cover['lines'])}"
        verdict = {"level": "info" if cover["garbled"] else "ok", "badges": ["Lecture partielle" if cover["garbled"] else "Calme"],
                   "line": (f"Aucun pic sur les lignes lues · {unread}, non contrôlée{'s' if cover['skipped'] > 1 else ''}" if cover["garbled"] else "Aucun pic") + f" · max {fmt_rpm(max_rpm)} req/min · 5xx {fmt_share(tot_cls[3], requests)}",
                   "peak": None}

    # profils (fiches détaillées au clic) : IPs / vhosts suivis par l'agrégateur
    want_ips = {ip for ip, _ in top["ip"].most_common(15)}
    for p in peaks:
        want_ips.update(f["label"] for f in p["findings"] if f["kind"] == "ip")
        want_ips.update(ip for ip, _ in _sum(dims["ip"], range(p["a"], p["b"] + 1)).most_common(10))
    want_vh = {v for v, _ in top["vhost"].most_common(30)}
    for key in ("probes", "doubts", "latency"):  # absents du rapport s'il n'y a ni sonde, ni nom ambigu servi, ni durée loggée
        if view[key]:
            report[key] = view[key]
    report["profiles"] = _profiles(view["ip_prof"], view["vh_prof"], want_ips, want_vh, requests)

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
        "coverage": cover,
        "totals": {"requests": requests, "ips": view["ips"], "vhosts": view["vhosts"],
                   "classes": dict(zip(CLASSES, tot_cls)), "rate_5xx": round(tot_cls[3] / requests, 4),
                   "max_rpm": round(max_rpm, 3), "median_rpm": round(median(total) / step_min, 3)},
        "verdict": verdict, "peaks": peaks,
        "top": {d: [[str(k), v] for k, v in top[d].most_common(25)] for d in DIMS},
        "series": {"t0": t0, "step": step, "n": n, "total": total, "cls": cls,
                   "threshold": threshold, "base": base, "flag": [1 if i in flagged else 0 for i in range(n)],
                   "vhosts": vh_labels, "vcls": vrows},
        "dims": ui_dims,
    })
    return report


def _profiles(ip_prof: dict, vh_prof: dict, ips: set, vhosts: set, requests: int) -> dict:
    def top(counts: dict, limit: int) -> list:
        return [[str(k), c] for k, c in Counter(counts).most_common(limit)]

    def share(total: int) -> float:
        return round(total / requests, 4) if requests else 0

    out_ip = {}
    for ip in ips:
        p = ip_prof.get(ip)
        if p is not None:
            out_ip[ip] = {"total": p[0], "first": p[1], "last": p[2], "share": share(p[0]),
                          "req": top(p[3], 6), "status": top(p[4], 6), "ua": top(p[5], 3), "vhost": top(p[6], 4),
                          "node": top(p[7], 4)}
    out_vh = {}
    for vhost in vhosts:
        v = vh_prof.get(vhost)
        if v is not None:
            out_vh[vhost] = {"total": v[0], "share": share(v[0]), "status": top(v[1], 8), "ip": top(v[2], 6),
                             "req": top(v[3], 6), "node": top(v[4], 4)}
    return {"ip": out_ip, "vhost": out_vh}
