"""``logpeek SOURCE --check`` : ce qui a été lu, sans rien montrer du contenu des logs.

Des comptes, des motifs de rejet constants, la mémoire et la durée : ni IP, ni URL, ni User-Agent, ni site, ni nœud.
Le résultat peut donc être copié dans un ticket. Le bloc « À regarder » y figure avec des noms remplacés (site A, IP 1),
construits à partir des seuls nombres : aucun texte de l'écran, qui cite sites et IP, n'est repris. La lecture est la vraie : mêmes parseurs, même agrégation, même base
de filtres que l'interface.
"""

from __future__ import annotations

import resource
import sys
import threading

from . import formats, watch
from .analyzer import fmt_int
from .parser import IP, NO_STATUS, NO_VALUE, RT, STATUS


class Tally:
    """Collecteur : compte les champs restés vides et les durées lues."""

    def __init__(self):
        self.lock = threading.Lock()
        self.no_status = self.no_ip = self.timed = 0

    def add_many(self, records, tz=None) -> None:
        no_status = sum(r[STATUS] == NO_STATUS for r in records)
        no_ip = sum(r[IP] == NO_VALUE for r in records)
        timed = sum(len(r) > RT and r[RT] is not None for r in records)
        with self.lock:
            self.no_status += no_status
            self.no_ip += no_ip
            self.timed += timed


def peak_mb() -> float:
    """Mémoire résidente maximale du processus. ``ru_maxrss`` compterait aussi, sous Linux, celle du programme qui a lancé
    logpeek (le pic est transmis au processus enfant) : ``VmHWM`` d'abord. macOS compte en octets, Linux en Kio."""
    try:
        with open("/proc/self/status", encoding="ascii", errors="replace") as fh:
            return next(int(line.split()[1]) for line in fh if line.startswith("VmHWM:")) / 1024
    except (OSError, StopIteration):
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024 if sys.platform == "darwin" else 1024)


def _row(label: str, value: str) -> str:
    return f"  {label:<18}{value}"


def _seconds(value: float) -> str:
    return f"{value:.1f} s".replace(".", ",")


LEVELS = {"crit": "critique", "warn": "à surveiller"}


def _count(n: int, word: str) -> str:
    return f"{fmt_int(n)} {word}{'s' if n > 1 else ''}"


def _letters(k: int) -> str:
    """0 → A, 25 → Z, 26 → AA."""
    out = ""
    while k >= 0:
        out, k = chr(65 + k % 26) + out, k // 26 - 1
    return out


def _watch(seen: dict | None, cover: dict | None = None) -> list[str]:
    """Bloc « À regarder » anonymisé : mêmes alertes, même ordre et mêmes chiffres que l'écran, sans aucun nom."""
    cover = cover or {"on": "sur tout le fichier", "whole": True}
    if (seen or {}).get("truncated"):  # base de filtres pleine (4 Go)
        cover = {**cover, "on": "sur la partie chargée", "whole": False}
    out = ["", f"À regarder, {cover['on']}, noms remplacés"]
    if cover.get("period"):
        out.append(_row("période", cover["period"] + ", heure des logs"
                        + (f", {fmt_int(cover['skipped'])} ligne{'s' if cover['skipped'] > 1 else ''} illisible{'s' if cover['skipped'] > 1 else ''} sur {fmt_int(cover['lines'])}"
                           if cover.get("skipped") else "") + ("" if cover["whole"] else " ; le reste n'est pas contrôlé")))
    if not seen:
        return [*out, _row("non calculé", "sans la base de filtres, aucune règle n'est vérifiée")]
    sites: dict = {}
    ips: dict = {}
    if not seen["rows"]:
        out.append(f"  Rien de critique {cover['on']} : aucun seuil dépassé")
    for k, a in enumerate(seen["rows"], 1):
        who = f"{fmt_int(a['sites'])} sites" if a["site"] is None else "site " + _letters(sites.setdefault(a["site"], len(sites)))
        if a["ip"]:
            who += f", IP {ips.setdefault(a['ip'], len(ips)) + 1}"
        out.append(f"  {k}. {LEVELS[a['level']]:<13} {who:<20} {a['figure']}, {a['basis']}")
    out.append(_row("alertes", f"{fmt_int(seen['total'])}, dont {_count(seen['crit'], 'critique')} et {_count(len(seen['rows']), 'affichée')}"))
    out += ["", "Alertes par règle"]
    width = max(len(text) for _, _, text in watch.RULES)
    for rule, level, text in watch.RULES:
        off = rule in ("p95", "median") and not seen["timed"]
        out.append(f"  {LEVELS[level]:<13} {text:<{width}}  {'aucune durée dans le log' if off else fmt_int(seen['rules'][rule])}")
    return out


def render(report: dict, tally: Tally, read_s: float, build_s: float, seen: dict | None = None) -> str:
    out = ["Contrôle de lecture, sans aucun contenu des logs"]
    files = [f for s in report["sources"] for f in s.get("files") or []]
    for src in report["sources"]:
        if src.get("error"):
            out += ["", f"Source illisible : {src['error']}"]
    for f in files:
        out += ["", f["name"]]
        if f.get("unread"):
            out.append(_row("non lu", "limite --max-lines atteinte"))
            continue
        name = f["format"]
        out.append(_row("format", formats.label(name) + (", détection approximative" if formats.get(name).approx else "")))
        out.append(_row("lignes", fmt_int(f["lines"])))
        out.append(_row("lues", fmt_int(f["parsed"])))
        out.append(_row("ignorées", fmt_int(f["skipped"])))
        out += [f"    {fmt_int(n):>9}  {reason}" for reason, n in sorted(f["reasons"].items(), key=lambda r: -r[1])]
        if f["blank"]:
            out.append(_row("vides", fmt_int(f["blank"])))
    totals = report.get("totals") or {}
    out += ["", "Total"]
    out.append(_row("lues, ignorées", f"{fmt_int(sum(f['parsed'] for f in files))}, {fmt_int(sum(f['skipped'] for f in files))}"))
    if not report.get("empty"):
        out.append(_row("nœuds, sites", f"{len(report['nodes'])}, {fmt_int(totals['vhosts'])}"))
        out.append(_row("sans code HTTP", fmt_int(tally.no_status)))
        out.append(_row("sans IP", fmt_int(tally.no_ip)))
        out.append(_row("avec une durée", fmt_int(tally.timed)))
    else:
        out.append(_row("formats essayés", formats.tried()))
    out.append(_row("durée", f"{_seconds(read_s)} de lecture, {_seconds(build_s)} d'index"))
    out.append(_row("mémoire max", f"{peak_mb():.0f} Mo"))
    if not report.get("empty"):
        out += _watch(seen, report["coverage"])
    return "\n".join(out) + "\n"
