"""``logpeek SOURCE --check`` : ce qui a été lu, sans rien montrer du contenu des logs.

Des comptes, des motifs de rejet constants, la mémoire et la durée : ni IP, ni URL, ni User-Agent, ni site, ni nœud.
Le résultat peut donc être copié dans un ticket. La lecture est la vraie : mêmes parseurs, même agrégation, même base
de filtres que l'interface.
"""

from __future__ import annotations

import resource
import sys
import threading

from . import formats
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
    """Mémoire résidente maximale du processus (macOS compte en octets, Linux en Kio)."""
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / (1024 * 1024 if sys.platform == "darwin" else 1024)


def _row(label: str, value: str) -> str:
    return f"  {label:<18}{value}"


def _seconds(value: float) -> str:
    return f"{value:.1f} s".replace(".", ",")


def render(report: dict, tally: Tally, read_s: float, build_s: float) -> str:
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
    return "\n".join(out) + "\n"
