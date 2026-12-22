"""Latence en histogramme logarithmique : 20 classes par décade (1 ms → 100 s).

Une classe couvre au plus ×1,122 : un percentile lu dedans est donc à ±12 % de la vraie mesure (et à la milliseconde
près), sans garder aucune mesure. Les seuils de durée de ``thresholds.py`` sont eux-mêmes des bornes de classe : savoir
si un percentile atteint un seuil (``reaches``) est donc un compte **exact**, à la milliseconde ; seule la valeur
affichée est approchée.
"""

from __future__ import annotations

import math
from bisect import bisect_right
from heapq import heappush, heapreplace
from itertools import groupby
from operator import itemgetter

from .thresholds import MEDIAN_WARN_MS, P95_CRIT_MS

PER_DECADE = 20
RATIO = 10 ** (1 / PER_DECADE)
# borne basse de chaque classe à partir de la 1 (la classe 0 : moins d'une milliseconde) ; la dernière est ouverte
EDGES = sorted({10 ** (k / PER_DECADE) for k in range(5 * PER_DECADE + 1)} | {float(P95_CRIT_MS), float(MEDIAN_WARN_MS)})
MIN_RANKED = 20  # requêtes : en dessous, une page lente est un cas isolé, pas un classement


def bin_of(ms: int | None) -> int | None:
    return None if ms is None else bisect_right(EDGES, ms)


def quantile(hist: dict, q: float) -> float | None:
    """Percentile en ms (interpolé dans sa classe) ; ``hist`` : {classe: nombre}."""
    total = sum(hist.values())
    if not total:
        return None
    want, seen = q * total, 0
    for b in sorted(hist):
        n = hist[b]
        if seen + n >= want:
            if b == 0:
                return 0.0
            low = EDGES[b - 1]
            if b == len(EDGES):
                return low * RATIO ** ((want - seen) / n)
            # durées en millisecondes entières : la classe s'arrête à la dernière sous sa borne haute (4 999 ms, pas 5 000)
            return min(low * (EDGES[b] / low) ** ((want - seen) / n), max(low, math.ceil(EDGES[b]) - 1))
        seen += n
    return None


def reaches(hist: dict, percent: int, ms: float) -> bool:
    """Le percentile (rang le plus proche) vaut-il au moins ``ms`` ? Exact si ``ms`` est un seuil de ``thresholds.py``."""
    first = bin_of(ms)
    return 100 * sum(n for b, n in hist.items() if b < first) < percent * sum(hist.values())


def histograms(rows):
    """``(clé, classe, nombre)`` **groupés par clé** → ``(clé, {classe: nombre})``, un seul histogramme à la fois."""
    for key, group in groupby(rows, key=itemgetter(0)):
        hist: dict = {}
        for _, b, n in group:
            hist[b] = hist.get(b, 0) + n
        yield key, hist


def summary(rt: dict, ut: dict | None = None) -> dict | None:
    """``{n, p50, p95, p99, up95}`` en ms ; ``None`` si aucune durée n'est loggée."""
    if not rt:
        return None
    out = {"n": sum(rt.values())}
    for name, q in (("p50", 0.5), ("p95", 0.95), ("p99", 0.99)):
        out[name] = round(quantile(rt, q), 1)
    out["up95"] = round(quantile(ut, 0.95), 1) if ut else None
    return out


def slowest(hists, top: int) -> list[tuple]:
    """``[(clé, n, p50, p95)]`` triés par p95 décroissant, sur au moins ``MIN_RANKED`` durées (voir ``histograms``)."""
    best: list = []
    for key, hist in hists:
        total = sum(hist.values())
        if total < MIN_RANKED:
            continue
        entry = (quantile(hist, 0.95), total, key, quantile(hist, 0.5))
        if len(best) < top:
            heappush(best, entry)
        elif entry > best[0]:
            heapreplace(best, entry)
    return [(key, total, round(p50, 1), round(p95, 1)) for p95, total, key, p50 in sorted(best, reverse=True)]


def _ms(ms: float) -> str:
    if ms >= 995:
        text = f"{ms / 1000:.0f}" if ms >= 9950 else f"{ms / 1000:.1f}"
        return text.replace(".", ",") + "\u00a0s"
    return f"{ms:.0f}\u00a0ms" if ms < 100 else f"{math.floor(ms / 10 + 0.5) * 10}\u00a0ms"  # comme la page : 125 → 130


def fmt_ms(ms: float | None) -> str:
    """« 90 ms », « 1,2 s » ; arrondi vers le bas si l'arrondi courant affichait un seuil qui n'est pas atteint."""
    if ms is None:
        return "—"
    if ms < 1:
        return "< 1 ms"
    if any(ms < t and _ms(ms) == _ms(t) for t in (P95_CRIT_MS, MEDIAN_WARN_MS)):
        unit = 1000 if ms >= 9950 else 100 if ms >= 1000 else 10
        ms = ms // unit * unit
    return _ms(ms)
