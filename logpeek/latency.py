"""Latence en histogramme logarithmique : 20 classes par décade (1 ms → 100 s).

Une classe couvre ×1,122 : un percentile lu dedans est donc à ±12 % de la vraie mesure (et à la milliseconde près),
sans garder aucune mesure.
"""

from __future__ import annotations

import math
from heapq import heappush, heapreplace
from itertools import groupby
from operator import itemgetter

PER_DECADE = 20
TOP_BIN = 5 * PER_DECADE + 1
MIN_RANKED = 20  # requêtes : en dessous, une page lente est un cas isolé, pas un classement


def bin_of(ms: int | None) -> int | None:
    if ms is None:
        return None
    return 0 if ms < 1 else min(TOP_BIN, 1 + int(PER_DECADE * math.log10(ms) + 1e-9))


def quantile(hist: dict, q: float) -> float | None:
    """Percentile en ms (interpolé dans sa classe) ; ``hist`` : {classe: nombre}."""
    total = sum(hist.values())
    if not total:
        return None
    want, seen = q * total, 0
    for b in sorted(hist):
        n = hist[b]
        if seen + n >= want:
            return 0.0 if b == 0 else 10 ** ((b - 1 + (want - seen) / n) / PER_DECADE)
        seen += n
    return None


def summary(rt: dict, ut: dict | None = None) -> dict | None:
    """``{n, p50, p95, p99, up95}`` en ms ; ``None`` si aucune durée n'est loggée."""
    if not rt:
        return None
    out = {"n": sum(rt.values())}
    for name, q in (("p50", 0.5), ("p95", 0.95), ("p99", 0.99)):
        out[name] = round(quantile(rt, q), 1)
    out["up95"] = round(quantile(ut, 0.95), 1) if ut else None
    return out


def slowest(rows, top: int) -> list[tuple]:
    """``[(clé, n, p50, p95)]`` triés par p95 décroissant, sur au moins ``MIN_RANKED`` durées.

    ``rows`` : ``(clé, classe, nombre)`` **groupés par clé**, lus en flux : un seul histogramme en mémoire à la fois.
    """
    best: list = []
    for key, group in groupby(rows, key=itemgetter(0)):
        hist: dict = {}
        for _, b, n in group:
            hist[b] = hist.get(b, 0) + n
        total = sum(hist.values())
        if total < MIN_RANKED:
            continue
        entry = (quantile(hist, 0.95), total, key, quantile(hist, 0.5))
        if len(best) < top:
            heappush(best, entry)
        elif entry > best[0]:
            heapreplace(best, entry)
    return [(key, total, round(p50, 1), round(p95, 1)) for p95, total, key, p50 in sorted(best, reverse=True)]


def fmt_ms(ms: float | None) -> str:
    if ms is None:
        return "—"
    if ms < 1:
        return "< 1 ms"
    if ms >= 995:
        text = f"{ms / 1000:.0f}" if ms >= 9950 else f"{ms / 1000:.1f}"
        return text.replace(".", ",") + "\u00a0s"
    return f"{ms:.0f}\u00a0ms" if ms < 100 else f"{round(ms, -1):.0f}\u00a0ms"
