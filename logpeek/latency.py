"""Latence en histogramme logarithmique : 10 classes par décade (1 ms → 100 s), percentiles à ±12 % sans garder de mesure."""

from __future__ import annotations

import math

TOP_BIN = 51


def bin_of(ms: int | None) -> int | None:
    if ms is None:
        return None
    return 0 if ms < 1 else min(TOP_BIN, 1 + int(10 * math.log10(ms) + 1e-9))


def quantile(hist: dict, q: float) -> float | None:
    """Percentile en ms (interpolé dans sa classe) ; ``hist`` : {classe: nombre}."""
    total = sum(hist.values())
    if not total:
        return None
    want, seen = q * total, 0
    for b in sorted(hist):
        n = hist[b]
        if seen + n >= want:
            return 0.0 if b == 0 else 10 ** ((b - 1 + (want - seen) / n) / 10)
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


def fmt_ms(ms: float | None) -> str:
    if ms is None:
        return "—"
    if ms < 1:
        return "< 1 ms"
    if ms >= 995:
        text = f"{ms / 1000:.0f}" if ms >= 9950 else f"{ms / 1000:.1f}"
        return text.replace(".", ",") + "\u00a0s"
    return f"{ms:.0f}\u00a0ms" if ms < 100 else f"{round(ms, -1):.0f}\u00a0ms"
