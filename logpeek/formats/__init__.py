"""Formats de logs : un fichier par format, un registre, la détection.

Ajouter un format : écrire ``logpeek/formats/mon_format.py`` avec son ``FORMAT``, l'ajouter à ``KNOWN``, et ses tests
dans ``tests/test_formats.py``. Rien d'autre ne connaît les noms de formats.
"""

from __future__ import annotations

from . import combined, json_log, secours, vhost_combined, vhost_node
from .base import Columns, Format
from .combined import parse_combined
from .json_log import parse_json
from .reasons import why
from .secours import parse_secours
from .vhost_combined import parse_vhost_combined
from .vhost_node import parse_vhost_node

__all__ = ["BY_NAME", "FALLBACK", "KNOWN", "SAMPLE", "UNKNOWN", "Columns", "Format", "columns", "detect", "get", "label",
           "parse_combined", "parse_json", "parse_secours", "parse_vhost_combined", "parse_vhost_node", "tried", "why"]

KNOWN = (vhost_node.FORMAT, vhost_combined.FORMAT, combined.FORMAT, json_log.FORMAT)  # ordre = priorité à égalité
FALLBACK = secours.FORMAT
BY_NAME = {f.name: f for f in (*KNOWN, FALLBACK)}
UNKNOWN = "inconnu"  # fichier dont aucune ligne n'est reconnue
SAMPLE = 200  # lignes non vides examinées pour choisir


def get(name: str) -> Format:
    """Format par son nom ; une regex ``--format`` suit les colonnes de ``combined``, comme avant."""
    return BY_NAME.get(name) or combined.FORMAT


def label(name: str) -> str:
    return "personnalisé" if name == "custom" else BY_NAME[name].label if name in BY_NAME else UNKNOWN


def columns(name: str) -> Columns | None:
    return get(name).columns


def tried() -> str:
    """Formats essayés, pour le message « rien de reconnu »."""
    return ", ".join(f.label for f in KNOWN) + ", puis repérage par la forme"


def _hits(fmt: Format, sample: list[str]) -> int:
    hits = 0
    for line in sample:
        try:
            hits += fmt.parse(line, "") is not None
        except (ValueError, KeyError, IndexError):
            pass
    return hits


def detect(lines: list[str]) -> str | None:
    """Format qui reconnaît le plus de lignes de l'échantillon ; ``None`` si aucun.

    Le secours lit par la forme, donc aussi presque toutes les lignes des formats connus : il ne passe devant que
    s'il en reconnaît plus du double, c'est-à-dire si le meilleur format connu manque la moitié des lignes lisibles.
    """
    sample = [line for line in lines if line.strip()][:SAMPLE]
    hits, best = max(((_hits(f, sample), -i) for i, f in enumerate(KNOWN)))
    if hits * 2 >= len(sample) and hits:
        return KNOWN[-best].name  # cas courant : inutile d'essayer le secours
    if _hits(FALLBACK, sample) > 2 * hits:
        return FALLBACK.name
    return KNOWN[-best].name if hits else None
