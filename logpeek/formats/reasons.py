"""Pourquoi une ligne est refusée : un motif **constant**, jamais un extrait de la ligne (affichable partout)."""

from __future__ import annotations

import re

from ..parser import parse_clf_time, parse_iso_time
from .base import SCAN

TOO_LONG = "ligne trop longue"
JSON = "JSON illisible ou incomplet"
QUOTES = "guillemets non fermés, ligne coupée"
NO_DATE = "pas de date entre crochets"
BAD_DATE = "date illisible"
NO_REQUEST = "pas de requête entre guillemets"
NO_CODE = "pas de code HTTP après la requête"
ORDER = "champs absents ou dans un autre ordre"

_ESCAPED = re.compile(r"\\.")
_BRACKETS = re.compile(r"\[([^\[\]]*)\]")
_CODE = re.compile(r"(?<!\d)[1-5]\d\d(?!\d)|StatusCode:-")


def _is_date(text: str) -> bool:
    for parse in (parse_clf_time, parse_iso_time):
        try:
            parse(text)
            return True
        except (ValueError, IndexError):
            pass
    return False


def why(line: str | None) -> str:
    """Motif du refus, du plus visible au moins visible."""
    if line is None:
        return TOO_LONG
    if line.startswith("{"):
        return JSON
    if _ESCAPED.sub("", line).count('"') % 2:
        return QUOTES
    dates = _BRACKETS.findall(SCAN.sub('""', line))
    if not dates:
        return NO_DATE
    if not any(map(_is_date, dates)):
        return BAD_DATE
    request = next((m for m in SCAN.finditer(line, line.index("]")) if m.group(1) is not None), None)
    if request is None:
        return NO_REQUEST
    if not _CODE.search(SCAN.sub('""', line[request.end():])):
        return NO_CODE
    return ORDER
