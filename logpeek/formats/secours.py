"""Secours, quand aucun format connu ne convient : repérer les champs par leur forme.

Date entre crochets, requête entre guillemets commençant par une méthode HTTP et code de 100 à 599 après la requête
sont obligatoires. Rien n'est deviné : une IP n'est gardée que si la ligne n'en porte qu'une, l'User-Agent et le site
restent vides, et une durée (d'unité inconnue) n'est jamais lue.

Les textes entre guillemets sont écrits par les visiteurs : hors la requête, ils sont retirés avant toute recherche.
"""

from __future__ import annotations

import re

from ..parser import NO_VALUE, NO_VHOST, parse_clf_time, parse_iso_time, split_request, valid_ip
from .base import SCAN, Format

METHODS = "GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND"
_REQUEST = re.compile(rf"(?:{METHODS}) \S")
_BRACKETS = re.compile(r"\[([^\[\]]{10,40})\]")
_LABELLED = re.compile(r"(?i)(?:status|code)[_a-z]{0,8}[:=] ?([1-5]\d\d)(?![\w.:])")
_CODE = re.compile(r"(?<!\S)([1-5]\d\d)(?!\S)")
_SPLIT = re.compile(r"[\s,;=()<>|]+")
_PORT = re.compile(r"^(\d+\.\d+\.\d+\.\d+):\d+$")


def _when(text: str) -> tuple[int, int] | None:
    for match in _BRACKETS.finditer(text):
        for parse in (parse_clf_time, parse_iso_time):
            try:
                return parse(match.group(1))
            except ValueError:
                pass
    return None


def _status(text: str) -> int | None:
    """Code étiqueté, sinon celui collé à la requête, sinon le seul possible ; plusieurs possibles : ``None``."""
    labelled = _LABELLED.search(text)
    if labelled:
        return int(labelled.group(1))
    first = _CODE.match(text.lstrip())
    if first:
        return int(first.group(1))
    found = set(_CODE.findall(text))
    return int(found.pop()) if len(found) == 1 else None


def _ip(text: str) -> str:
    found = set()
    for token in _SPLIT.split(_BRACKETS.sub(" ", text)):
        port = _PORT.match(token)
        ip = valid_ip(port.group(1) if port else token.strip("[]")) if 2 < len(token) < 64 else NO_VALUE
        if ip != NO_VALUE:
            found.add(ip)
    return found.pop() if len(found) == 1 else NO_VALUE


def parse_secours(line: str, node: str, vhost: str = NO_VHOST):
    request = next((m for m in SCAN.finditer(line) if _REQUEST.match(m.group(1) or "")), None)
    if request is None:
        return None
    before, after = SCAN.sub(" ", line[:request.start()]), SCAN.sub(" ", line[request.end():])
    when, status = _when(before) or _when(after), _status(after)
    if when is None or status is None:
        return None
    method, path, var = split_request(request.group(1))
    return (when[0], node, vhost, _ip(before + " " + after), method, path, status, NO_VALUE, var), when[1]


FORMAT = Format("secours", "inconnu", parse_secours, approx=True, sizes=False)
