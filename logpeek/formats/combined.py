"""``combined`` et ``common`` (Nginx, Apache) : ``IP - utilisateur [date] "requête" code taille "referer" "UA"``."""

from __future__ import annotations

import re

from ..parser import NO_VHOST, clean, parse_clf_time, sized, split_request, tail_times, timed
from .base import QUOTED, Columns, Format

CORE = r"(\S+) \S+ (\S+) \[([^\]]+)\] " + QUOTED + r" (\d{3}) (\S+)(?: " + QUOTED + " " + QUOTED + ")?"
_LINE = re.compile("^" + CORE)


def from_clf(match, line: str, offset_g: int, node: str, vhost: str):
    """Enregistrement depuis les groupes de ``CORE`` (à partir du groupe ``offset_g``)."""
    groups = match.groups()
    ip, _user, when, request, status, size, _ref, ua = groups[offset_g:offset_g + 8]
    ts, tz = parse_clf_time(when)
    method, path, var = split_request(request)
    record = (ts, node, vhost, clean(ip, 64), method, path, int(status), clean(ua or "-"), var)
    if ua is not None and match.end() < len(line):  # format étendu ; une ligne standard s'arrête à l'User-Agent
        record = timed(record, *tail_times(line[match.end():]))
    return sized(record, size), tz


def parse_combined(line: str, node: str, vhost: str = NO_VHOST):
    match = _LINE.match(line)
    if not match:
        return None
    return from_clf(match, line, 0, node, vhost)


FORMAT = Format("combined", "combined", parse_combined, Columns(ip=1, method=6, path=7, status=9))
