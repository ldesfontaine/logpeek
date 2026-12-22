"""``vhost_combined`` : ``combined`` précédé de ``site[:port]`` (Apache ``%v:%p``, Nginx ``$host``)."""

from __future__ import annotations

import re

from ..parser import NO_VHOST, clean
from .base import Columns, Format
from .combined import CORE, from_clf

_LINE = re.compile(r"^(\S+?)(?::\d{1,5})? " + CORE)


def parse_vhost_combined(line: str, node: str, vhost: str = NO_VHOST):
    match = _LINE.match(line)
    if not match:
        return None
    return from_clf(match, line, 1, node, clean(match.group(1).lower(), 120))


FORMAT = Format("vhost_combined", "vhost_combined", parse_vhost_combined,
                Columns(ip=2, method=7, path=8, status=10, vhost=1), head=r'^\S+ <HOST> \S+ \S+ \[[^]]*\] "')
