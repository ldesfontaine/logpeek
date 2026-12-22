"""``vhost_node`` : ``combined`` précédé du nœud et du site, avec une durée par requête.

``nœud site - IP - "host demandé"- [date] "requête" StatusCode:code taille "serve_time: µs" "referer" "UA"``

- le nœud vient de la ligne : quatre fichiers d'un même dossier restent quatre nœuds ;
- le site est le vhost ; le host demandé (écrit par le visiteur) est lu puis oublié ;
- ``serve_time`` est en microsecondes, converti en millisecondes ;
- un code ``-`` (connexion coupée avant la réponse) est gardé, « sans code ».
"""

from __future__ import annotations

import re

from ..parser import NO_STATUS, NO_VHOST, clean, parse_clf_time, split_request, timed, to_ms, valid_ip
from .base import QUOTED, Columns, Format

# Chaque champ s'arrête au premier séparateur : un seul découpage possible, donc aucun retour arrière explosif.
_LINE = re.compile(r'^(\S+) (\S+) \S+ (\S+) [^"]*' + QUOTED + r' ?-? ?\[([^\]]+)\] ' + QUOTED +
                   r' StatusCode:(\d{3}|-) (?:\d+|-) "serve_time: ?(\d+|-)" ' + QUOTED + " " + QUOTED)


def parse_vhost_node(line: str, node: str, vhost: str = NO_VHOST):
    match = _LINE.match(line)
    if not match:
        return None
    where, site, ip, _host, when, request, status, micros, _referer, ua = match.groups()
    ts, tz = parse_clf_time(when)
    method, path, var = split_request(request)
    record = (ts, node if where == "-" else clean(where, 64), vhost if site == "-" else clean(site.lower(), 120), valid_ip(ip), method, path,
              NO_STATUS if status == "-" else int(status), clean(ua or "-"), var)
    return timed(record, None if micros == "-" else to_ms(int(micros), 1e-3), None), tz


FORMAT = Format("vhost_node", "vhost_node", parse_vhost_node,
                Columns(ip=4, method=9, path=10, status=12, vhost=2, status_prefix="StatusCode:"),
                head=r'^\S+ \S+ \S+ <HOST> [^"]*"[^"]*" ?-? ?\[[^]]*\] "',
                tail=r' StatusCode:\S+ \S+ "serve_time: ?\S+" "[^"]*" "')
