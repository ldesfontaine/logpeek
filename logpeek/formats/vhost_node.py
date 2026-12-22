"""``vhost_node`` : ``combined`` précédé du nœud et du site, avec une durée par requête.

``nœud site - IP - "host demandé"utilisateur [date] "requête" StatusCode:code taille "serve_time: µs" "referer" "UA"``

- le nœud vient de la ligne : quatre fichiers d'un même dossier restent quatre nœuds ;
- le site est le vhost ; le host demandé (écrit par le visiteur) est lu puis oublié ;
- l'utilisateur authentifié est collé au host : ``-``, ``""`` ou un nom (espaces et ``\\"`` possibles), avec ou sans espace
  avant la date. Donnée personnelle : jamais capturé, donc ni gardé ni affiché ;
- ``serve_time`` est en microsecondes, converti en millisecondes ;
- un code ``-`` (connexion coupée avant la réponse) est gardé, « sans code ».
"""

from __future__ import annotations

import re

from ..parser import NO_STATUS, NO_VHOST, clean, parse_clf_time, sized, split_request, timed, to_ms, valid_ip
from .base import QUOTED, Columns, Format

# Un nom est écrit par le visiteur : il peut contenir « [ » et même une fausse date, mais jamais un guillemet nu. La date
# est donc la seule suivie de ``] "``. Sa longueur est bornée : aucun retour arrière explosif, même sur « [[[[… ».
USER = r'(?:""|(?:[^"\\]|\\.)*?) ?'
_LINE = re.compile(r'^(\S+) (\S+) \S+ (\S+) [^"]*' + QUOTED + USER + r'\[([^\[\]"]{1,40})\] ' + QUOTED +
                   r' StatusCode:(\d{3}|-) (\d+|-) "serve_time: ?(\d+|-)" ' + QUOTED + " " + QUOTED)


def parse_vhost_node(line: str, node: str, vhost: str = NO_VHOST):
    match = _LINE.match(line)
    if not match:
        return None
    where, site, ip, _host, when, request, status, size, micros, _referer, ua = match.groups()
    ts, tz = parse_clf_time(when)
    method, path, var = split_request(request)
    record = (ts, node if where == "-" else clean(where, 64), vhost if site == "-" else clean(site.lower(), 120), valid_ip(ip), method, path,
              NO_STATUS if status == "-" else int(status), clean(ua or "-"), var)
    return sized(timed(record, None if micros == "-" else to_ms(int(micros), 1e-3), None), size), tz


# Pour les commandes à copier : host et utilisateur remplacés par « - », les colonnes ``awk`` ne se décalent plus et
# aucun nom ne sort. Le dernier « [ » avant le guillemet de la requête est celui de la date.
SED = (r"""LC_ALL=C sed -E 's/^(([^ ]+ ){4})[^"]*"([^"\\]|\\.)*"(""|([^"\\]|\\.)*) ?\[/\1- "-"- [/'""")

FORMAT = Format("vhost_node", "vhost_node", parse_vhost_node,
                Columns(ip=4, method=9, path=10, status=12, vhost=2, status_prefix="StatusCode:"),
                head=r'^\S+ \S+ \S+ <HOST> [^"]*"(?:[^"\\]|\\.)*"' + USER + r'\[[^\[\]"]{0,40}\] "',
                tail=r' StatusCode:\S+ \S+ "serve_time: ?\S+" "[^"]*" "', normalize=SED)
