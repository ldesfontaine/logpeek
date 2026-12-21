"""Autocomplétion de chemins locaux façon shell (``GET /api/complete``), en lecture seule.

- liste **un seul** dossier par appel (``os.scandir``) : ni récursion, ni lecture de contenu, ni shell ;
- dossiers d'abord (``/`` final), puis journaux (``.log``, ``.gz``, ``.txt``, rotations, ``access*``), tri naturel ;
- ``~`` et chemins relatifs acceptés, et conservés tels que tapés dans les suggestions ;
- tout ce qui est illisible, introuvable ou au nom non affichable (contrôle, bidi, non UTF-8) est ignoré.
"""

from __future__ import annotations

import os
import re

LIMIT = 30
MAX_PREFIX = 1024
MAX_SCAN = 20_000  # entrées examinées par dossier : un dossier géant ne bloque pas la frappe
# champ vide : emplacements habituels, proposés seulement s'ils existent
USUAL = ("/var/log/nginx/", "/var/log/apache2/", "/var/log/httpd/", "/var/log/traefik/", "/var/log/caddy/", "/var/log/")
_LOG = re.compile(r"(?:\.log|\.txt|\.gz|\.log[.\-_][\w.\-]{1,24})$", re.I)
_ACCESS = re.compile(r"access", re.I)
_ARCHIVE = re.compile(r"\.(?:tar\.gz|tgz|zip|bz2|xz|zst|py|sh|conf|html?|json|js|php)$", re.I)


def is_log_name(name: str) -> bool:
    return not _ARCHIVE.search(name) and bool(_LOG.search(name) or _ACCESS.search(name))


def _natural(name: str) -> list:
    """``access.log.2.gz`` avant ``access.log.10.gz``."""
    return [(0, int(p), "") if p.isdecimal() else (1, 0, p.casefold()) for p in re.split(r"([0-9]+)", name) if p]


def _scan(folder: str, start: str) -> list[tuple[str, bool]]:
    """``(nom, est_un_dossier)`` des entrées lisibles et utiles commençant par ``start`` (casse ignorée)."""
    out, fold = [], start.casefold()
    try:
        with os.scandir(folder) as entries:
            for seen, entry in enumerate(entries):
                if seen >= MAX_SCAN:
                    break
                name = entry.name
                if not name.casefold().startswith(fold) or (name.startswith(".") and not start.startswith(".")):
                    continue
                if not name.isprintable():  # contrôle, bidi, octets non UTF-8 (surrogates)
                    continue
                try:
                    if entry.is_dir():
                        if os.access(entry.path, os.R_OK | os.X_OK):
                            out.append((name, True))
                    elif is_log_name(name) and entry.is_file() and os.access(entry.path, os.R_OK):
                        out.append((name, False))
                except OSError:
                    continue
    except (OSError, ValueError):
        return []
    return out


def complete(prefix: str, *, limit: int = LIMIT) -> dict:
    """Suggestions pour ``prefix`` : ``{"prefix", "common", "items": [{"path", "name", "dir"}], "more"}``.

    ``common`` est le préfixe commun à **toutes** les correspondances (ce que ``Tab`` écrit), jamais plus court que
    la saisie. Sans correspondance exacte, la casse est ignorée (``/var/LOG`` → ``/var/log/``).
    """
    empty = {"prefix": prefix, "common": prefix, "items": [], "more": 0}
    if len(prefix) > MAX_PREFIX or "\0" in prefix:
        return empty
    if not prefix:
        items = [{"path": p, "name": p, "dir": True} for p in USUAL if os.access(p, os.R_OK | os.X_OK)]
        return {**empty, "items": items[:limit]}
    if prefix.startswith("~") and "/" not in prefix:
        home = os.path.expanduser(prefix)
        if home == prefix or not os.path.isdir(home):
            return empty
        return {**empty, "common": prefix + "/", "items": [{"path": prefix + "/", "name": prefix + "/", "dir": True}]}
    head, slash, tail = prefix.rpartition("/")
    head += slash
    entries = _scan(os.path.expanduser(head) if head else ".", tail)
    found = [e for e in entries if e[0].startswith(tail)] or entries
    if not found:
        return empty
    found.sort(key=lambda e: (not e[1], _natural(e[0]), e[0]))
    names = [name + ("/" if folder else "") for name, folder in found]
    common = os.path.commonprefix(names)
    return {"prefix": prefix, "common": head + common if len(common) >= len(tail) else prefix,
            "items": [{"path": head + n, "name": n, "dir": n.endswith("/")} for n in names[:limit]],
            "more": max(0, len(names) - limit)}
