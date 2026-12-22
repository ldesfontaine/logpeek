"""Sondes et chemins sensibles : ce qu'un scanner cherche sur **n'importe quel** serveur.

Classement par chemin seulement, en quatre genres (``kind``) :
- ``secret``  : fichiers qui ne devraient jamais être servis (``/.env``, ``/.git/``, clés, sauvegardes SQL) ;
- ``exploit`` : chemins de failles connues (PHPUnit, Actuator, ``../``, JNDI, routeurs) ;
- ``auth``    : portes d'administration (``wp-login.php``, ``xmlrpc.php``, phpMyAdmin) ;
- ``login``   : connexion ordinaire d'un site, jamais une sonde : sert seulement à repérer un brute-force.

Zéro bruit : une requête ``auth`` ne compte comme sonde que si elle est **refusée** (code ≥ 400). Le WordPress ou le
phpMyAdmin légitime d'un client répond 200 / 302 et n'est donc jamais signalé. De même, les points de supervision
(``/actuator/health``, ``/server-status?auto``) sont exclus.
"""

from __future__ import annotations

import re
from functools import lru_cache

from .thresholds import LEAK_CODES

KINDS = ("", "secret", "exploit", "auth", "login")  # l'indice est stocké dans la base (``dim.sens``)
SECRET, EXPLOIT, AUTH, LOGIN = 1, 2, 3, 4
FILTERS = ("*", "secret", "exploit", "auth", "leak")  # valeurs du filtre ``probe=`` ; ``leak`` : chemins de ``leaks``
TRAVERSAL = re.compile(r"(?:\.|%2e){2}(?:/|\\|%2f|%5c)", re.I)

# (genre, détection, règle de blocage sûre pour Nginx / Apache / Caddy, ou None)
_TABLE = (
    (SECRET, r"/\.(?:env|git|svn|hg|aws|ssh|htpasswd|npmrc|docker|kube)(?![a-z]*hub)",
     r"/\.(env|git|svn|hg|aws|ssh|htpasswd|npmrc|docker|kube)"),
    (SECRET, r"/\.DS_Store", r"/\.DS_Store"),
    (SECRET, r"/wp-config\.php", r"/wp-config\.php"),
    (SECRET, r"\.(?:sql|bak|swp)(?:\.(?:gz|zip|bz2|xz))?(?:$|\?)", r"\.(sql|bak|swp)(\.(gz|zip|bz2|xz))?$"),
    (SECRET, r"/(?:backup|dump|database)[^/?]*\.(?:zip|tar|t?gz|7z|rar)(?:$|\.|\?)",
     r"/(backup|dump|database)[^/]*\.(zip|tar|tgz|gz|7z|rar)"),
    # clés privées ; une clé publique (.pub, public.key, gpg.key) ou un certificat (cert.pem, fullchain.pem) se publie. Pas
    # de règle de blocage pour .key et .pem : elle fermerait aussi ces fichiers légitimes
    (SECRET, r"/id_(?:rsa|dsa|ecdsa|ed25519)(?:$|\?)", r"/id_(rsa|dsa|ecdsa|ed25519)$"),
    (SECRET, r"/(?![^/?]*(?:pub|gpg))(?:[^/?]*\.key|(?=[^/?]*(?:key|priv))[^/?]*\.pem)(?:$|\?)", None),
    (EXPLOIT, r"/vendor/phpunit|/eval-stdin\.php", r"/vendor/phpunit/|/eval-stdin\.php"),
    (EXPLOIT, r"/actuator(?!/(?:health|info|prometheus|metrics))(?:/|$|\?)", r"/actuator(/|$)"),
    (EXPLOIT, r"/_ignition/", r"/_ignition/"),
    (EXPLOIT, r"/cgi-bin/", r"/cgi-bin/"),
    (EXPLOIT, r"/boaform|/HNAP1|/solr/admin", r"/(boaform|HNAP1|solr/admin)"),
    (EXPLOIT, r"/server-status(?!\?auto)", None),
    (EXPLOIT, r"(?:\$|%24)(?:\{|%7b)jndi", None),
    (EXPLOIT, TRAVERSAL.pattern + r"|/etc/passwd", None),  # « .. » dans le chemin : Nginx répond déjà 400
    (AUTH, r"/wp-login\.php|/xmlrpc\.php|/phpmyadmin|/pma(?:/|$|\?)|/adminer(?:\.php|/|$)", None),
    (LOGIN, r"/(?:user/)?(?:login|signin|sign-in|connexion)(?:\.\w+)?/?(?:$|\?)|/api/(?:auth|login)|/administrator/", None),
)
_RULES = tuple((kind, re.compile(detect, re.I), rule) for kind, detect, rule in _TABLE)
# préfiltre (3 × plus rapide que les règles) : tout chemin reconnu contient, en minuscules, un de ces fragments
_HINT = re.compile("|".join(map(re.escape, (
    "/.", "..", "%2e", ".sql", ".bak", ".swp", "wp-", "xmlrpc", "phpmyadmin", "/pma", "adminer", "backup", "dump", "database",
    "phpunit", "eval-stdin", "actuator", "_ignition", "cgi-bin", "boaform", "hnap1", "solr/admin", "server-status", "jndi",
    "/etc/passwd", "/id_", ".key", ".pem", "login", "signin", "sign-in", "connexion", "/api/auth", "administrator"))))
# Servis = fuite possible. wp-config.php nu est exécuté par PHP (réponse vide) : 200 normal sur un WordPress.
# Les listes d'exclusion (.gitignore, .dockerignore…) sont demandées par les scanners, mais ne contiennent aucun secret.
_HARMLESS = re.compile(r"/wp-config\.php$|/\.(?:git(?:ignore|attributes|keep)|(?:docker|hg)ignore)$", re.I)
_LEAK = re.compile(r"/actuator/(?:env|heapdump|configprops)|/eval-stdin\.php", re.I)


@lru_cache(maxsize=8192)
def kind(path: str) -> int:
    """Genre d'un chemin normalisé (indice de ``KINDS``, 0 = chemin ordinaire)."""
    if not _HINT.search(path.lower()):
        return 0
    return next((k for k, regex, _ in _RULES if regex.search(path)), 0)


def counts(k: int, status: int) -> bool:
    """La requête compte-t-elle comme sonde ? (porte d'administration : seulement si elle est refusée)"""
    return k in (SECRET, EXPLOIT) or (k == AUTH and status >= 400)


def leaks(path: str) -> bool:
    """Ce chemin livrerait-il un secret s'il était servi ? (à croiser avec ``served``)"""
    return (kind(path) == SECRET and not _HARMLESS.search(path.partition("?")[0])) or bool(_LEAK.search(path))


def served(status: int, method: str) -> bool:
    """Le serveur a-t-il envoyé un contenu ? Ni redirection, ni 304, ni refus, ni réponse à un ``HEAD`` (en-têtes seuls)."""
    return status in LEAK_CODES and method != "HEAD"


def excerpt(path: str, limit: int) -> str | None:
    """Chemin plus long que ``limit`` : si le couper cachait une sonde, son début et la sonde, sinon ``None``."""
    k, first = next(((k, m.start()) for k, regex, _ in _RULES if (m := regex.search(path))), (0, 0))
    if not k or kind(path[:limit]) == k:
        return None
    name = path.rfind("/", 0, first + 1)  # depuis le début du nom de fichier, s'il est court
    first = name if 0 <= first - name <= limit // 3 else first
    tail = path[first:first + limit * 2 // 3]
    return path[:limit - len(tail) - 1] + "…" + tail + ("…" if first + len(tail) < len(path) else "")


def rules_for(paths) -> list[str]:
    """Motifs de blocage des chemins vus : constantes de ce fichier uniquement, jamais une valeur issue des logs."""
    out: list[str] = []
    for path in paths:
        rule = next((rule for _, regex, rule in _RULES if regex.search(path)), None)
        if rule and rule not in out:
            out.append(rule)
    return out
