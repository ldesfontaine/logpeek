"""Sondes et chemins sensibles : ce qu'un scanner cherche sur **n'importe quel** serveur.

Classement par chemin seulement, en cinq genres (``kind``) :
- ``secret``  : fichiers qui ne devraient jamais être servis (``/.env``, ``/.git/``, clés, sauvegardes SQL) ;
- ``exploit`` : chemins de failles connues (PHPUnit, Actuator, ``../``, JNDI, routeurs) ;
- ``auth``    : portes d'administration (``wp-login.php``, ``xmlrpc.php``, phpMyAdmin) ;
- ``login``   : connexion ordinaire d'un site, jamais une sonde : sert seulement à repérer un brute-force ;
- ``doubt``   : nom qui peut être celui d'un secret ou d'un fichier publié (``fr.key``, ``server.pem``, ``.env.example``).

Zéro bruit : une requête ``auth`` ou ``doubt`` ne compte comme sonde que si elle est **refusée** (code ≥ 400). Le WordPress ou
le phpMyAdmin légitime d'un client répond 200 / 302 et n'est donc jamais signalé. De même, les points de supervision
(``/actuator/health``, ``/server-status?auto``) sont exclus.

Une fois servi, un chemin a un niveau (``level``) : ``SURE``, le nom suffit (``/.env``, ``/id_rsa``) ; ``MAYBE``, il ne suffit
pas, et ``watch.py`` regarde la taille et les visiteurs. Un nom qui n'est sensible qu'en lisant ``%2f`` comme une barre est
``MAYBE`` (une API y met ses identifiants : ``/files/config%2f.env.example``), sauf s'il finit exactement par un nom sûr.
"""

from __future__ import annotations

import re
from functools import lru_cache

from .thresholds import LEAK_CODES

KINDS = ("", "secret", "exploit", "auth", "login", "doubt")  # l'indice est stocké dans la base (``dim.sens``)
SECRET, EXPLOIT, AUTH, LOGIN, DOUBT = 1, 2, 3, 4, 5
REFUSED = (AUTH, DOUBT)  # comptés comme sondes seulement si la requête est refusée
MAYBE, SURE = 1, 2  # niveaux d'un chemin servi ; 0 : rien à dire
# valeurs du filtre ``probe=`` ; ``leak`` et ``doubt`` : chemins ``SURE`` et ``MAYBE``, quel que soit le code
FILTERS = ("*", "secret", "exploit", "auth", "leak", "doubt")
TRAVERSAL = re.compile(r"(?:\.|%2e){2}(?:/|\\|%2f|%5c)", re.I)

_COPY = r"(?:\.(?:gz|zip|bz2|xz|old|orig|save))?"  # copie d'un fichier sensible (.bak et .swp : règle des sauvegardes)
_SLASH = re.compile("%2f", re.I)
_KEYS = r"(?:id_(?:rsa|dsa|ecdsa|ed25519)|privkey\d*\.pem|private\.(?:key|pem)|server\.key)"
_PUBLIC = r"(?:(?<![a-z\d])pub(?:lic)?(?:[-_.]?key|\.(?:key|pem|p12|pfx|ppk|jks|keystore))|key[-_.]?pub(?:lic)?(?![a-z\d])|gpg)"
_CERT = r"(?:cert|chain|(?<![a-z\d])(?:ca|crt)(?![a-z\d]))"

# (genre, détection, règle de blocage sûre pour Nginx / Apache / Caddy, ou None)
_TABLE = (
    (SECRET, r"/\.(?:env|git|svn|hg|aws|ssh|htpasswd|npmrc|docker|kube)(?![a-z]*hub)",
     r"/\.(env|git|svn|hg|aws|ssh|htpasswd|npmrc|docker|kube)"),
    (SECRET, r"/\.DS_Store", r"/\.DS_Store"),
    (SECRET, r"/wp-config\.php", r"/wp-config\.php"),
    (SECRET, r"\.(?:sql|bak|swp)(?:\.(?:gz|zip|bz2|xz))?(?:$|\?)", r"\.(sql|bak|swp)(\.(gz|zip|bz2|xz))?$"),
    (SECRET, r"/(?:backup|dump|database)[^/?]*\.(?:zip|tar|t?gz|7z|rar)(?:$|\.|\?)",
     r"/(backup|dump|database)[^/]*\.(zip|tar|tgz|gz|7z|rar)"),
    # clés privées au nom sans ambiguïté, et leurs copies (.old, .gz…)
    (SECRET, rf"/{_KEYS}{_COPY}(?:$|\?)", rf"/{_KEYS}{_COPY}$".replace("?:", "")),
    # nom ambigu : une clé privée, mais aussi une traduction (fr.key), une présentation (demo.key.zip), un certificat
    # (server.pem) ou un magasin public (truststore.jks). Un nom qui se dit public (.pub, public-key, gpg) ou certificat
    # (cert.pem, fullchain.pem) se publie, sauf s'il dit aussi « priv » ou « secret ». Pas de règle de blocage : elle fermerait ces fichiers
    (DOUBT, rf"/(?:(?=[^/?]*(?:priv|secret))|(?![^/?]*{_PUBLIC}))(?:[^/?]*\.(?:key|p12|pfx|ppk|jks|keystore)"
            rf"|(?:(?=[^/?]*(?:key|priv|secret))|(?![^/?]*{_CERT}))[^/?]*\.pem){_COPY}(?:$|\?)", None),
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
    "/etc/passwd", "/id_", ".key", ".pem", ".p12", ".pfx", ".ppk", ".jks", ".keystore", "login", "signin", "sign-in", "connexion", "/api/auth", "administrator"))))
# Servis = fuite possible. wp-config.php nu est exécuté par PHP (réponse vide) : 200 normal sur un WordPress.
# Les listes d'exclusion (.gitignore, .dockerignore…) sont demandées par les scanners, mais ne contiennent aucun secret.
_HARMLESS = re.compile(r"/wp-config\.php$|/\.(?:git(?:ignore|attributes|keep)|(?:docker|hg)ignore)$", re.I)
_WORDS = re.compile("priv|secret", re.I), re.compile("key", re.I)
_LEAK = re.compile(r"/actuator/(?:env|heapdump|configprops)|/eval-stdin\.php", re.I)
_SAMPLE = re.compile(r"/\.env[\w.-]*[._-](?:example|exemple|sample|dist|template|tpl)$", re.I)  # modèle, publié avec le code
# noms sûrs à eux seuls : un chemin qui finit exactement ainsi reste sûr même quand sa barre est écrite %2f
_EXACT = re.compile(rf"/(?:\.env(?:\.(?:local|prod|production))?|\.git/(?:config|HEAD|index)|\.git-credentials|\.htpasswd|\.npmrc"
                    rf"|\.aws/(?:credentials|config)|\.docker/config\.json|\.kube/config|{_KEYS}{_COPY}"
                    r"|(?:backup|dump|database)\.(?:zip|tar|t?gz|tar\.gz|7z|rar))$", re.I)


def _plain(path: str) -> str:
    """Chemin tel que le serveur le lit, pour le classer seulement : ``/a%2f.env`` désigne ``/a/.env``. L'adresse affichée et
    le regroupement des pages gardent ``%2f``, car certains sites y mettent une donnée (``/fichier/a%2fb``)."""
    if "%" not in path:
        return path
    base, sep, query = path.partition("?")
    return _SLASH.sub("/", base) + sep + query


def _first(path: str) -> int:
    return next((k for k, regex, _ in _RULES if regex.search(path)), 0)


@lru_cache(maxsize=8192)
def sort(path: str) -> tuple[int, int]:
    """(genre, niveau) d'un chemin normalisé, voir ``kind`` et ``level`` ; (0, 0) : chemin ordinaire. Appelé à chaque ligne lue."""
    plain = _plain(path)
    if not _HINT.search(plain.lower()):
        return 0, 0
    k, base = _first(path), path.partition("?")[0]
    if k == SECRET or _LEAK.search(path):
        if _HARMLESS.search(base):
            return k, 0
        return (DOUBT, MAYBE) if k == SECRET and _SAMPLE.search(base) else (k, SURE)
    if plain == path:
        return k, MAYBE if k == DOUBT else 0
    # reconnu seulement parce que %2f est lu comme une barre
    base = plain.partition("?")[0]
    if _EXACT.search(base):
        return SECRET, SURE
    if (_first(plain) in (SECRET, DOUBT) and not _HARMLESS.search(base)) or _LEAK.search(plain):
        return DOUBT, MAYBE
    return (0 if k == DOUBT else k), 0


def kind(path: str) -> int:
    """Genre d'un chemin normalisé (indice de ``KINDS``, 0 = chemin ordinaire)."""
    return sort(path)[0]


def level(path: str) -> int:
    """Ce chemin livrerait-il un secret s'il était servi ? ``SURE``, ``MAYBE`` ou 0 (à croiser avec ``served``)."""
    return sort(path)[1]


def leaks(path: str) -> bool:
    """Chemin à vérifier s'il est servi, quel que soit son niveau."""
    return level(path) > 0


def counts(k: int, status: int) -> bool:
    """La requête compte-t-elle comme sonde ? (porte d'administration, nom ambigu : seulement si elle est refusée)"""
    return k in (SECRET, EXPLOIT) or (k in REFUSED and status >= 400)


def served(status: int, method: str) -> bool:
    """Le serveur a-t-il envoyé un contenu ? Ni redirection, ni 304, ni refus, ni réponse à un ``HEAD`` (en-têtes seuls)."""
    return status in LEAK_CODES and method != "HEAD"


def excerpt(path: str, limit: int) -> str | None:
    """Chemin plus long que ``limit`` : si le couper changeait son classement, son début et ce qui le classe, sinon ``None``."""
    want = sort(path)
    if want == (0, 0) or sort(path[:limit] + "…") == want:
        return None
    plain = _plain(path)
    for regex in (*(regex for _, regex, _ in _RULES), _LEAK):
        match = regex.search(plain)
        for out in _cuts(path, plain, *match.span(), limit) if match else ():
            if sort(out) == want:
                return out
    return None


def _cuts(path: str, plain: str, first: int, last: int, limit: int):
    """Extraits possibles autour du motif trouvé dans ``plain`` entre ``first`` et ``last``, le plus lisible d'abord."""
    name = plain.rfind("/", 0, first + 1)  # depuis le début du nom de fichier, s'il est court
    first, last = (_origin(path, i) for i in (name if 0 <= first - name <= limit // 3 else first, last))
    room = limit * 2 // 3
    if last - first <= room:
        tail = path[first:first + room] + ("…" if first + room < len(path) else "")
        yield path[:max(1, limit - len(tail) - 1)] + "…" + tail
        return
    # nom de fichier lui-même très long : son début et sa fin, puis aussi le mot qui en fait une clé, s'il est au milieu
    half = room // 2
    end = "…" + path[last - half:last]
    head = limit - room - 2
    yield path[:limit - half - 1] + end if first <= head else path[:head] + "…" + path[first:first + half] + end
    for word in filter(None, (regex.search(path, first, last) for regex in _WORDS)):
        yield path[:limit - half - 9] + "…" + word.group() + end


def _origin(path: str, index: int) -> int:
    """Position dans ``path`` du caractère ``index`` de ``_plain(path)`` : chaque ``%2f`` qui précède en occupe deux de plus."""
    for shift, m in enumerate(_SLASH.finditer(path)):
        if m.start() - 2 * shift >= index:
            return index + 2 * shift
    return index + 2 * len(_SLASH.findall(path))


def rules_for(paths) -> list[str]:
    """Motifs de blocage des chemins vus : constantes de ce fichier uniquement, jamais une valeur issue des logs."""
    out: list[str] = []
    for path in paths:
        path = _plain(path) if level(path) == SURE else path  # %2f ambigu : bloquer /.env fermerait aussi l'API qui y met un nom
        rule = next((rule for _, regex, rule in _RULES if regex.search(path)), None)
        if rule and rule not in out:
            out.append(rule)
    return out
