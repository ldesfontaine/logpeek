"""Briques communes de lecture : dates, requêtes, URI, durées, regex personnalisée (``--format``).

Les formats eux-mêmes vivent dans ``logpeek/formats/`` : un fichier par format, et la détection dans son ``__init__``.

Un enregistrement est un tuple ``(ts, node, vhost, ip, method, path, status, ua, var)`` :
``ts`` en secondes epoch UTC, chaînes déjà nettoyées des caractères de contrôle
(aucune séquence ANSI ni caractère bidi ne ressort dans le terminal ou la page).

``path`` est l'URI **normalisée** au parsing (décision D7) : paramètres de tracking retirés (``fbclid``,
``utm_*``…), clés de query conservées et triées, valeurs masquées en ``*``, segments variables remplacés par
``{n}``, ``{uuid}`` et ``{hex}``. La valeur brute n'est jamais conservée : ``var`` n'en garde qu'une empreinte
CRC32 (0 si l'URI était déjà sous forme normale), pour compter les variantes d'un motif. Seule exception : un
``../`` dans une valeur (traversée de répertoire) est signalé par ``clé=../*``, sans le chemin visé.

Latence (facultative) : si la ligne porte ``request_time`` / ``upstream_response_time``, le tuple a deux champs de plus,
``rt`` et ``ut``, en millisecondes entières (``None`` si absent). Les formats standards restent à 9 champs.

Taille de réponse : gardée (12e champ, ``SIZE``, en octets) seulement pour un fichier au nom ambigu servi, où elle sert
d'indice (``sized``) ; partout ailleurs elle est oubliée, et l'enregistrement ne grossit pas. Ce champ vaut ``None`` si
le format ne lit pas la taille (``unsized``).

Un champ non lu reste vide, jamais deviné : ``NO_VALUE`` pour un texte (site, IP, UA), ``NO_STATUS`` pour un code
HTTP écrit ``-`` (requête sans réponse : ni succès, ni erreur).
"""

from __future__ import annotations

import calendar
import ipaddress
import re
import sys
import zlib
from functools import lru_cache

from . import probes
from .probes import MAYBE, TRAVERSAL, sort as _sort
from .thresholds import KEY_MAX_BYTES

TS, NODE, VHOST, IP, METHOD, PATH, STATUS, UA, VAR, RT, UT, SIZE = range(12)
NO_VALUE = NO_VHOST = "—"
NO_STATUS = 0
MAX_FIELD = 300
MAX_PATH = 160
MAX_QUERY_KEYS = 12
TRACKING = frozenset(("fbclid", "gclid", "gbraid", "wbraid", "msclkid", "mc_cid", "mc_eid", "_ga", "igshid",
                      "yclid", "srsltid", "dclid", "twclid", "ttclid", "li_fat_id", "_gl"))
_DIGIT = re.compile(r"\d")
_KEY = re.compile(r"[^A-Za-z0-9_.\[\]%-]")

_ISO = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,]\d+)?(Z|[+-]\d\d:?\d\d)?$")
_MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug",
                                       "Sep", "Oct", "Nov", "Dec"), 1)}
_CLF_CACHE: dict[str, tuple[int, int]] = {}


class FormatError(ValueError):
    """Format personnalisé invalide."""


def clean(value: str, limit: int = MAX_FIELD) -> str:
    """Tronque et remplace les caractères non imprimables (ANSI, bidi, retours ligne)."""
    if len(value) > limit:
        value = value[:limit] + "…"
    if not value.isprintable():
        value = "".join(ch if ch.isprintable() else "\ufffd" for ch in value)
    return value


def parse_clf_time(value: str) -> tuple[int, int]:
    """``19/Dec/2026:14:02:11 +0100`` → (epoch UTC, décalage en secondes). Lève ValueError."""
    key = value[:17] + value[20:]
    base = _CLF_CACHE.get(key)
    if base is None:
        if len(value) != 26 or value[2] != "/" or value[6] != "/" or value[20] != " ":
            raise ValueError("date CLF invalide")
        tz = value[21:]
        if tz[0] not in "+-":
            raise ValueError("fuseau invalide")
        offset = (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60) * (-1 if tz[0] == "-" else 1)
        month = _MONTHS.get(value[3:6])
        if month is None:
            raise ValueError("mois invalide")
        local = calendar.timegm((int(value[7:11]), month, int(value[0:2]), int(value[12:14]), int(value[15:17]), 0))
        base = (local - offset, offset)
        if len(_CLF_CACHE) > 200_000:
            _CLF_CACHE.clear()
        _CLF_CACHE[key] = base
    return base[0] + int(value[18:20]), base[1]


def parse_iso_time(value: str) -> tuple[int, int]:
    match = _ISO.match(value.strip())
    if not match:
        raise ValueError("date ISO invalide")
    year, month, day, hour, minute, second, tz = match.groups()
    offset = 0
    if tz and tz != "Z":
        digits = tz[1:].replace(":", "")
        offset = (int(digits[:2]) * 3600 + int(digits[2:4]) * 60) * (-1 if tz[0] == "-" else 1)
    local = calendar.timegm((int(year), int(month), int(day), int(hour), int(minute), int(second)))
    return local - offset, offset


def parse_any_time(value: object) -> tuple[int, int]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        if number > 1e14:  # nanosecondes / microsecondes / millisecondes
            number /= 1e9 if number > 1e17 else 1e6 if number > 1e15 else 1e3
        elif number > 1e11:
            number /= 1e3
        return int(number), 0
    text = str(value).strip()
    if text.startswith("["):
        text = text[1:-1]
    if len(text) == 26 and text[2] == "/":
        return parse_clf_time(text)
    if re.fullmatch(r"\d+(\.\d+)?", text):
        return parse_any_time(float(text))
    return parse_iso_time(text)


def split_request(request: str) -> tuple[str, str, int]:
    """``GET /a?b=1 HTTP/1.1`` → (``GET``, ``/a?b=*``, empreinte) ; requête illisible → (``-``, extrait, 0)."""
    parts = request.split(" ")
    if len(parts) >= 2 and parts[0].isalpha() and parts[0].isupper() and len(parts[0]) <= 10:
        return (parts[0], *normalize_uri(parts[1]))
    return "-", clean(request, 60) or "-", 0


_SEGMENT = re.compile(r"(?<=/)(?:(\d+)|([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
                      r"|([0-9a-fA-F]{16,}))(?=/|$)")


# caractères que la RFC 3986 dit équivalents, encodés ou non : lettres, chiffres, « - . _ ~ ». Jamais juste après un « % »
# ou un « %2 » isolé : décoder /%2%66 écrirait un %2f que personne n'a demandé, et qu'aucun serveur ne lit
_PLAIN = re.compile(r"(?<!%)(?<!%[0-9a-f])%(?:2[de]|3\d|[46][1-9a-f]|[57][0-9a]|5f|7e)", re.I)


def _segment(match) -> str:
    return "{n}" if match.group(1) else "{uuid}" if match.group(2) else "{hex}"


def normalize_uri(uri: str) -> tuple[str, int]:
    """URI brute → (motif normalisé, empreinte CRC32 de la brute ou 0 si déjà normale).

    ``/shop/?filter_color=red&orderby=price&fbclid=x`` → ``/shop/?filter_color=*&orderby=*`` ;
    ``/order/123/item/550e8400-e29b-41d4-a716-446655440000`` → ``/order/{n}/item/{uuid}`` ; ``/%2eenv`` → ``/.env``.
    """
    base, sep, query = uri.partition("?")
    if "#" in base:
        base = base.partition("#")[0]
    if "%" in base:  # une seule passe, comme le serveur : /%2eenv demande /.env, mais /%252eenv un fichier « %2eenv »
        base = _PLAIN.sub(lambda m: chr(int(m.group()[1:], 16)), base)
    if _DIGIT.search(base):
        base = _SEGMENT.sub(_segment, base)
    out = clean(base, MAX_PATH)
    if len(base) > MAX_PATH:  # couper ne doit pas cacher un /.env au bout d'un long chemin
        out = clean(probes.excerpt(base, MAX_PATH) or out, MAX_PATH + 2)
    if sep:
        keys = set()
        climbs = TRAVERSAL.search(query) is not None
        for pair in query.partition("#")[0].split("&"):
            key = pair.partition("=")[0].strip()
            if not key:
                continue
            low = key.lower()
            if low in TRACKING or low.startswith("utm_"):
                continue
            keys.add(_KEY.sub("_", key[:40]) + ("=../*" if climbs and TRAVERSAL.search(pair) else "=*"))
        if keys:
            ordered = sorted(keys)
            out += "?" + "&".join(ordered[:MAX_QUERY_KEYS]) + ("&…" if len(ordered) > MAX_QUERY_KEYS else "")
    if out == uri:
        return out, 0
    return out, zlib.crc32(uri.encode("utf-8", "surrogatepass"))


def normalize_path(path: str) -> str:
    """Motif normalisé seul (voir ``normalize_uri``)."""
    return normalize_uri(path)[0]


@lru_cache(maxsize=16384)
def valid_ip(value: str) -> str:
    """IPv4 ou IPv6 sous sa forme courte ; ``NO_VALUE`` si ce n'en est pas une."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return NO_VALUE


def vhost_from_filename(name: str) -> str | None:
    """``boutique.exemple.fr.access.log.2.gz`` → ``boutique.exemple.fr`` (sinon None)."""
    base = name.rsplit("/", 1)[-1]
    base = re.sub(r"(\.gz|\.\d+|[-_.]\d{8,10})+$", "", base)
    match = re.match(r"^(.+?)[._-]access(?:[._-]log)?$", base) or re.match(r"^access[._-](.+?)\.log$", base)
    if match and "." in match.group(1) and re.fullmatch(r"[A-Za-z0-9.-]+", match.group(1)):
        return match.group(1).lower()
    return None


# --------------------------------------------------------------------------- latence (facultative)

_RT = re.compile(r"\b(?:rt|request_time)[=:]\s?\"?(\d{1,5}(?:\.\d+)?)")
_UT = re.compile(r"\b(?:urt|upstream_response_time)[=:]\s?\"?(\d[\d., :-]*)")
_BARE = re.compile(r"(?<![^\s\"])\d{1,5}\.\d{3}(?![^\s\",])")  # Nginx écrit toujours 3 décimales ; $msec (10 chiffres) exclu
_TRAEFIK_MS = re.compile(r" (\d{1,8})ms$")


def to_ms(value: object, scale: float = 1000.0) -> int | None:
    """Durée → millisecondes ; ``0.004, 0.120`` ou ``0.004 : 0.120`` (plusieurs upstreams) → somme."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        total = float(value)
    else:
        parts = [p for p in re.split(r"[\s,:]+", str(value).strip()) if p and p != "-"]
        try:
            total = sum(float(p) for p in parts) if parts else -1.0
        except ValueError:
            return None
    ms = total * scale
    return int(ms + 0.5) if 0 <= ms < 1e8 else None  # au-delà d'un jour (ou NaN) : ce n'est pas une durée


def timed(record: tuple, rt: int | None, ut: int | None) -> tuple:
    """Ajoute la latence si elle est loggée ; upstream seul : il vaut aussi pour la requête."""
    return record if rt is None and ut is None else (*record, ut if rt is None else rt, ut)


def _sizable(record: tuple) -> bool:
    """Fichier au nom ambigu dont le contenu a été envoyé : le seul cas où la taille de la réponse sert."""
    return _sort(record[PATH])[1] == MAYBE and probes.served(record[STATUS], record[METHOD])


def _with_size(record: tuple, size: int | None) -> tuple:
    return (*record, size) if len(record) > RT else (*record, None, None, size)


def sized(record: tuple, size: object) -> tuple:
    """Ajoute la taille de la réponse à un fichier au nom ambigu servi (``fr.key``), si le format la porte. Un 206 n'envoie qu'un
    morceau : trop gros pour une clé, il le prouve ; petit, il ne dit rien du fichier, et la taille reste inconnue."""
    if not _sizable(record):
        return record
    if isinstance(size, str) and size.isascii() and size.isdigit():
        size = int(size[:16])
    if type(size) is not int or not 0 <= size < 10 ** 15 or (record[STATUS] == 206 and size <= KEY_MAX_BYTES):
        return record
    return _with_size(record, size)


def unsized(parse):
    """Parseur d'un format qui ne lit pas la taille (repérage par la forme, ``--format`` sans groupe ``size``) : un fichier au
    nom ambigu servi le note, pour ne pas écrire qu'elle manque dans le log."""
    def read(line: str, node: str, vhost: str = NO_VHOST):
        parsed = parse(line, node, vhost)
        if parsed is None or not _sizable(parsed[0]):
            return parsed
        return _with_size(parsed[0], None), parsed[1]

    return read


def tail_times(tail: str) -> tuple[int | None, int | None]:
    """Champs ajoutés après l'User-Agent : ``rt=0.120 urt="0.110"``, ``0.120 0.110`` ou Traefik ``… 12ms``."""
    rt, ut = _RT.findall(tail), _UT.findall(tail)
    if rt or ut:  # dernière occurrence : un en-tête client loggé avant (X-Forwarded-For) ne peut pas la remplacer
        return to_ms(rt[-1] if rt else None), to_ms(ut[-1] if ut else None)
    bare = _BARE.findall(tail)
    if bare:  # deux valeurs : la requête dure au moins autant que l'upstream ; trois et plus : ordre inconnu
        times = [to_ms(x) for x in bare]
        return (max(times), min(times)) if len(times) == 2 else (times[0], None)
    traefik = _TRAEFIK_MS.search(tail)
    return (int(traefik.group(1)) if traefik else None), None


# --------------------------------------------------------------------------- regex personnalisée (--format)

def compile_custom(pattern: str):
    """Regex à groupes nommés : ``ip``, ``time``, ``status`` et ``request`` (ou ``method`` + ``path``).

    Optionnels : ``vhost``, ``ua``, ``size`` (octets), ``rt`` et ``urt`` (latence totale et upstream, en secondes). Retourne une fonction de parsing de ligne.
    """
    try:
        regex = re.compile(pattern)
    except re.error as exc:
        raise FormatError(f"regex invalide : {exc}") from None
    names = set(regex.groupindex)
    missing = {"ip", "time", "status"} - names
    if missing or not ({"request"} <= names or {"method", "path"} <= names):
        raise FormatError("groupes requis : ip, time, status et request (ou method + path)")

    def parse_custom(line: str, node: str, vhost: str = NO_VHOST):
        match = regex.search(line)
        if not match:
            return None
        fields = match.groupdict()
        try:
            ts, tz = parse_any_time(fields["time"])
            code = int(fields["status"])
        except (TypeError, ValueError):
            return None
        if fields.get("request") is not None:
            method, path, var = split_request(fields["request"])
        else:
            method = clean(fields.get("method") or "-", 10)
            path, var = normalize_uri(fields.get("path") or "-")
        host = fields.get("vhost")
        record = (ts, node, clean(host.lower(), 120) if host else vhost, clean(fields["ip"], 64), method, path,
                  code, clean(fields.get("ua") or "-"), var)
        return sized(timed(record, to_ms(fields.get("rt")), to_ms(fields.get("urt"))), fields.get("size")), tz

    parse_custom.sizes = "size" in names
    return parse_custom


def intern_record(record: tuple) -> tuple:
    """Partage les chaînes répétées (IP, vhost, UA, URL) pour limiter la mémoire."""
    ts, node, vhost, ip, method, path, status, ua, *rest = record
    return (ts, node, sys.intern(vhost), sys.intern(ip), sys.intern(method), sys.intern(path), status,
            sys.intern(ua), *rest)
