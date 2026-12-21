"""Détection automatique du format et parsing rapide des access logs.

Formats reconnus :
- ``combined`` (Nginx/Apache, ``common`` accepté aussi) ;
- ``vhost_combined`` (vhost[:port] en 1er champ : Apache ``%v:%p``, Nginx ``$host``) ;
- ``json`` (Nginx ``escape=json``, Traefik, Caddy) ;
- regex personnalisée (``--format``) à groupes nommés.

Un enregistrement est un tuple ``(ts, node, vhost, ip, method, path, status, ua)`` :
``ts`` en secondes epoch UTC, chaînes déjà nettoyées des caractères de contrôle
(aucune séquence ANSI ni caractère bidi ne ressort dans le terminal ou la page).
"""

from __future__ import annotations

import calendar
import json
import re
import sys

FORMATS = ("vhost_combined", "combined", "json")
TS, NODE, VHOST, IP, METHOD, PATH, STATUS, UA = range(8)
NO_VHOST = "—"
MAX_FIELD = 300
MAX_PATH = 160

_Q = r'"((?:[^"\\]|\\.)*)"'
_CORE = r"(\S+) \S+ (\S+) \[([^\]]+)\] " + _Q + r" (\d{3}) (\S+)(?: " + _Q + " " + _Q + ")?"
RE_COMBINED = re.compile("^" + _CORE)
RE_VHOST = re.compile(r"^(\S+?)(?::\d{1,5})? " + _CORE)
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


def split_request(request: str) -> tuple[str, str]:
    """``GET /a?b=1 HTTP/1.1`` → (``GET``, ``/a?…``) ; requête illisible → (``-``, extrait)."""
    parts = request.split(" ")
    if len(parts) >= 2 and parts[0].isalpha() and parts[0].isupper() and len(parts[0]) <= 10:
        return parts[0], normalize_path(parts[1])
    return "-", clean(request, 60) or "-"


def normalize_path(path: str) -> str:
    base, sep, _ = path.partition("?")
    return clean(base, MAX_PATH) + ("?…" if sep else "")


def vhost_from_filename(name: str) -> str | None:
    """``boutique.exemple.fr.access.log.2.gz`` → ``boutique.exemple.fr`` (sinon None)."""
    base = name.rsplit("/", 1)[-1]
    base = re.sub(r"(\.gz|\.\d+|[-_.]\d{8,10})+$", "", base)
    match = re.match(r"^(.+?)[._-]access(?:[._-]log)?$", base) or re.match(r"^access[._-](.+?)\.log$", base)
    if match and "." in match.group(1) and re.fullmatch(r"[A-Za-z0-9.-]+", match.group(1)):
        return match.group(1).lower()
    return None


# --------------------------------------------------------------------------- parseurs de ligne

def _from_clf(groups, offset_g: int, node: str, vhost: str):
    ip, _user, when, request, status, _size, _ref, ua = groups[offset_g:offset_g + 8]
    ts, tz = parse_clf_time(when)
    method, path = split_request(request)
    return (ts, node, vhost, clean(ip, 64), method, path, int(status), clean(ua or "-")), tz


def parse_combined(line: str, node: str, vhost: str = NO_VHOST):
    match = RE_COMBINED.match(line)
    if not match:
        return None
    return _from_clf(match.groups(), 0, node, vhost)


def parse_vhost_combined(line: str, node: str, vhost: str = NO_VHOST):
    match = RE_VHOST.match(line)
    if not match:
        return None
    groups = match.groups()
    return _from_clf(groups, 1, node, clean(groups[0].lower(), 120))


def _jget(data: dict, *keys: str):
    for key in keys:
        value = data.get(key)
        if value not in (None, "", "-"):
            return value
    return None


def parse_json(line: str, node: str, vhost: str = NO_VHOST):
    if not line.startswith("{"):
        return None
    try:
        data = json.loads(line)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    req = data.get("request") if isinstance(data.get("request"), dict) else {}  # Caddy
    headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
    ip = _jget(req, "client_ip", "remote_ip") or _jget(
        data, "remote_addr", "client_ip", "ClientHost", "ClientAddr", "remote_ip", "ip", "clientip")
    when = _jget(data, "time_iso8601", "time_local", "StartUTC", "StartLocal", "@timestamp", "timestamp",
                 "time", "ts", "msec")
    status = _jget(data, "status", "DownstreamStatus", "OriginStatus", "response_status")
    if ip is None or when is None or status is None:
        return None
    method = _jget(req, "method") or _jget(data, "request_method", "RequestMethod", "method")
    path = _jget(req, "uri") or _jget(data, "request_uri", "RequestPath", "uri", "path")
    request = data.get("request")
    if (method is None or path is None) and isinstance(request, str):
        method, path = split_request(request)
    else:
        method = clean(str(method or "-"), 10)
        path = normalize_path(str(path or "-"))
    ua = _jget(data, "http_user_agent", "request_User-Agent", "user_agent", "useragent", "agent")
    if ua is None and headers:
        raw = headers.get("User-Agent") or headers.get("user-agent")
        ua = raw[0] if isinstance(raw, list) and raw else raw
    host = _jget(req, "host") or _jget(data, "host", "http_host", "server_name", "RequestHost", "vhost")
    try:
        ts, tz = parse_any_time(when)
        code = int(status)
    except (TypeError, ValueError):
        return None
    if not 100 <= code <= 999:
        return None
    if host:
        vhost = clean(str(host).lower().rsplit(":", 1)[0] if str(host).count(":") == 1 else str(host).lower(), 120)
    return (ts, node, vhost, clean(str(ip), 64), method, path, code, clean(str(ua or "-"))), tz


PARSERS = {"combined": parse_combined, "vhost_combined": parse_vhost_combined, "json": parse_json}


def compile_custom(pattern: str):
    """Regex à groupes nommés : ``ip``, ``time``, ``status`` et ``request`` (ou ``method`` + ``path``).

    Optionnels : ``vhost``, ``ua``. Retourne une fonction de parsing de ligne.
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
            method, path = split_request(fields["request"])
        else:
            method, path = clean(fields.get("method") or "-", 10), normalize_path(fields.get("path") or "-")
        host = fields.get("vhost")
        return (ts, node, clean(host.lower(), 120) if host else vhost, clean(fields["ip"], 64), method, path,
                code, clean(fields.get("ua") or "-")), tz

    return parse_custom


def detect(lines: list[str]) -> str | None:
    """Format majoritaire sur un échantillon (None si rien ne correspond)."""
    best, best_hits = None, 0
    sample = [line for line in lines if line.strip()][:64]
    for name in FORMATS:  # ordre = priorité en cas d'égalité
        parse = PARSERS[name]
        hits = 0
        for line in sample:
            try:
                if parse(line, "") is not None:
                    hits += 1
            except (ValueError, KeyError, IndexError):
                pass
        if hits > best_hits:
            best, best_hits = name, hits
    return best


def intern_record(record: tuple) -> tuple:
    """Partage les chaînes répétées (IP, vhost, UA, URL) pour limiter la mémoire."""
    ts, node, vhost, ip, method, path, status, ua = record
    return (ts, node, sys.intern(vhost), sys.intern(ip), sys.intern(method), sys.intern(path), status, sys.intern(ua))
