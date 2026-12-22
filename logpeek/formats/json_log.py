"""``json`` : une ligne, un objet (Nginx ``escape=json``, Traefik, Caddy)."""

from __future__ import annotations

import json

from ..parser import NO_VHOST, clean, normalize_uri, parse_any_time, sized, split_request, timed, to_ms
from .base import Format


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
        method, path, var = split_request(request)
    else:
        method = clean(str(method or "-"), 10)
        path, var = normalize_uri(str(path or "-"))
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
    if "Duration" in data:  # Traefik : nanosecondes
        rt, ut = to_ms(data["Duration"], 1e-6), to_ms(data.get("OriginDuration"), 1e-6)
    else:
        rt = to_ms(_jget(data, "request_time") if not req else data.get("duration"))  # Caddy : secondes
        ut = to_ms(_jget(data, "upstream_response_time"))
    record = (ts, node, vhost, clean(str(ip), 64), method, path, code, clean(str(ua or "-")), var)
    size = _jget(data, "body_bytes_sent", "bytes_sent", "DownstreamContentSize", "size")  # Nginx, Traefik, Caddy
    return sized(timed(record, rt, ut), size), tz


FORMAT = Format("json", "JSON", parse_json)
