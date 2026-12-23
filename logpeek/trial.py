"""Essai d'une version avant sa mise en service (``logpeek update --self-test``).

Elle lit un petit log fictif par le même chemin qu'en usage réel : terminal, JSON, export et page locale avec ses
filtres. Tout reste sur 127.0.0.1 et dans le dossier d'essai. Les réglages de ``problem`` durent autant que le
processus : ce module ne sert qu'à l'essai.
"""

from __future__ import annotations

import http.client
import io
import json
import os
import re
import socket
import threading
import time
from contextlib import redirect_stderr, redirect_stdout

from . import cli, facets

PATIENCE = 15.0  # une machine chargée n'est pas une version cassée ; l'essai entier est borné par ``layout``
IP, PATH = "203.0.113.66", "/essai-logpeek"  # adresse de documentation : rien de réel
LINES = 40


def _log(folder: str) -> str:
    path = os.path.join(folder, "access.log")
    with open(path, "w", encoding="ascii") as fh:
        for i in range(LINES):
            fh.write(f'{IP} - - [19/Dec/2026:14:{i % 60:02d}:00 +0100] "GET {PATH} HTTP/1.1" '
                     f'{502 if i % 4 == 0 else 200} 512 "-" "Essai/1.0"\n')
    return path


def _launch(*args: str) -> tuple[int, str]:
    """``logpeek …``, comme au terminal ; rend le code et ce qu'il écrit."""
    screen = io.StringIO()
    with redirect_stdout(screen), redirect_stderr(io.StringIO()):
        code = cli.main(list(args))
    return code, screen.getvalue()


def _ask(port: int, path: str, **headers: str) -> tuple[http.client.HTTPResponse, str]:
    link = http.client.HTTPConnection("127.0.0.1", port, timeout=PATIENCE)
    try:
        link.request("GET", path, headers=headers)
        answer = link.getresponse()
        return answer, answer.read().decode()
    finally:
        link.close()


def _local_page(log: str) -> dict[str, tuple[int, str]]:
    """``logpeek FICHIER`` pour de vrai ; la boucle d'attente est remplacée par quelques requêtes."""
    seen: dict[str, tuple[int, str]] = {}

    def visit(server, _args) -> None:
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        try:
            answer, page = _ask(server.port, "/")
            seen["page"] = answer.status, page
            cookie = (answer.getheader("Set-Cookie") or "").split(";")[0]
            if server.store is not None:
                end = time.monotonic() + PATIENCE  # la base se construit en arrière-plan : 503 en attendant
                while True:
                    answer, data = _ask(server.port, "/api/query", Cookie=cookie, **{"X-Logpeek": "1"})
                    if answer.status != 503 or json.loads(data).get("failed") or time.monotonic() > end:
                        break
                    time.sleep(0.02)
                seen["filtres"] = answer.status, data
            answer, export = _ask(server.port, "/export", Cookie=cookie)
            seen["export de la page"] = answer.status, export
        finally:
            server.shutdown()
            server.server_close()
            server.close_store()

    cli._serve, cli.DEFAULT_PORT = visit, 0  # 0 : ne pas prendre le port d'un logpeek ouvert
    _launch(log, "--all", "--no-open")
    return seen


def problem(folder: str) -> str:
    """Ce que cette version ne sait pas faire de ce log ; vide si tout y est. ``folder`` reçoit tous les fichiers."""
    os.environ.update(XDG_CACHE_HOME=folder, no_proxy="*", NO_PROXY="*")
    facets._forbidden_root = lambda _path: False  # installation sous /tmp : la base d'essai reste minuscule
    socket.getfqdn = lambda name="": name  # http.server ne doit pas interroger le DNS
    log, exported = _log(folder), os.path.join(folder, "rapport.html")

    _code, text = _launch(log, "--all", "--cli", "--export", exported)
    failed = [] if IP in text and PATH in text else ["terminal"]
    _code, raw = _launch(log, "--all", "--json")
    try:
        totals = json.loads(raw)["totals"]
    except (ValueError, KeyError, TypeError):
        totals = {}
    if totals.get("requests") != LINES:
        failed.append("JSON")

    shown = _local_page(log)
    with open(exported, encoding="utf-8") as fh:
        shown["fichier exporté"] = 200, fh.read()
    for where in ("page", "export de la page", "fichier exporté"):
        status, body = shown.get(where, (0, ""))
        fonts = re.findall(r"font/woff2;base64,(.{0,5})", body)
        if status != 200 or IP not in body:
            failed.append(where)
        elif not fonts or set(fonts) != {"d09GM"}:  # « wOF2 », signature du format
            failed.append(f"polices ({where})")
    status, data = shown.get("filtres", (0, ""))
    if status != 200 or IP not in data:
        failed.append("filtres")
    return ", ".join(failed)
