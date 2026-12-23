"""Essai d'une version avant sa mise en service (``logpeek update --self-test``).

Elle lit un petit log fictif par les mêmes chemins qu'en usage réel : terminal, JSON, ``.gz``, ``--check``, démo,
accueil, page locale avec ses filtres et les données qu'elle reçoit. Le résultat est jugé sur son sens (erreurs 5xx,
verdict, code de sortie), pas sur ses textes ni sa mise en page. Aucun navigateur n'est lancé, même si ``--no-open``
était ignoré : une erreur *dans* le JavaScript d'une page passe cet essai, qui vérifie seulement que le script est là et
que la CSP l'autorise.

Tout reste sur 127.0.0.1 et dans le dossier d'essai. Les réglages de ``problem`` durent autant que le processus : ce
module ne sert qu'à l'essai.
"""

from __future__ import annotations

import base64
import gzip
import html
import http.client
import io
import json
import os
import re
import socket
import sys
import tempfile
import threading
import time
import webbrowser
from contextlib import redirect_stderr, redirect_stdout

from . import cli, facets
from .presence import SCRIPT

# Large : une machine lente ou très chargée n'est pas une version cassée. L'essai entier est borné par ``layout``.
PATIENCE = 30.0
IP, PATH = "203.0.113.66", "/essai-logpeek"  # adresse de documentation : rien de réel
LINES, ERRORS, CRITICAL = 40, 10, 2  # 30 minutes calmes puis 10 erreurs 502 d'un coup : verdict critique, code 2


def _log(folder: str) -> str:
    path = os.path.join(folder, "access.log")
    with open(path, "w", encoding="ascii") as fh:
        for i in range(LINES):
            calm = i < LINES - ERRORS
            fh.write(f'{IP} - - [19/Dec/2026:14:{i if calm else LINES - ERRORS:02d}:00 +0100] "GET {PATH} HTTP/1.1" '
                     f'{200 if calm else 502} 512 "-" "Essai/1.0"\n')
    return path


def _launch(*args: str) -> tuple[int, str]:
    """``logpeek …``, comme au terminal ; rend le code et ce qu'il écrit."""
    screen = io.StringIO()
    with redirect_stdout(screen), redirect_stderr(io.StringIO()):
        try:
            code = cli.main(list(args))
        except SystemExit as end:
            code = end.code
    return code, screen.getvalue()


def _reading(source: str) -> str:
    """Vide si ``source`` est lue comme attendu en JSON : lignes, erreurs 5xx, verdict, code et format reconnu."""
    code, raw = _launch(source, "--all", "--json")
    try:
        report = json.loads(raw)
        seen = (report["totals"]["requests"], report["totals"]["classes"]["5xx"], report["verdict"]["level"], code,
                bool(report["reading"]["approx"]))
    except (ValueError, KeyError, TypeError):
        return "JSON illisible"
    return "" if seen == (LINES, ERRORS, "crit", CRITICAL, False) else f"lecture fausse {seen}"


def _ask(port: int, path: str, **headers: str) -> tuple[http.client.HTTPResponse, str]:
    link = http.client.HTTPConnection("127.0.0.1", port, timeout=PATIENCE)
    try:
        link.request("GET", path, headers=headers)
        answer = link.getresponse()
        return answer, answer.read().decode()
    finally:
        link.close()


def _visit(server, seen: dict) -> None:
    """Ce qu'un navigateur demanderait : la page, puis ses filtres et son export."""
    answer, page = _ask(server.port, "/")
    seen["/"] = answer.status, page, answer.getheader("Content-Security-Policy")
    cookie = (answer.getheader("Set-Cookie") or "").split(";")[0]
    if server.report is None:
        return
    if server.store is not None:
        end = time.monotonic() + PATIENCE  # la base se construit en arrière-plan : 503 en attendant
        while True:
            answer, data = _ask(server.port, "/api/query", Cookie=cookie, **{"X-Logpeek": "1"})
            if answer.status != 503 or json.loads(data).get("failed") or time.monotonic() > end:
                break
            time.sleep(0.05)
        seen["filtres"] = answer.status, data, None
    answer, export = _ask(server.port, "/export", Cookie=cookie)
    seen["/export"] = answer.status, export, answer.getheader("Content-Security-Policy")


def _served(*args: str) -> dict[str, tuple[int, str, str | None]]:
    """``logpeek …`` pour de vrai, jusqu'à sa boucle d'attente : un fil fait les requêtes puis l'arrête."""
    seen: dict[str, tuple[int, str, str | None]] = {}
    real = cli.ReportServer.serve_forever
    failures: list[BaseException] = []

    def serve_forever(server, poll_interval: float = 0.05) -> None:
        def visitor() -> None:
            try:
                _visit(server, seen)
            except BaseException as exc:  # relevée dans le fil principal
                failures.append(exc)
            finally:
                server.shutdown()

        thread = threading.Thread(target=visitor, daemon=True)
        thread.start()
        real(server, poll_interval)
        thread.join()

    cli.ReportServer.serve_forever = serve_forever
    try:
        _launch(*args, "--no-open")
    finally:
        cli.ReportServer.serve_forever = real
    if failures:
        raise failures[0]
    return seen


def _script_runs(body: str, header: str | None) -> bool:
    """Un script non vide, autre que celui de ``presence``, que chaque CSP (en-tête et ``<meta>``) laisse s'exécuter."""
    metas = re.findall(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)"', body)
    policies = [html.unescape(meta) for meta in metas] + ([header] if header else [])
    scripts = [attrs for attrs, code in re.findall(r"<script\b([^>]*)>(.*?)</script>", body, re.S) if code.strip() and code != SCRIPT]
    for policy in policies:
        nonces = re.findall(r"script-src[^;]*'nonce-([^']+)'", policy)
        if not any(f'nonce="{nonce}"' in attrs for nonce in nonces for attrs in scripts):
            return False
    return bool(policies)


def _whole_fonts(body: str) -> bool:
    """Chaque police intégrée est un WOFF2 complet : signature, et la taille que son en-tête annonce."""
    fonts = re.findall(r"font/woff2;base64,([A-Za-z0-9+/=]*)", body)
    for text in fonts:
        data = base64.b64decode(text)
        if data[:4] != b"wOF2" or int.from_bytes(data[8:12], "big") != len(data):
            return False
    return bool(fonts)


def _has_series(body: str) -> bool:
    """Les données de la page se relisent et portent des séries : sans elles, ni filtre ni courbe."""
    found = re.search(r'<script type="application/json" id="lp-data">(.*?)</script>', body, re.S)
    try:
        return bool(found and json.loads(found[1])["series"])
    except (ValueError, KeyError, TypeError):
        return False


def _page_problems(where: str, shown: tuple[int, str, str | None] | None, *, data: str = "") -> list[str]:
    status, body, header = shown or (0, "", None)
    if status != 200 or data not in body:
        return [where]
    return ([] if not data or _has_series(body) else [f"données ({where})"]) + \
        ([] if _script_runs(body, header) else [f"script ({where})"]) + \
        ([] if _whole_fonts(body) else [f"polices ({where})"])


def _commands(folder: str, log: str) -> list[str]:
    """Les autres commandes : ``.gz``, ``--check``, démo et désinstallation d'un dossier vide (rien à effacer)."""
    failed = []
    with open(log, "rb") as source, gzip.open(log + ".gz", "wb") as packed:
        packed.write(source.read())
    if _reading(log + ".gz"):
        failed.append("fichier .gz")
    code, text = _launch(log, "--check")
    if code != 0 or str(LINES) not in text:
        failed.append("--check")
    code, raw = _launch("--demo", "--json")
    try:
        demo = json.loads(raw)["totals"]["requests"]
    except (ValueError, KeyError, TypeError):
        demo = 0
    if code != CRITICAL or not demo:
        failed.append("--demo")
    saved, stdin = os.environ.get("LOGPEEK_PREFIX"), sys.stdin
    os.environ["LOGPEEK_PREFIX"] = os.path.join(folder, "vide")
    sys.stdin = io.StringIO()  # sans -y ni réponse : rien ne peut être effacé, même par une version fautive
    try:
        if _launch("uninstall")[0] != 0:
            failed.append("uninstall")
    finally:
        sys.stdin = stdin
        if saved is None:
            del os.environ["LOGPEEK_PREFIX"]
        else:
            os.environ["LOGPEEK_PREFIX"] = saved
    return failed


def problem(folder: str) -> str:
    """Ce que cette version ne sait pas faire de ce log ; vide si tout y est. ``folder`` reçoit tous les fichiers."""
    os.environ.update(XDG_CACHE_HOME=folder, no_proxy="*", NO_PROXY="*")
    tempfile.tempdir = folder  # la démo et les envois écrivent dans le dossier temporaire
    facets._forbidden_root = lambda _path: False  # installation sous /tmp : la base d'essai reste minuscule
    socket.getfqdn = lambda name="": name  # http.server ne doit pas interroger le DNS
    webbrowser.open = webbrowser.open_new = webbrowser.open_new_tab = lambda *_args, **_kwargs: False  # même sans --no-open
    cli.DEFAULT_PORT = 0  # ne pas prendre le port d'un logpeek ouvert
    log, exported = _log(folder), os.path.join(folder, "rapport.html")

    code, text = _launch(log, "--all", "--cli", "--export", exported)
    failed = [] if code == CRITICAL and IP in text and PATH in text else ["terminal"]
    wrong = _reading(log)
    if wrong:
        failed.append(wrong)

    shown = _served(log)  # sans --all : la fenêtre par défaut, comme « logpeek FICHIER »
    with open(exported, encoding="utf-8") as fh:
        shown["fichier exporté"] = 200, fh.read(), None
    failed += _page_problems("accueil", _served().get("/"))
    for where, name in (("/", "page"), ("/export", "export de la page"), ("fichier exporté", "fichier exporté")):
        failed += _page_problems(name, shown.get(where), data=IP)
    status, data, _header = shown.get("filtres", (0, "", None))
    if status != 200 or IP not in data:
        failed.append("filtres")
    return ", ".join(failed + _commands(folder, log))
