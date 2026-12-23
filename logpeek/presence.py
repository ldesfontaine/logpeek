"""Y a-t-il encore un onglet ouvert ? Arrête un serveur local quand le dernier se ferme.

Chaque page garde une WebSocket ouverte et muette. Un onglet fermé, ou un navigateur tué, ferme sa connexion : le noyau
le dit aussitôt. Ni battement ni minuterie, donc rien à ralentir dans un onglet en arrière-plan.

Pas un flux HTTP : un navigateur en ouvre six au plus par serveur, et le sixième onglet bloquerait toute nouvelle requête.

Module autonome (bibliothèque standard seulement), à poser sur un ``ThreadingHTTPServer`` :

- ``presence = Presence()`` sur le serveur, ``presence.tick()`` dans ``service_actions`` ; ``serve_forever`` lève ``Deserted`` ;
- la route ``PATH`` vérifie ``Host``, origine et session comme les autres, puis appelle ``hold(handler, presence)`` ;
- la page contient ``SCRIPT``, et sa CSP ``connect-src ws://<hôte:port>`` ;
- ``presence.touch()`` à chaque page servie, ``with presence.working():`` autour d'un travail long.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import re
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler

PATH = "/live"
GRACE = 10.0    # secondes sans onglet avant l'arrêt : le temps de recharger, ou de se reconnecter après une veille
MAX_TABS = 32
_STEP = 1.0     # une veille de trois heures ne compte que pour une seconde
_KEY = re.compile(r"[A-Za-z0-9+/]{22}==")

# Coupée (veille, réseau), la connexion est refaite tout de suite, puis chaque seconde. Serveur arrêté : la page renonce.
SCRIPT = """(function(){var tries=0;(function open(){var tab=new WebSocket("ws://"+location.host+"%s");
tab.onopen=function(){tries=0};tab.onclose=function(){if(tries++<20)setTimeout(open,tries>1?1000:0)}})()})();""" % PATH


class Deserted(Exception):
    """Le dernier onglet est fermé depuis ``GRACE`` secondes."""


class Presence:
    """Compte les onglets. Sans aucune connexion depuis le départ (JavaScript coupé, page jamais ouverte), ne lève jamais."""

    def __init__(self, grace: float = GRACE):
        self.grace = self._left = grace
        self._lock = threading.Lock()
        self._last = time.monotonic()
        self._tabs = self._jobs = 0
        self._watching = False
        self._blind = False  # un onglet n'a pas pu être compté : dans le doute, ne plus s'arrêter seul

    def tick(self) -> None:
        """À appeler souvent, depuis la boucle du serveur."""
        with self._lock:
            now = time.monotonic()
            step, self._last = min(now - self._last, _STEP), now
            if not self._watching or self._blind or self._tabs or self._jobs:
                self._left = self.grace
                return
            self._left -= step
            if self._left > 0:
                return
        raise Deserted

    def touch(self) -> None:
        """Une page vient d'être demandée : lui laisser le temps de se connecter."""
        with self._lock:
            self._left = self.grace

    @contextlib.contextmanager
    def working(self) -> Iterator[None]:
        with self._lock:
            self._jobs += 1
        try:
            yield
        finally:
            with self._lock:
                self._jobs -= 1
                self._left = self.grace

    def join(self) -> bool:
        with self._lock:
            if self._tabs >= MAX_TABS:
                self._blind = True
                return False
            self._tabs += 1
            self._watching = True
            return True

    def leave(self) -> None:
        with self._lock:
            self._tabs -= 1
            self._left = self.grace


def hold(handler: BaseHTTPRequestHandler, presence: Presence) -> int:
    """Ouvre la WebSocket et attend sa fin ; rend 0, ou le code HTTP du refus, que l'appelant envoie.

    La page n'a rien à dire : tout ce qui arrive (fin, demande de fermeture, données) clôt la connexion.
    """
    key = handler.headers.get("Sec-WebSocket-Key") or ""
    if (handler.headers.get("Upgrade") or "").lower() != "websocket" or handler.headers.get("Sec-WebSocket-Version") != "13" \
            or not _KEY.fullmatch(key):
        return 400
    if not presence.join():
        return 503
    handler.close_connection = True
    try:
        accept = base64.b64encode(hashlib.sha1(f"{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11".encode(), usedforsecurity=False).digest()).decode()
        handler.wfile.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n\r\n".encode())
        handler.rfile.read(1)
    except OSError:
        pass
    finally:
        presence.leave()
    return 0
