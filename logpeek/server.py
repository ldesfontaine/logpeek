"""UI web locale éphémère (127.0.0.1 uniquement).

Défenses :
- écoute sur 127.0.0.1 ; en-tête ``Host`` limité à ``127.0.0.1:<port>`` / ``localhost:<port>``
  (anti DNS-rebinding) ;
- ``POST /refresh`` : cookie de session HttpOnly SameSite=Strict + jeton CSRF lié à la session
  (HMAC-SHA256, comparaison à temps constant) + contrôle d'``Origin`` + corps borné ;
- CSP à nonce renouvelé à chaque page, ``frame-ancestors 'none'``, ``nosniff``, ``no-store`` ;
- ``/export`` sert la version expurgée (aucune donnée du poste) avec une CSP ``sandbox``.
- ``GET /api/query`` et ``/api/values`` (lecture seule, idempotents, décision D2) : ``Host`` contrôlé, cookie de
  session ``SameSite=Strict`` exigé, ``Sec-Fetch-Site`` ∈ {same-origin, none} et en-tête ``X-Logpeek: 1``
  obligatoire (impossible à poser depuis une page tierce sans préflight CORS, et aucun en-tête CORS n'est servi) ;
  query string ≤ 4 Ko (413), paramètres validés (400), base en construction (503 + progression).
- ``GET /api/complete`` (chemins locaux, seulement avec l'accueil) et ``GET /api/whois`` (RDAP, à la demande) :
  mêmes contrôles que ``/api/query``, un seul paramètre accepté ; voir ``complete.py`` et ``whois.py``.
- écran d'accueil (``logpeek`` sans argument) : ``POST /load`` (démo, chemin local, SSH) = mêmes défenses que
  ``/refresh`` ; ``POST /upload`` (fichier glissé-déposé) = cookie ``SameSite=Strict`` + jeton CSRF en en-tête +
  ``X-Logpeek: 1`` + ``Sec-Fetch-Site`` + ``Origin`` ; ``application/octet-stream`` seulement, nom en liste
  blanche (``.log``, ``.gz``, ``.txt``), 256 Mo au plus par envoi, écrit en 0600 dans un dossier privé supprimé
  à la sortie.
- ``/live`` (``presence``) : une WebSocket muette par onglet, mêmes contrôles d'hôte et de session, origine exigée,
  32 au plus ; la dernière fermée, le serveur s'arrête.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections.abc import Callable
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote

from . import presence
from .complete import complete
from .facets import MAX_QS, QueryError, cube_from_report, parse_query
from .render_html import csp, render, render_home
from .whois import InvalidIP, Whois

MAX_FORM_BYTES = 2048
MAX_REFUSED_BYTES = 64 * 1024  # au-delà, ce n'est pas un formulaire de la page : refus sans lire
MAX_UPLOAD = 256 * 1024 * 1024  # octets par envoi (tous fichiers d'un même dépôt)
MAX_UPLOAD_FILES = 32
_UPLOAD_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
_UPLOAD_EXT = re.compile(r"(?:\.log|\.txt|\.gz|\.log\.\d{1,3})$", re.I)


def _cwd() -> str:
    try:
        return os.getcwd()
    except OSError:  # dossier courant supprimé depuis le lancement
        return ""


class _Handler(BaseHTTPRequestHandler):
    server: "ReportServer"
    server_version = "logpeek"
    sys_version = ""

    def version_string(self) -> str:
        return self.server_version

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 (signature imposée)
        return

    def do_GET(self) -> None:
        self._get(True)

    def do_HEAD(self) -> None:
        self._get(False)

    def _get(self, with_body: bool) -> None:
        if not self._host_ok(with_body):
            return
        path, _, qs = self.path.partition("?")
        if path == "/":
            if self.server.report is None:
                self._home(with_body)
            else:
                self._page(with_body)
        elif path == "/accueil" and self.server.workspace is not None:
            self._home(with_body)
        elif path == "/export" and self.server.report is not None:
            # Il continue après la fermeture de l'onglet (téléchargement) : ne pas le couper. Seulement pour notre page.
            with self.server.presence.working() if self._ours() else contextlib.nullcontext():
                self._export(with_body, qs)
        elif path == presence.PATH and with_body:
            self._live()
        elif path in ("/api/query", "/api/values") or (path == "/api/complete" and self.server.workspace is not None) \
                or (path == "/api/whois" and self.server.report is not None):
            self._api(path, qs, with_body)
        else:
            self._plain(404, "Introuvable", with_body)

    def _live(self) -> None:
        """Connexion gardée par un onglet ouvert. Un navigateur y joint toujours son origine : ici, elle est exigée."""
        if (self.headers.get("Origin") or "").lower() not in self.server.allowed_origins or self._session() is None:
            self._plain(403, "Connexion refusée", True)
            return
        refused = presence.hold(self, self.server.presence)
        if refused:
            self._plain(refused, "Connexion refusée", True)

    def do_POST(self) -> None:
        if not self._host_ok(True):
            return
        path = self.path.partition("?")[0]
        if path not in ("/refresh", "/load", "/upload") or (path != "/refresh" and self.server.workspace is None):
            self._plain(404, "Introuvable", True)
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin.lower() not in self.server.allowed_origins:
            self._plain(403, "Origine refusée", True)
            return
        if path == "/upload":
            with self.server.presence.working() if self._ours() else contextlib.nullcontext():
                self._upload()
            return
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/x-www-form-urlencoded":
            self._plain(415, "Type de contenu refusé", True)
            return
        try:
            length = int(self.headers.get("Content-Length") or "-1")
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_REFUSED_BYTES:
            self._plain(413, "Formulaire trop volumineux", True)
            return
        if length > MAX_FORM_BYTES:
            self.rfile.read(length)  # sinon la connexion est coupée avant que la page d'erreur soit lue
            self._sorry(413, "Saisie trop longue.")
            return
        fields = parse_qs(self.rfile.read(length).decode("utf-8", "replace"), max_num_fields=4)
        session = self._session()
        token = (fields.get("csrf") or [""])[0]
        if session is None or not hmac.compare_digest(token, self.server.csrf_token(session)):
            self._sorry(403, "Cette page n'était plus à jour. Recommence.", (fields.get("value") or [""])[0][:1024])
            return
        target = "/"
        if path == "/refresh":
            try:
                self.server.refresh(whole=(fields.get("whole") or [""])[0] == "1")
            except Exception:  # noqa: BLE001 (jamais de trace dans la page)
                self._sorry(500, "Relecture impossible.")
                return
        else:
            value = (fields.get("value") or [""])[0]
            error = self.server.load((fields.get("kind") or [""])[0], value)
            if error:
                self.server.flash = (error, value, self.server.refused)
                target = "/accueil"
        self.send_response(303)
        self.send_header("Location", target)
        self.send_header("Content-Length", "0")
        self._security_headers()
        self.end_headers()

    def _upload(self) -> None:
        """Fichier glissé-déposé : corps brut, une requête par fichier (``X-Logpeek-Batch: i/n``)."""
        refused = self._api_allowed()
        session = self._session()
        token = (self.headers.get("X-Logpeek-Csrf") or "").strip()
        if refused or session is None or not hmac.compare_digest(token, self.server.csrf_token(session)):
            self._json(403, {"error": refused or "jeton CSRF invalide : recharge la page"}, True)
            return
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/octet-stream":
            self._json(415, {"error": "type de contenu refusé"}, True)
            return
        try:
            length = int(self.headers.get("Content-Length") or "-1")
            index, count = (int(x) for x in (self.headers.get("X-Logpeek-Batch") or "1/1").split("/"))
        except ValueError:
            self._json(400, {"error": "requête invalide"}, True)
            return
        if not 1 <= index <= count <= MAX_UPLOAD_FILES:
            self._json(400, {"error": f"{MAX_UPLOAD_FILES} fichiers au plus"}, True)
            return
        name = unquote(self.headers.get("X-Logpeek-Name") or "")
        if not _UPLOAD_NAME.match(name) or not _UPLOAD_EXT.search(name):  # ni « / » ni « .. » initial
            self._json(400, {"error": "fichier refusé : .log, .gz ou .txt seulement"}, True)
            return
        with self.server.upload_lock:
            if index == 1:
                self.server.upload = {"dir": self.server.workspace.upload_dir(), "bytes": 0, "next": 1}
            up = self.server.upload
            if not up or up["next"] != index:
                self._json(409, {"error": "envoi interrompu : recommence"}, True)
                return
            if not 0 < length <= MAX_UPLOAD - up["bytes"]:
                self.server.upload = None
                self._json(413, {"error": f"trop volumineux : {MAX_UPLOAD // (1024 * 1024)} Mo au plus par envoi "
                                          "(pour plus, utilise le champ chemin ou la ligne de commande)"}, True)
                self.close_connection = True
                return
            try:
                fd = os.open(os.path.join(up["dir"], name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                self._json(409, {"error": f"{name} envoyé deux fois"}, True)
                self.close_connection = True
                return
            left = length
            with os.fdopen(fd, "wb") as fh:
                while left:
                    chunk = self.rfile.read(min(left, 1024 * 1024))
                    if not chunk:
                        break
                    fh.write(chunk)
                    left -= len(chunk)
            if left:
                self.server.upload = None
                self._json(400, {"error": "envoi incomplet"}, True)
                return
            up["bytes"] += length
            up["next"] += 1
            if index < count:
                self._json(200, {"ok": True, "next": None}, True)
                return
            self.server.upload = None
        error = self.server.load("upload", up["dir"])
        if error:
            self.server.flash = (error, "", self.server.refused)  # l'accueil rechargé montre l'erreur et la ligne refusée
            self._json(422, {"error": error, "next": "/accueil"}, True)
        else:
            self._json(200, {"ok": True, "next": "/"}, True)

    # ------------------------------------------------------------------ réponses

    def _sorry(self, status: int, message: str, value: str = "") -> None:
        """Formulaire refusé : une vraie page, donc un onglet qui garde logpeek ouvert et d'où recommencer."""
        if self.server.workspace is None:
            self._plain(status, message, True)
        else:
            self._home(True, status=status, refusal=(message, value, None))

    def _ours(self) -> bool:
        """Vient de notre page. Une autre n'a pas la session (``SameSite``), sauf depuis un autre port de ce poste : là,
        le navigateur le dit. Safari ancien ne le dit pas : la session suffit."""
        return self._session() is not None and self.headers.get("Sec-Fetch-Site") not in ("cross-site", "same-site")

    def _presence(self) -> str:
        """Une page va être servie : lui laisser le temps de se connecter. Rend l'origine de sa WebSocket."""
        if self._ours():  # une autre page qui appelle logpeek en boucle ne doit pas le garder en vie
            self.server.presence.touch()
        return f"ws://{self.headers['Host'].strip().lower()}"

    def _host_ok(self, with_body: bool) -> bool:
        if self.server.host_allowed(self.headers.get("Host")):
            return True
        self._plain(403, "Hôte refusé", with_body)
        return False

    def _session(self) -> str | None:
        try:
            cookie = SimpleCookie(self.headers.get("Cookie") or "")
        except CookieError:
            return None
        morsel = cookie.get(self.server.cookie_name)
        return morsel.value if morsel and self.server.has_session(morsel.value) else None

    def _page(self, with_body: bool) -> None:
        session = self._session()
        new_cookie = session is None
        if new_cookie:
            session = self.server.new_session()
        nonce, origin = secrets.token_urlsafe(18), self._presence()
        store = self.server.store
        live = store is not None
        body = render(self.server.report, nonce=nonce, toolbar={"csrf": self.server.csrf_token(session), "live": live,
                                                         "mask_ip": self.server.mask_ip,
                                                         "home": self.server.workspace is not None,
                                                         "reload": self.server.can_reload, "presence": origin},
                      cube=cube_from_report(self.server.report)).encode()
        self.send_response(200)
        if new_cookie:
            self.send_header("Set-Cookie", f"{self.server.cookie_name}={session}; Path=/; HttpOnly; SameSite=Strict")
        self._finish(body, "text/html; charset=utf-8", with_body, csp(nonce, forms=True, connect=True, live=origin))

    def _home(self, with_body: bool, *, status: int = 200, refusal: tuple | None = None) -> None:
        session = self._session()
        new_cookie = session is None
        if new_cookie:
            session = self.server.new_session()
        nonce, origin = secrets.token_urlsafe(18), self._presence()
        if refusal is None:
            refusal, self.server.flash = self.server.flash or (None, "", None), None
        error, value, refused = refusal
        body = render_home(nonce=nonce, csrf=self.server.csrf_token(session), error=error, value=value, refused=refused,
                           current=self.server.report is not None, cwd=_cwd(), presence=origin).encode()
        self.send_response(status)
        if new_cookie:
            self.send_header("Set-Cookie", f"{self.server.cookie_name}={session}; Path=/; HttpOnly; SameSite=Strict")
        self._finish(body, "text/html; charset=utf-8", with_body, csp(nonce, forms=True, connect=True, live=origin))

    def _api_allowed(self) -> str | None:
        """Motif de refus (403) d'un appel d'API, ou ``None``."""
        if self._session() is None:
            return "session absente"
        site = self.headers.get("Sec-Fetch-Site")
        if site is not None and site.strip().lower() not in ("same-origin", "none"):
            return "requête inter-sites refusée"
        if (self.headers.get("X-Logpeek") or "").strip() != "1":
            return "en-tête X-Logpeek requis"
        return None

    def _api(self, path: str, qs: str, with_body: bool) -> None:
        refused = self._api_allowed()
        if refused:
            self._json(403, {"error": refused}, with_body)
            return
        if len(qs) > MAX_QS:
            self._json(413, {"error": "requête trop longue"}, with_body)
            return
        if path in ("/api/complete", "/api/whois"):
            self._tool(path, qs, with_body)
            return
        store = self.server.store
        if store is None:
            self._json(503, {"error": "filtres dynamiques désactivés", "disabled": True}, with_body)
            return
        if store.status != "ready":
            failed = store.status in ("failed", "closed")
            self._json(503, {"error": store.error or "base en construction", "failed": failed,
                             "progress": dict(store.progress)}, with_body)
            return
        try:
            if path == "/api/values":
                fields = dict(parse_qs(qs, max_num_fields=4))
                if set(fields) - {"facet", "prefix"}:
                    raise QueryError(400, "paramètre inconnu")
                values = store.values((fields.get("facet") or [""])[0], (fields.get("prefix") or [""])[0])
                self._json(200, {"values": values}, with_body)
                return
            query = parse_query(qs, families=store.families)
            self._json(200, store.query(query), with_body)
        except QueryError as exc:
            self._json(exc.status, {"error": str(exc)}, with_body)
        except ValueError:
            self._json(400, {"error": "requête invalide"}, with_body)
        except Exception:  # noqa: BLE001 (jamais de trace ni de chemin local dans la réponse)
            self._json(500, {"error": "erreur interne"}, with_body)

    def _tool(self, path: str, qs: str, with_body: bool) -> None:
        name = "prefix" if path == "/api/complete" else "ip"
        try:
            fields = parse_qs(qs, keep_blank_values=True, max_num_fields=2, errors="strict")
            if set(fields) != {name} or len(fields[name]) != 1:
                raise ValueError
            value = fields[name][0]
            if name == "prefix":
                self._json(200, complete(value), with_body)
            else:
                self._json(200, self.server.whois_lookup(value), with_body)
        except InvalidIP as exc:
            self._json(400, {"error": str(exc)}, with_body)
        except ValueError:
            self._json(400, {"error": f"paramètre attendu : {name}"}, with_body)
        except Exception:  # noqa: BLE001 (jamais de trace dans la réponse)
            self._json(500, {"error": "erreur interne"}, with_body)

    def _json(self, status: int, data: dict, with_body: bool) -> None:
        body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
        self.send_response(status)
        self._finish(body, "application/json; charset=utf-8", with_body, "default-src 'none'")

    def _export(self, with_body: bool, qs: str = "") -> None:
        nonce = secrets.token_urlsafe(18)
        store = self.server.store
        cube = view = None
        if store is not None and store.status == "ready":
            try:
                query = parse_query(qs, families=store.families)
                view = store.query(query)
            except QueryError:
                view = None
            cube = store.export_cube(mask_ip=self.server.mask_ip)
        if not cube:
            cube = cube_from_report(self.server.report)
        body = render(self.server.report, nonce=nonce, export=True, cube=cube, view=view,
                      mask_ip=self.server.mask_ip).encode()
        stamp = time.strftime("%Y%m%d-%H%M", time.gmtime())
        self.send_response(200)
        self.send_header("Content-Disposition", f'attachment; filename="logpeek-{stamp}.html"')
        self._finish(body, "text/html; charset=utf-8", with_body, csp(nonce))

    def _plain(self, status: int, message: str, with_body: bool) -> None:
        self.send_response(status)
        self._finish((message + "\n").encode(), "text/plain; charset=utf-8", with_body, "default-src 'none'")

    def _security_headers(self, policy: str = "default-src 'none'") -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        # same-origin : rien ne fuit vers l'extérieur et le navigateur envoie un vrai Origin au POST.
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", policy + "; frame-ancestors 'none'")

    def _finish(self, body: bytes, ctype: str, with_body: bool, policy: str) -> None:
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self._security_headers(policy)
        self.end_headers()
        if with_body:
            self.wfile.write(body)


class ReportServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, report: dict | None, reload: Callable[[], dict] | None = None, port: int = 0, *, store=None,
                 mask_ip: bool = False, workspace=None):
        super().__init__(("127.0.0.1", port), _Handler)
        self.report = report  # None : écran d'accueil (rien de chargé)
        self.workspace = workspace  # chargements depuis l'accueil (``cli.Workspace``), ou None
        self.flash: tuple | None = None  # (erreur, saisie, 1re ligne refusée) à montrer au prochain accueil
        self.refused: str | None = None  # 1re ligne refusée du dernier chargement, si rien n'a été reconnu
        self.upload: dict | None = None
        self.upload_lock = threading.Lock()
        self.store = store
        self.mask_ip = mask_ip
        self.whois = Whois()  # aucune requête tant que personne ne clique
        self._reload = reload
        self._secret = secrets.token_bytes(32)
        self._reload_lock = threading.Lock()
        self.presence = presence.Presence()

    def service_actions(self) -> None:
        """Appelé par la boucle du serveur. Lève ``presence.Deserted`` quand plus aucun onglet n'est ouvert."""
        super().service_actions()
        self.presence.tick()

    @property
    def port(self) -> int:
        return self.server_address[1]

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    @property
    def cookie_name(self) -> str:
        return f"logpeek_session_{self.port}"  # les cookies ignorent le port

    @property
    def allowed_origins(self) -> set[str]:
        return {f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}"}

    def host_allowed(self, value: str | None) -> bool:
        return (value or "").strip().lower() in {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}

    def new_session(self) -> str:
        """Signée, pas mémorisée : en demander mille n'en chasse aucune."""
        name = secrets.token_urlsafe(24)
        return f"{name}.{self._sign('session', name)}"

    def has_session(self, session: str) -> bool:
        name, _dot, seal = session.partition(".")
        return hmac.compare_digest(seal.encode(), self._sign("session", name).encode())

    def _sign(self, use: str, value: str) -> str:
        return hmac.new(self._secret, f"{use}:{value}".encode(), hashlib.sha256).hexdigest()

    def csrf_token(self, session: str) -> str:
        return self._sign("csrf", session)

    def whois_lookup(self, ip: str) -> dict:
        from . import demo
        return self.whois.lookup(ip, demo=demo.whois if (self.report or {}).get("demo") else None)

    @property
    def can_reload(self) -> bool:
        return self._reload is not None

    def load(self, kind: str, value: str) -> str | None:
        """Charge une source depuis l'accueil ; retourne un message d'erreur affichable, ou ``None``."""
        from .sources import SourceError
        if self.workspace is None:
            return "chargement indisponible"
        with self.presence.working(), self._reload_lock:
            self.refused = None
            try:
                report, store, reload = self.workspace.load(kind, value)
            except SourceError as exc:
                self.refused = getattr(exc, "line", None)
                return str(exc)
            except Exception:  # noqa: BLE001 (jamais de trace dans la page)
                return "lecture impossible"
            old, self.store = self.store, store
            self.report, self._reload = report, reload
            if old is not None and old is not store:
                old.close()
        return None

    def refresh(self, whole: bool = False) -> None:
        """Relit les sources ; ``whole`` : en entier, sans la limite de 24 h, et les relectures suivantes aussi."""
        if self._reload is None:
            return
        with self.presence.working(), self._reload_lock:  # une relecture à la fois
            result = self._reload(whole=True) if whole else self._reload()
            if isinstance(result, tuple):
                report, store = result
                old, self.store = self.store, store  # bascule du pointeur, puis suppression de l'ancienne base
                self.report = report
                if old is not None and old is not store:
                    old.close()
            else:
                self.report = result

    def close_store(self) -> None:
        if self.store is not None:
            self.store.close()
            self.store = None
