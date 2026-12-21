"""UI web locale éphémère (127.0.0.1 uniquement).

Défenses :
- écoute sur 127.0.0.1 ; en-tête ``Host`` limité à ``127.0.0.1:<port>`` / ``localhost:<port>``
  (anti DNS-rebinding) ;
- ``POST /refresh`` : cookie de session HttpOnly SameSite=Strict + jeton CSRF lié à la session
  (HMAC-SHA256, comparaison à temps constant) + contrôle d'``Origin`` + corps borné ;
- CSP à nonce renouvelé à chaque page, ``frame-ancestors 'none'``, ``nosniff``, ``no-store`` ;
- ``/export`` sert la version expurgée (aucune donnée du poste) avec une CSP ``sandbox``.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from .render_html import csp, render

MAX_FORM_BYTES = 2048
MAX_SESSIONS = 64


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
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._page(with_body)
        elif path == "/export":
            self._export(with_body)
        else:
            self._plain(404, "Introuvable", with_body)

    def do_POST(self) -> None:
        if not self._host_ok(True):
            return
        if self.path != "/refresh":
            self._plain(404, "Introuvable", True)
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin.lower() not in self.server.allowed_origins:
            self._plain(403, "Origine refusée", True)
            return
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/x-www-form-urlencoded":
            self._plain(415, "Type de contenu refusé", True)
            return
        try:
            length = int(self.headers.get("Content-Length") or "-1")
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_FORM_BYTES:
            self._plain(413, "Formulaire trop volumineux", True)
            return
        fields = parse_qs(self.rfile.read(length).decode("utf-8", "replace"), max_num_fields=4)
        session = self._session()
        token = (fields.get("csrf") or [""])[0]
        if session is None or not hmac.compare_digest(token, self.server.csrf_token(session)):
            self._plain(403, "Jeton CSRF invalide : recharge la page", True)
            return
        self.server.refresh()
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Content-Length", "0")
        self._security_headers()
        self.end_headers()

    # ------------------------------------------------------------------ réponses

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
        nonce = secrets.token_urlsafe(18)
        body = render(self.server.report, nonce=nonce, toolbar={"csrf": self.server.csrf_token(session)}).encode()
        self.send_response(200)
        if new_cookie:
            self.send_header("Set-Cookie", f"{self.server.cookie_name}={session}; Path=/; HttpOnly; SameSite=Strict")
        self._finish(body, "text/html; charset=utf-8", with_body, csp(nonce, forms=True))

    def _export(self, with_body: bool) -> None:
        nonce = secrets.token_urlsafe(18)
        body = render(self.server.report, nonce=nonce, export=True).encode()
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

    def __init__(self, report: dict, reload: Callable[[], dict] | None = None, port: int = 0):
        super().__init__(("127.0.0.1", port), _Handler)
        self.report = report
        self._reload = reload
        self._secret = secrets.token_bytes(32)
        self._sessions: OrderedDict[str, None] = OrderedDict()
        self._lock = threading.Lock()
        self._reload_lock = threading.Lock()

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
        session = secrets.token_urlsafe(24)
        with self._lock:
            self._sessions[session] = None
            while len(self._sessions) > MAX_SESSIONS:
                self._sessions.popitem(last=False)
        return session

    def has_session(self, session: str) -> bool:
        with self._lock:
            return session in self._sessions

    def csrf_token(self, session: str) -> str:
        return hmac.new(self._secret, session.encode(), hashlib.sha256).hexdigest()

    def refresh(self) -> None:
        if self._reload is None:
            return
        with self._reload_lock:  # une relecture à la fois
            self.report = self._reload()
