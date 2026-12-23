"""logpeek s'arrête seul quand le dernier onglet se ferme, et seulement alors. Vrai serveur, délai raccourci ; à la fin,
les mêmes gestes dans un vrai Chromium (ignorés s'il manque)."""

import contextlib
import io
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import cdp
import helpers
from logpeek import cli, facets, presence
from logpeek.presence import Deserted, Presence
from logpeek.render_html import render, render_home
from logpeek.server import ReportServer
from test_render import hostile_report

KEY, ACCEPT = "dGhlIHNhbXBsZSBub25jZQ==", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="  # exemple de la RFC 6455
FORM = "application/x-www-form-urlencoded"


class CountdownTests(unittest.TestCase):
    """Le compte à rebours, à horloge simulée."""

    def setUp(self):
        self.now = 1000.0
        clock = mock.patch("logpeek.presence.time.monotonic", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.tabs = Presence()

    def alone(self, seconds, step=0.5):
        """Avance ; vrai si le serveur s'est arrêté."""
        for _ in range(int(seconds / step)):
            self.now += step
            try:
                self.tabs.tick()
            except Deserted:
                return True
        return False

    def test_never_opened_never_stops(self):
        self.assertFalse(self.alone(3600))

    def test_last_tab_closed(self):
        self.tabs.join()
        self.tabs.join()
        self.assertFalse(self.alone(3600))
        self.tabs.leave()
        self.assertFalse(self.alone(3600), "il reste un onglet")
        self.tabs.leave()
        self.assertFalse(self.alone(9.5))
        self.assertTrue(self.alone(1))

    def test_reload_or_new_page_starts_again(self):
        self.tabs.join()
        self.tabs.leave()
        self.assertFalse(self.alone(9))
        self.tabs.touch()
        self.assertFalse(self.alone(9))
        self.tabs.join()
        self.assertFalse(self.alone(60))

    def test_running_analysis_is_never_cut(self):
        self.tabs.join()
        with self.tabs.working():
            self.tabs.leave()
            self.assertFalse(self.alone(300))
        self.assertFalse(self.alone(9.5))
        self.assertTrue(self.alone(1))

    def test_sleep_counts_for_a_second(self):
        """Trois heures de veille d'un coup : au réveil, la page a encore le temps de se reconnecter."""
        self.tabs.join()
        self.tabs.leave()
        self.assertFalse(self.alone(2))
        self.assertFalse(self.alone(3 * 3600, step=3 * 3600))
        self.assertFalse(self.alone(6))

    def test_too_many_tabs_to_count(self):
        self.assertTrue(all(self.tabs.join() for _ in range(presence.MAX_TABS)))
        self.assertFalse(self.tabs.join())
        for _ in range(presence.MAX_TABS):
            self.tabs.leave()
        self.assertFalse(self.alone(3600), "un onglet n'est pas compté : dans le doute, logpeek reste ouvert")


class Served(unittest.TestCase):
    """Un serveur d'accueil réel, au délai raccourci, dont la boucle tourne dans un fil."""

    GRACE = 0.6

    def serve(self, report=None):
        workspace = cli.Workspace(cli.build_parser().parse_args([]))
        self.addCleanup(workspace.cleanup)
        self.server = ReportServer(report, port=0, workspace=workspace)
        self.server.presence = Presence(grace=self.GRACE)
        self.addCleanup(self.server.close_store)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)  # avant de fermer : sinon sa boucle tourne à vide
        self.stopped = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()
        self.host = f"127.0.0.1:{self.server.port}"

    def _serve(self):
        with contextlib.suppress(Deserted):
            self.server.serve_forever(poll_interval=0.05)
        self.stopped.set()


class LiveTests(Served):
    def setUp(self):
        self.serve(hostile_report())
        self.page = self.ask("GET / HTTP/1.0")
        self.cookie = re.search(r"Set-Cookie: ([^;]+)", self.page)[1]

    def post(self, path, body, cookie=None, **headers):
        cookie = self.cookie if cookie is None else cookie
        link = self.connect(f"POST {path} HTTP/1.0", Cookie=cookie, Content_Type=FORM, Content_Length=len(body),
                            Origin=f"http://{self.host}", **headers)
        link.sendall(body.encode())
        return link

    def token(self):
        return re.search(r'name="csrf" value="(\w+)"', self.ask("GET /accueil HTTP/1.0", Cookie=self.cookie))[1]

    def connect(self, first, **headers):
        headers = {"Host": self.host} | {name.replace("_", "-"): value for name, value in headers.items()}
        link = socket.create_connection(("127.0.0.1", self.server.port), timeout=10)
        self.addCleanup(link.close)
        link.sendall((first + "\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items() if v is not None) + "\r\n").encode())
        return link

    def ask(self, first, **headers):
        with self.connect(first, **headers) as link, link.makefile("rb") as answer:
            return answer.read().decode()

    def tab(self, first="GET /live HTTP/1.1", **changes):
        headers = {"Upgrade": "websocket", "Connection": "Upgrade", "Sec_WebSocket_Version": "13", "Sec_WebSocket_Key": KEY,
                   "Origin": f"http://{self.host}", "Cookie": self.cookie}
        link = self.connect(first, **headers | changes)
        return link, link.recv(4096).decode()

    def test_open_then_closed(self):
        link, answer = self.tab()
        self.assertEqual(answer.splitlines()[0], "HTTP/1.1 101 Switching Protocols")
        self.assertIn(f"Sec-WebSocket-Accept: {ACCEPT}\r\n", answer)
        self.assertFalse(self.stopped.wait(1.5), "l'onglet est ouvert")
        link.close()
        self.assertTrue(self.stopped.wait(10))

    def test_two_tabs(self):
        (one, _), (two, _) = self.tab(), self.tab()
        one.close()
        self.assertFalse(self.stopped.wait(1.5))
        two.close()
        self.assertTrue(self.stopped.wait(10))

    def test_closing_message_ends_it_too(self):
        link, _answer = self.tab()
        link.sendall(b"\x88\x80abcd")
        self.assertEqual(link.recv(10), b"")
        self.assertTrue(self.stopped.wait(10))

    def test_load_goes_on_after_its_tab(self):
        release = threading.Event()
        self.addCleanup(release.set)
        link, _answer = self.tab()
        token = self.token()
        with mock.patch.object(self.server.workspace, "load", lambda *_a: release.wait(20) and (hostile_report(), None, None)):
            self.post("/load", f"csrf={token}&kind=demo&value=")
            time.sleep(0.3)
            link.close()
            self.assertFalse(self.stopped.wait(1.5), "une analyse est en cours")
            release.set()
            self.assertTrue(self.stopped.wait(10))

    def _export_after_closing(self, **headers):
        """Onglet fermé pendant un export lent ; vrai si logpeek s'est arrêté sans l'attendre."""
        release, real = threading.Event(), self.server.RequestHandlerClass._export
        self.server.handle_error = lambda *_a: None  # le client de l'essai part sans lire : tube cassé attendu
        self.addCleanup(release.set)

        def slow(handler, *args):
            release.wait(20)
            real(handler, *args)

        link, _answer = self.tab()
        with mock.patch.object(self.server.RequestHandlerClass, "_export", slow):
            self.connect("GET /export HTTP/1.0", **headers)
            time.sleep(0.3)
            link.close()
            return self.stopped.wait(1.5)

    def test_export_is_not_cut(self):
        self.assertFalse(self._export_after_closing(Cookie=self.cookie))

    def test_export_asked_without_the_session_does_not_hold_it(self):
        self.assertTrue(self._export_after_closing())

    def test_error_pages_keep_it_open(self):
        """Saisie trop longue, session refusée, relecture ratée : la page d'erreur est une vraie page, donc un onglet."""
        def broken(*_a, **_k):
            raise OSError("disque")

        token = self.token()
        cases = (("trop long", "/load", self.cookie, "value=" + "x" * 5000, 413), ("jeton refusé", "/load", self.cookie, "csrf=faux", 403),
                 ("session inconnue", "/refresh", "", "csrf=faux", 403), ("relecture ratée", "/refresh", self.cookie, f"csrf={token}", 500))
        with mock.patch.object(self.server, "refresh", broken):
            for label, path, cookie, body, status in cases:
                with self.subTest(label), self.post(path, body, cookie).makefile("rb") as answer:
                    page = answer.read().decode()
                    self.assertRegex(page, rf"\AHTTP/1.0 {status} ")
                    self.assertIn('class="say err"', page)
                    self.assertIn(presence.SCRIPT, page)
                    fresh = re.search(r"Set-Cookie: ([^;]+)", page)
                    self.assertTrue(self.tab(Cookie=fresh[1] if fresh else self.cookie)[1].startswith("HTTP/1.1 101 "))

    def _called_in_a_loop(self, seconds=1.5, **headers):
        """Le dernier onglet est fermé, puis ``/`` est demandé en boucle ; vrai si hop s'est arrêté quand même."""
        self.tab()[0].close()
        end = time.monotonic() + seconds
        while time.monotonic() < end and not self.stopped.is_set():
            with contextlib.suppress(OSError):
                self.ask("GET / HTTP/1.0", **headers)
        return self.stopped.is_set()

    def test_another_site_cannot_keep_it_open(self):
        self.assertTrue(self._called_in_a_loop(Sec_Fetch_Site="cross-site"))

    def test_another_site_seen_by_an_old_browser(self):
        """Safari ancien n'envoie pas ``Sec-Fetch-Site`` : sans la session, que ``SameSite`` retient, l'appel ne compte pas non plus."""
        self.assertTrue(self._called_in_a_loop())

    def test_another_port_of_this_machine_cannot_keep_it_open(self):
        self.assertTrue(self._called_in_a_loop(Sec_Fetch_Site="same-site", Cookie=self.cookie))

    def test_reloading_counts_with_or_without_the_header(self):
        for headers in ({}, {"Sec_Fetch_Site": "same-origin"}, {"Sec_Fetch_Site": "none"}):
            self.assertFalse(self._called_in_a_loop(Cookie=self.cookie, **headers), headers)

    def test_no_request_can_evict_the_session(self):
        for _ in range(100):
            self.ask("GET / HTTP/1.0")
        self.assertTrue(self.tab()[1].startswith("HTTP/1.1 101 "))

    def test_same_defences_as_the_other_routes(self):
        port = self.server.port
        for refused, changes in ((403, {"Host": "site.example.com"}), (403, {"Host": None}), (403, {"Origin": None}), (403, {"Origin": "null"}),
                                 (403, {"Origin": "http://site.example.com"}), (403, {"Origin": f"https://127.0.0.1:{port}"}),
                                 (403, {"Origin": f"http://127.0.0.1:{port + 1}"}), (403, {"Cookie": None}), (403, {"Cookie": f"logpeek_session_{port}=faux"}),
                                 (400, {"Upgrade": None}), (400, {"Sec_WebSocket_Version": "8"}), (400, {"Sec_WebSocket_Key": None}),
                                 (400, {"Sec_WebSocket_Key": "court"})):
            with self.subTest(changes):
                self.assertRegex(self.tab(**changes)[1], rf"\AHTTP/1.0 {refused} ")
        self.assertRegex(self.tab("HEAD /live HTTP/1.1")[1], r"\AHTTP/1.0 404 ")
        self.assertFalse(self.stopped.wait(1.2), "un refus n'est pas un onglet qui se ferme")
        self.assertTrue(self.tab(Host=f"localhost:{port}", Origin=f"http://localhost:{port}")[1].startswith("HTTP/1.1 101 "))

    def test_number_of_connections_is_bounded(self):
        with mock.patch.object(presence, "MAX_TABS", 3):
            links = [self.tab() for _ in range(4)]
        self.assertEqual([answer.split()[1] for _link, answer in links], ["101", "101", "101", "503"])

    def test_pages_may_only_connect_to_themselves(self):
        for page in (self.page, self.ask("GET /accueil HTTP/1.0")):
            policies = re.findall(r"connect-src ([^;\"]+)", page.replace("&#x27;", "'"))
            self.assertEqual(policies, [f"'self' ws://{self.host}"] * 2, "en-tête et balise meta")
            self.assertIn(presence.SCRIPT, page)
        report = hostile_report()
        for quiet in (self.ask("GET /export HTTP/1.0"), render(report, nonce="n", export=True), render(report, nonce="n"),
                      render_home(nonce="n", csrf="c")):
            self.assertNotIn("ws://", quiet)
            self.assertNotIn("WebSocket(", quiet)


class CommandTests(unittest.TestCase):
    def _serve(self, end):
        """``logpeek --demo`` jusqu'à la fin ``end`` ; rend le code, ce qu'il écrit et vérifie que tout est rendu."""
        made, said = [], io.StringIO()

        class Server(ReportServer):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                made.append(self)

            def service_actions(self):
                raise end

        with mock.patch.object(cli, "ReportServer", Server), mock.patch.object(cli, "DEFAULT_PORT", 0), \
                contextlib.redirect_stderr(said):
            code = cli.main(["--demo", "--no-open"])
        with socket.socket() as again:
            again.bind(("127.0.0.1", made[0].server_address[1]))
        self.assertIsNone(made[0].store, "base de filtres fermée")
        self.assertEqual(made[0].workspace.temp, [])
        return code, said.getvalue()

    def test_same_code_and_port_released(self):
        (closed, said), (stopped, silent) = self._serve(Deserted()), self._serve(KeyboardInterrupt())
        self.assertEqual(closed, stopped)
        self.assertIn("(ferme l'onglet ou Ctrl+C pour quitter)", said)
        self.assertIn("logpeek s'est arrêté : son dernier onglet est fermé.", said)
        self.assertNotIn("s'est arrêté", silent)


@unittest.skipUnless(cdp.find_chrome(), "Chromium introuvable")
class BrowserTests(Served):
    """Rien de ce qu'on fait dans la page ne doit passer pour sa fermeture : chaque geste dure plus que le délai."""

    GRACE = 1.5
    SLOW = 3.5

    def setUp(self):
        self.browser = cdp.Browser()
        self.addCleanup(self.browser.close)
        self.folder = tempfile.mkdtemp(prefix="logpeek-presence-")
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)

    def open(self, report=None):
        self.serve(report)
        self.browser.goto(self.server.url)
        self.connected()

    def connected(self, tabs=1):
        end = time.monotonic() + 10
        while self.server.presence._tabs != tabs and time.monotonic() < end:
            time.sleep(0.05)
        self.assertEqual(self.server.presence._tabs, tabs)

    def alive(self, seconds=None):
        self.assertFalse(self.stopped.wait(seconds or self.SLOW), "logpeek s'est arrêté, l'onglet est ouvert")

    def close_tab(self, target=None):
        session, self.browser.session = self.browser.session, None
        try:
            target = target or self.browser.call("Target.getTargets")["targetInfos"]
            if isinstance(target, list):
                target = next(t["targetId"] for t in target if t["url"].startswith(self.server.url))
            self.browser.call("Target.closeTarget", targetId=target)
        finally:
            self.browser.session = session

    def slowly(self, owner, name):
        real, calls = getattr(owner, name), []

        def slow(*args, **kwargs):
            calls.append(name)
            time.sleep(self.SLOW)
            return real(*args, **kwargs)

        patch = mock.patch.object(owner, name, slow)
        patch.start()
        self.addCleanup(patch.stop)
        return calls

    def big_log(self, lines=200_000):
        return helpers.write(os.path.join(self.folder, "gros.log"),
                             [helpers.clf(f"198.51.100.{i % 200 + 1}", i * 60 // lines, i % 60, path=f"/page/{i % 500}") for i in range(lines)])

    def test_home_without_file_then_closed(self):
        self.open()
        self.alive()
        self.close_tab()
        self.assertTrue(self.stopped.wait(10))

    def test_reload_even_when_the_page_is_slow_to_come(self):
        self.open()
        self.slowly(self.server.RequestHandlerClass, "_home")
        self.browser.js("window.old = true")
        self.browser.call("Page.reload")
        self.browser.wait("!window.old && document.readyState === 'complete'", timeout=30)
        self.connected()
        self.alive()

    def test_two_tabs(self):
        self.open()
        session, self.browser.session = self.browser.session, None
        second = self.browser.call("Target.createTarget", url=self.server.url)["targetId"]
        self.browser.session = session
        self.connected(2)
        self.close_tab(second)
        self.connected(1)
        self.alive()
        self.close_tab()
        self.assertTrue(self.stopped.wait(10))

    def test_big_upload_long_analysis_and_filter_build(self):
        """Le tout d'affilée : envoi bridé d'un gros fichier, lecture ralentie, puis base de filtres ralentie."""
        self.open()
        path = self.big_log()
        self.slowly(self.server.workspace, "load")
        self.slowly(facets.FacetStore, "_build")
        self.browser.call("Network.emulateNetworkConditions", offline=False, latency=0, downloadThroughput=-1,
                          uploadThroughput=os.path.getsize(path) / self.SLOW)
        root = self.browser.call("DOM.getDocument")["root"]["nodeId"]
        node = self.browser.call("DOM.querySelector", nodeId=root, selector="#file")["nodeId"]
        start = time.monotonic()
        self.browser.call("DOM.setFileInputFiles", files=[path], nodeId=node)
        self.browser.wait("document.getElementById('lp-data')", timeout=60)
        self.assertGreater(time.monotonic() - start, 2 * self.SLOW - 1)
        self.connected()
        self.assertNotEqual(self.server.store.status, "ready", "la base se construit encore")
        self.alive()
        self.assertTrue(self.server.store.wait_ready(30))
        self.alive(2)

    def test_search_and_export_in_progress(self):
        self.open()
        self.browser.js("document.getElementById('path').value = " + repr(self.big_log(2000)) + "; document.getElementById('open').requestSubmit()")
        self.browser.wait("document.getElementById('export-form')", timeout=30)
        self.assertTrue(self.server.store.wait_ready(30))
        self.connected()
        searches = self.slowly(self.server.store, "query")
        self.browser.js("location.hash = 'status=200'; location.reload()")  # la page relit ses filtres dans l'adresse
        self.alive()
        self.assertTrue(searches, "aucune recherche lancée")
        self.slowly(self.server.RequestHandlerClass, "_export")
        session, self.browser.session = self.browser.session, None
        self.browser.call("Browser.setDownloadBehavior", behavior="allow", downloadPath=self.folder)
        self.browser.session = session
        self.browser.js("document.getElementById('export-form').requestSubmit()")
        self.alive(2 * self.SLOW + 2)
        self.assertTrue([name for name in os.listdir(self.folder) if name.endswith(".html")], "export reçu")
        self.connected()
        self.close_tab()
        self.assertTrue(self.stopped.wait(15))


@unittest.skipUnless(cdp.find_chrome(), "Chromium introuvable")
class ProcessTests(unittest.TestCase):
    """La commande, son vrai délai : onglet fermé ou Ctrl+C, même code de sortie et rien qui reste."""

    def _run(self, finish):
        folder = tempfile.mkdtemp(prefix="logpeek-presence-")
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        temp = os.path.join(folder, "tmp")
        os.mkdir(temp)
        log = helpers.write(os.path.join(folder, "envoi.log"), helpers.spike_lines())
        proc = subprocess.Popen([sys.executable, "-m", "logpeek", "--no-open"], cwd=helpers.ROOT, stderr=subprocess.PIPE,
                                stdout=subprocess.DEVNULL, env=os.environ | {"TMPDIR": temp}, text=True,
                                preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        self.addCleanup(proc.stderr.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        url = re.search(r"http://127\.0\.0\.1:\d+/", proc.stderr.readline())[0]
        browser = cdp.Browser()
        self.addCleanup(browser.close)
        browser.goto(url)
        root = browser.call("DOM.getDocument")["root"]["nodeId"]
        browser.call("DOM.setFileInputFiles", files=[log], nodeId=browser.call("DOM.querySelector", nodeId=root, selector="#file")["nodeId"])
        browser.wait("document.getElementById('lp-data') && !document.getElementById('export-form').disabled", timeout=30)
        runs = lambda: [name for name in os.listdir(facets.cache_root()) if name.startswith(f"run-{proc.pid}-")]
        self.assertTrue(os.listdir(temp) and runs(), "envoi et base présents")
        start = time.monotonic()
        finish(browser, proc)
        code = proc.wait(30)
        took = time.monotonic() - start
        self.assertEqual((os.listdir(temp), runs()), ([], []))
        with socket.socket() as again:
            again.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            again.bind(("127.0.0.1", int(url.rsplit(":", 1)[1].strip("/"))))
        return code, took

    def test_closed_tab_like_ctrl_c(self):
        closed, took = self._run(lambda browser, _proc: browser.call("Page.navigate", url="about:blank"))
        stopped, _took = self._run(lambda _browser, proc: proc.send_signal(signal.SIGINT))
        self.assertEqual(closed, stopped)
        self.assertGreater(took, presence.GRACE - 1)
        self.assertLess(took, presence.GRACE + 8)


if __name__ == "__main__":
    unittest.main()
