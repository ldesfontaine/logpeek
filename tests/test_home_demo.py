"""``logpeek`` sans argument (écran d'accueil 3 cartes), ``--demo`` et chargements depuis l'accueil."""

import http.client
import shutil
import html
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import helpers
from logpeek import cli, demo, server as server_mod
from logpeek.formats import parse_vhost_combined
from logpeek.render_html import render, render_home
from logpeek.server import ReportServer

BIN = os.path.join(helpers.ROOT, "bin", "logpeek")
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def run(*args, timeout=60):
    return subprocess.run([sys.executable, BIN, *args], capture_output=True, text=True, timeout=timeout,
                          stdin=subprocess.DEVNULL)


def visible_markup(page: str) -> str:
    """HTML hors ``<script>`` / ``<style>`` : ce que le navigateur affiche avant tout JS."""
    return re.sub(r"<(script|style)\b.*?</\1>", "", page, flags=re.S)


class NoArgumentTests(unittest.TestCase):
    def test_no_argument_opens_home_instead_of_usage_error(self):
        proc = subprocess.Popen([sys.executable, BIN, "--no-open"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        try:
            line = proc.stderr.readline()
            match = re.search(r"http://127\.0\.0\.1:(\d+)/", line)
            self.assertIsNotNone(match, line)
            self.assertNotIn("usage", line)
            conn = http.client.HTTPConnection("127.0.0.1", int(match.group(1)), timeout=5)
            conn.request("GET", "/")
            resp = conn.getresponse()
            page = resp.read().decode()
            self.assertEqual(resp.status, 200)
            for card in ("Ouvrir des logs", "Incident de démonstration", "web1:/var/log/nginx/"):
                self.assertIn(card, page)
            self.assertIn("SameSite=Strict", resp.getheader("Set-Cookie"))
        finally:
            proc.send_signal(signal.SIGINT)
            code = proc.wait(timeout=10)
            proc.stdout.close()
            proc.stderr.close()
        self.assertEqual(code, 0)
        self.assertNotEqual(code, cli.EXIT_USAGE)

    def test_terminal_output_without_source_is_a_french_hint(self):
        for flag in ("--cli", "--json"):
            out = run(flag)
            self.assertEqual(out.returncode, 64)
            self.assertIn("logpeek --demo", out.stderr)
            self.assertNotIn("usage:", out.stderr)
            self.assertNotIn("required", out.stderr)

    def test_argparse_errors_in_french_without_usage_wall(self):
        out = run("--nope")
        self.assertEqual(out.returncode, 64)
        self.assertIn("option inconnue : --nope", out.stderr)
        self.assertIn("logpeek -h", out.stderr)
        self.assertNotIn("unrecognized", out.stderr)
        self.assertLess(len(out.stderr.splitlines()), 4)
        self.assertIn("incompatible avec --cli", run("--demo", "--cli", "--json").stderr)
        self.assertIn("valeur", run("--format-name", "xml", "--demo").stderr)
        self.assertEqual(cli.french("argument --last/--since: expected one argument"), "--last : valeur manquante")

    def test_help_mentions_zero_argument_and_demo(self):
        out = run("-h")
        self.assertEqual(out.returncode, 0)
        self.assertTrue(out.stdout.startswith("usage : logpeek"))
        self.assertIn("logpeek --demo", out.stdout)

    def test_demo_refuses_sources(self):
        self.assertEqual(run("--demo", "./x.log", "--cli").returncode, 64)


class DemoDataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines = demo.generate()

    def test_size_deterministic_and_parseable(self):
        self.assertTrue(5000 <= len(self.lines) <= 15000, len(self.lines))
        self.assertEqual(self.lines, demo.generate())
        records = [parse_vhost_combined(line, "demo") for line in self.lines]
        self.assertTrue(all(r is not None for r in records))
        self.assertEqual({r[0].vhost if hasattr(r[0], "vhost") else line.split(":", 1)[0]
                          for r, line in zip(records, self.lines)},
                         set(demo.VHOSTS))

    def test_realistic_mix(self):
        text = "\n".join(self.lines)
        for needle in ("meta-externalagent", "facebookexternalhit", "Googlebot", "/.env", '" 502 ', '" 499 ',
                       "Firefox/"):
            self.assertIn(needle, text)
        storm = [l for l in self.lines if "meta-externalagent" in l and "19/Dec/2026:14:1" in l]
        self.assertGreater(len(storm), 1000)
        self.assertTrue(all(l.startswith("boutique.example.com:443 ") for l in storm))

    def test_only_documentation_addresses_and_domains(self):
        for line in self.lines:
            vhost, rest = line.split(":443 ", 1)
            self.assertTrue(vhost.endswith(".example.com"), vhost)
            ip = ipaddress.ip_address(rest.split(" ", 1)[0])
            self.assertTrue(any(ip in n for n in DOC_NETS), ip)

    def test_write_private_and_cleanup(self):
        folder = demo.write()
        try:
            self.assertEqual(os.stat(folder).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(os.path.join(demo.source_path(folder), demo.FILENAME)).st_mode & 0o777, 0o600)
        finally:
            demo.cleanup(folder)
        self.assertFalse(os.path.exists(folder))
        demo.cleanup("/tmp")  # refuse tout dossier qui n'est pas une démo
        self.assertTrue(os.path.isdir("/tmp"))

    def test_facets_verdict_points_to_meta_bot_with_copyable_rule(self):
        _, report, store = helpers.build_store(self.lines)
        try:
            view = store.query(cli.default_query(report, store))
        finally:
            store.close()
        v = view["verdict"]
        self.assertEqual(v["scenarios"][0]["name"], "crawl")
        self.assertIn("meta-externalagent", v["line"])
        self.assertIn("EFFETS 5xx", v["line"])
        self.assertEqual(v["isolate"], {"agent": "meta-externalagent"})
        self.assertEqual(view["facets"]["vhost"]["rows"][0]["v"], "boutique.example.com")
        rule = view["actions"][0]
        self.assertIn("meta-externalagent", rule["title"])
        self.assertTrue(any(t["name"] == "Nginx" and "444" in t["code"] for t in rule["tabs"]))
        bots = {(r["cls"], r["fam"]) for r in view["facets"]["bot"]["rows"]}
        self.assertIn(("bot-ai", "Meta"), bots)
        self.assertIn(("bot-social", "Meta"), bots)  # facebookexternalhit : aperçus de liens, classe distincte


class DemoCliTests(unittest.TestCase):
    def test_demo_cli(self):
        out = run("--demo", "--cli")
        self.assertEqual(out.returncode, 2, out.stderr)
        self.assertIn("meta-externalagent", out.stdout)
        self.assertIn("boutique.example.com", out.stdout)
        self.assertIn("502", out.stdout)

    def test_demo_json(self):
        out = run("--demo", "--json")
        data = json.loads(out.stdout)
        self.assertTrue(data["demo"])
        self.assertEqual(data["format"], "vhost_combined")
        self.assertTrue(5000 <= data["totals"]["requests"] <= 15000)
        self.assertEqual(data["sources"][0]["spec"], "incident démo")
        peak = data["peaks"][0]
        self.assertTrue(any("meta-externalagent" in f["label"] for f in peak["findings"]))
        self.assertNotIn("logpeek-demo-", out.stdout)  # aucun chemin temporaire du poste

    def test_demo_export_html_and_temp_cleanup(self):
        before = {d for d in os.listdir(tempfile.gettempdir()) if d.startswith("logpeek-demo-")}
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "demo.html")
            out = run("--demo", "--export", target)
            self.assertEqual(out.returncode, 2, out.stderr)
            with open(target, encoding="utf-8") as fh:
                page = fh.read()
        self.assertIn("Démo, données fictives", page)
        self.assertNotIn("logpeek-demo-", page)
        after = {d for d in os.listdir(tempfile.gettempdir()) if d.startswith("logpeek-demo-")}
        self.assertLessEqual(after, before)  # dossier temporaire supprimé


class HomeServerTests(unittest.TestCase):
    def setUp(self):
        args = cli.build_parser().parse_args(["--no-open"])
        self.workspace = cli.Workspace(args)
        self.server = ReportServer(None, workspace=self.workspace)
        self.port = self.server.port
        self.host = f"127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.server.close_store()
        self.workspace.cleanup()
        self.tmp.cleanup()

    def request(self, method="GET", path="/", headers=None, body=None, host="default"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", self.host if host == "default" else host)
        for name, value in (headers or {}).items():
            conn.putheader(name, value)
        data = body if isinstance(body, bytes) or body is None else body.encode()
        if data is not None:
            conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
        resp = conn.getresponse()
        return resp, resp.read().decode()

    def session(self):
        resp, page = self.request()
        cookie = resp.getheader("Set-Cookie").split(";")[0]
        token = re.search(r'name="csrf" value="([0-9a-f]+)"', page).group(1)
        return cookie, token

    def load(self, kind, value="", cookie=None, token=None, extra=None):
        from urllib.parse import urlencode
        headers = {"Content-Type": "application/x-www-form-urlencoded", **(extra or {})}
        if cookie:
            headers["Cookie"] = cookie
        return self.request("POST", "/load", headers=headers,
                            body=urlencode({"csrf": token or "", "kind": kind, "value": value}))

    def test_home_page_single_field_and_security_headers(self):
        resp, page = self.request()
        self.assertEqual(resp.status, 200)
        self.assertIn("HttpOnly; SameSite=Strict", resp.getheader("Set-Cookie"))
        policy = resp.getheader("Content-Security-Policy")
        self.assertIn("connect-src 'self'", policy)
        self.assertIn("form-action 'self'", policy)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertIn("font-src data:", policy)
        self.assertEqual(page.count('type="text"'), 1)  # un seul geste : un seul champ
        self.assertIn('name="kind" id="kind" value="source"', page)
        self.assertEqual(page.count("btn primary"), 1)
        for gone in ("hcard", "Qu'est-ce qui brûle", "lede"):
            self.assertNotIn(gone, page)
        self.assertEqual(self.request(host="evil.example.com")[0].status, 403)
        self.assertEqual(self.request(path="/export")[0].status, 404)  # rien de chargé : rien à exporter

    def test_load_requires_session_csrf_and_origin(self):
        cookie, token = self.session()
        self.assertEqual(self.load("demo", token=token)[0].status, 403)  # pas de cookie
        self.assertEqual(self.load("demo", cookie=cookie, token="deadbeef")[0].status, 403)
        resp, _ = self.load("demo", cookie=cookie, token=token, extra={"Origin": "http://evil.example.com"})
        self.assertEqual(resp.status, 403)
        resp, _ = self.request("POST", "/load", headers={"Cookie": cookie, "Content-Type": "text/plain"},
                               body=f"csrf={token}&kind=demo")
        self.assertEqual(resp.status, 415)
        self.assertIsNone(self.server.report)

    def test_demo_in_one_click_then_analysis_page(self):
        cookie, token = self.session()
        resp, _ = self.load("demo", cookie=cookie, token=token,
                            extra={"Origin": f"http://127.0.0.1:{self.port}"})
        self.assertEqual((resp.status, resp.getheader("Location")), (303, "/"))
        self.assertTrue(self.server.report["demo"])
        self.server.store.wait_ready(30)
        resp, page = self.request(headers={"Cookie": cookie})
        self.assertEqual(resp.status, 200)
        self.assertIn("Démo, données fictives", page)
        self.assertIn("Quitter la démo", page)
        self.assertIn('id="refresh-form"', page)
        peak = self.server.report["peaks"][0]
        resp, data = self.request(path=f"/api/query?from={peak['start']}&to={peak['end']}",
                                  headers={"Cookie": cookie, "X-Logpeek": "1"})
        self.assertEqual(resp.status, 200)
        self.assertIn("meta-externalagent", json.loads(data)["verdict"]["line"])
        _, home = self.request(path="/accueil", headers={"Cookie": cookie})
        self.assertIn("Revenir à l'analyse", home)

    def test_bad_path_and_bad_ssh_come_back_with_a_message(self):
        cookie, token = self.session()
        resp, _ = self.load("path", "/nonexistent/logs", cookie=cookie, token=token)
        self.assertEqual((resp.status, resp.getheader("Location")), (303, "/accueil"))
        _, page = self.request(path="/accueil", headers={"Cookie": cookie})
        self.assertIn("introuvable", page)
        _, page = self.request(path="/accueil", headers={"Cookie": cookie})
        self.assertNotIn("introuvable", page)  # message affiché une seule fois
        for bad in ("web1:/var/log; rm -rf /", "-oProxyCommand=id:/x", "./local.log", "a:/b " * 9):
            resp, _ = self.load("ssh", bad, cookie=cookie, token=token)
            self.assertEqual(resp.getheader("Location"), "/accueil", bad)
            self.assertIsNone(self.server.report)
        self.load("path", "/dev/null", cookie=cookie, token=token)
        self.assertIsNone(self.server.report)  # ni fichier régulier ni dossier : refusé

    def test_single_field_accepts_the_three_forms(self):
        """``kind=source`` : le serveur reconnaît fichier, dossier ou serveur ; une erreur laisse la saisie en place."""
        path = helpers.write(os.path.join(self.tmp.name, "access.log"), helpers.meta_incident_lines())
        cookie, token = self.session()
        for value in (path, self.tmp.name + "/"):
            self.server.report = None
            self.assertEqual(self.load("source", value, cookie=cookie, token=token)[0].getheader("Location"), "/", value)
            self.assertIsNotNone(self.server.report)
        self.server.report = None
        seen = []
        with mock.patch.object(cli, "run_with_facets", side_effect=lambda a, **k: seen.append(a.sources) or ({"empty": True}, None)):
            self.load("source", "ops@web1:/var/log/nginx/ web2:/var/log/nginx/", cookie=cookie, token=token)
        self.assertEqual(seen, [["ops@web1:/var/log/nginx/", "web2:/var/log/nginx/"]])
        for bad in ("/nonexistent/lo\"gs", "web1:/var/log; rm -rf /", "-oProxyCommand=id:/x", "", "   "):
            self.assertEqual(self.load("source", bad, cookie=cookie, token=token)[0].getheader("Location"), "/accueil", bad)
            _, page = self.request(path="/accueil", headers={"Cookie": cookie})
            self.assertIn('<p class="say err"', page)
            self.assertIn(f'value="{html.escape(bad, quote=True)}"', page)
            self.assertIsNone(self.server.report)

    def test_local_path_loads(self):
        path = helpers.write(os.path.join(self.tmp.name, "access.log"), helpers.meta_incident_lines())
        cookie, token = self.session()
        resp, _ = self.load("path", path, cookie=cookie, token=token)
        self.assertEqual(resp.getheader("Location"), "/")
        self.assertEqual(self.server.report["format"], "vhost_combined")
        self.assertFalse(self.server.report.get("demo"))

    def upload(self, name, data, cookie, token, batch="1/1", **over):
        headers = {"Cookie": cookie, "X-Logpeek": "1", "X-Logpeek-Csrf": token, "X-Logpeek-Name": name,
                   "X-Logpeek-Batch": batch, "Content-Type": "application/octet-stream",
                   "Sec-Fetch-Site": "same-origin", **over}
        headers = {k: v for k, v in headers.items() if v is not None}
        resp, body = self.request("POST", "/upload", headers=headers, body=data)
        return resp.status, json.loads(body)

    def test_upload_checks(self):
        cookie, token = self.session()
        data = ("\n".join(helpers.meta_incident_lines()) + "\n").encode()
        self.assertEqual(self.upload("a.log", data, cookie, token, **{"X-Logpeek": None})[0], 403)
        self.assertEqual(self.upload("a.log", data, cookie, "deadbeef")[0], 403)
        self.assertEqual(self.upload("a.log", data, cookie, token, **{"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.upload("a.log", data, cookie, token, **{"Content-Type": "text/plain"})[0], 415)
        for name in ("../../etc/passwd.log", "a.sh", ".hidden.log", "a b.log", "x.html"):
            status, _ = self.upload(name, data, cookie, token)
            self.assertIn(status, (400,), name)
        self.assertEqual(self.upload("a.log", data, cookie, token, batch="1/99")[0], 400)
        old = server_mod.MAX_UPLOAD
        server_mod.MAX_UPLOAD = 1024
        try:
            self.assertEqual(self.upload("a.log", data, cookie, token)[0], 413)
        finally:
            server_mod.MAX_UPLOAD = old
        self.assertIsNone(self.server.report)

    def test_upload_two_files_then_analysis(self):
        cookie, token = self.session()
        lines = helpers.meta_incident_lines()
        half = len(lines) // 2
        status, body = self.upload("shop.access.log", ("\n".join(lines[:half]) + "\n").encode(), cookie, token, "1/2")
        self.assertEqual((status, body["next"]), (200, None))
        import gzip
        status, body = self.upload("shop.access.log.1.gz", gzip.compress(("\n".join(lines[half:]) + "\n").encode()),
                                   cookie, token, "2/2")
        self.assertEqual((status, body["next"]), (200, "/"), body)
        self.assertEqual(self.server.report["totals"]["requests"], len(lines))
        folder = [d for d in self.workspace.temp if "logpeek-upload-" in d][0]
        self.assertEqual(os.stat(folder).st_mode & 0o777, 0o700)
        for name in os.listdir(folder):
            self.assertEqual(os.stat(os.path.join(folder, name)).st_mode & 0o777, 0o600)
        self.workspace.cleanup()
        self.assertFalse(os.path.exists(folder))


class ZeroEmptyBlockTests(unittest.TestCase):
    def test_home_has_no_placeholder(self):
        page = render_home(nonce="n", csrf="t")
        self.assertNotIn("—", page)
        self.assertNotIn("undefined", page)
        self.assertIn('<p class="say" id="status" role="status" aria-live="polite"></p>', page)

    def test_analysis_markup_has_no_placeholder_and_js_hides_empty_blocks(self):
        _, report, store = helpers.build_store(demo.generate())
        store.close()
        report["demo"] = True
        page = render(report, nonce="n", toolbar={"csrf": "t", "live": False, "home": True, "reload": True})
        self.assertNotIn("—", visible_markup(page))
        self.assertNotIn("vhost_combined</span>", page)  # jargon de format : au survol seulement
        self.assertIn("3 sites", page)
        from logpeek import render_html
        js = render_html._JS
        self.assertIn('if (!(data.rows || []).length) return null;', js)  # facette vide : pas de carte
        self.assertIn('if (x === null || x === undefined) return "";', js)  # pas de « — » dans les lignes
        self.assertIn('const ratio = k.ratio_label && !k.ratio_label.startsWith("—") ? k.ratio_label : "";', js)
        self.assertNotIn('el("div", "empty", "—")', js)

    @unittest.skipUnless(shutil.which("node"), "node indisponible")
    def test_facet_grid_never_leaves_a_hole(self):
        from logpeek import render_html
        js = render_html._JS
        code = js[js.index("function facetSpans"):js.index("function renderFacets()")]
        ids = ["bot", "status", "vhost", "uri", "ip"]
        subsets = [[d for k, d in enumerate(ids) if mask >> k & 1] for mask in range(1, 32)]
        out = subprocess.run(["node", "-e", f"{code}; console.log(JSON.stringify({json.dumps(subsets)}.map(facetSpans)))"],
                             capture_output=True, text=True, timeout=30)
        for cards, spans in zip(subsets, json.loads(out.stdout)):
            self.assertEqual(len(cards), len(spans), cards)
            edge = 0
            for width in spans:  # chaque rang fait exactement 12 colonnes
                edge += width
                self.assertLessEqual(edge, 12, (cards, spans))
                edge %= 12
            self.assertEqual(edge, 0, (cards, spans))
        self.assertEqual(json.loads(out.stdout)[-1], [5, 3, 4, 8, 4])


if __name__ == "__main__":
    unittest.main()
