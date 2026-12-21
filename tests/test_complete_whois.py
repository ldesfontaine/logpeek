"""``GET /api/complete`` (chemins façon shell) et ``GET /api/whois`` (RDAP à la demande) : logique et sécurité."""

import http.client
import io
import json
import os
import re
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock
from urllib.parse import quote

import helpers
from logpeek import cli, demo, whois
from logpeek.complete import LIMIT, complete, is_log_name
from logpeek.server import ReportServer
from logpeek.whois import InvalidIP, NoRecord, Whois

RIPE = {  # forme réelle d'une réponse RIPE : mainteneur (« individual ») avant l'organisation
    "startAddress": "57.141.0.0", "endAddress": "57.141.255.255", "name": "FB-BLOCK", "country": "IE",
    "entities": [
        {"handle": "fb-mnt", "roles": ["registrant"],
         "vcardArray": ["vcard", [["fn", {}, "text", "fb-mnt"], ["kind", {}, "text", "individual"]]]},
        {"handle": "ORG-FIL7-RIPE", "roles": ["registrant"],
         "vcardArray": ["vcard", [["fn", {}, "text", "Meta Platforms Ireland Limited"], ["kind", {}, "text", "org"]]]}]}
ARIN = {  # ARIN : pas de « country », pays en dernière ligne de l'adresse
    "startAddress": "8.8.8.0", "endAddress": "8.8.8.255", "name": "GOGL", "arin_originas0_originautnums": [15169],
    "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [
        ["fn", {}, "text", "Google LLC"], ["kind", {}, "text", "org"],
        ["adr", {"label": "1600 Amphitheatre Parkway\nMountain View\nCA\nUnited States"}, "text", [""] * 7]]]}]}


class CompleteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        for folder in ("nginx", "nginx-old", "apache2", ".cache"):
            os.mkdir(os.path.join(self.root, folder))
        for name in ("access.log", "access.log.10.gz", "access.log.2.gz", "error.log", "notes.txt", "photo.png",
                     "site.tar.gz", "access_log", ".hidden.log"):
            helpers.write(os.path.join(self.root, name), ["x"])

    def tearDown(self):
        self.tmp.cleanup()

    def names(self, prefix):
        return [i["name"] for i in complete(prefix)["items"]]

    def test_folders_first_then_logs_in_natural_order(self):
        self.assertEqual(self.names(self.root + "/"), [
            "apache2/", "nginx/", "nginx-old/", "access.log", "access.log.2.gz", "access.log.10.gz", "access_log",
            "error.log", "notes.txt"])
        self.assertEqual(self.names(self.root + "/."), [".cache/", ".hidden.log"])  # cachés : seulement si demandés

    def test_common_prefix_like_bash(self):
        self.assertEqual(complete(self.root + "/ng")["common"], self.root + "/nginx")
        self.assertEqual(complete(self.root + "/ap")["common"], self.root + "/apache2/")
        self.assertEqual(complete(self.root + "/err")["common"], self.root + "/error.log")
        self.assertEqual(complete(self.root + "/zzz"), {"prefix": self.root + "/zzz", "common": self.root + "/zzz",
                                                        "items": [], "more": 0})
        self.assertEqual(complete(self.root + "/NGINX-")["common"], self.root + "/nginx-old/")  # casse ignorée

    def test_home_and_relative(self):
        with mock.patch.dict(os.environ, {"HOME": self.root}):
            self.assertEqual(complete("~")["common"], "~/")
            self.assertEqual([i["path"] for i in complete("~/ng")["items"]], ["~/nginx/", "~/nginx-old/"])
        old = os.getcwd()
        os.chdir(self.root)
        try:
            self.assertEqual([i["path"] for i in complete("ap")["items"]], ["apache2/"])
            self.assertEqual([i["path"] for i in complete("./ap")["items"]], ["./apache2/"])
            self.assertEqual([i["path"] for i in complete("nginx/../err")["items"]], ["nginx/../error.log"])
        finally:
            os.chdir(old)

    def test_bounded_to_30_but_common_prefix_covers_everything(self):
        many = os.path.join(self.root, "nginx")
        for k in range(45):
            helpers.write(os.path.join(many, f"site{k}.log"), ["x"])
        found = complete(many + "/")
        self.assertEqual((len(found["items"]), found["more"]), (LIMIT, 15))
        self.assertEqual(LIMIT, 30)
        self.assertEqual(found["common"], many + "/site")

    def test_never_raises(self):
        os.symlink("/nonexistent", os.path.join(self.root, "dead.log"))
        os.symlink("loop.log", os.path.join(self.root, "loop.log"))
        os.mkfifo(os.path.join(self.root, "pipe.log"))
        open(os.path.join(os.fsencode(self.root), b"bad\xff.log"), "w").close()
        open(os.path.join(self.root, "evil\u202egol.log"), "w").close()
        listed = self.names(self.root + "/")
        for name in ("dead.log", "loop.log", "pipe.log"):
            self.assertNotIn(name, listed)
        self.assertFalse(any("bad" in n or "evil" in n for n in listed))
        json.dumps(complete(self.root + "/"), ensure_ascii=False).encode()
        for prefix in ("/nonexistent/x", "\0", "/a\0b/", "x" * 5000, "~nobody-here", "~nobody-here/", "//", "$(id)",
                       "`id`", "; ls", self.root + "/access.log/", "\udcff/"):
            self.assertIsInstance(complete(prefix)["items"], list, prefix[:20])

    @unittest.skipIf(os.geteuid() == 0, "root lit tout")
    def test_unreadable_entries_are_ignored(self):
        folder, file = os.path.join(self.root, "nginx"), os.path.join(self.root, "error.log")
        os.chmod(folder, 0)
        os.chmod(file, 0)
        try:
            listed = self.names(self.root + "/")
            self.assertNotIn("nginx/", listed)
            self.assertNotIn("error.log", listed)
            self.assertEqual(complete(folder + "/")["items"], [])
        finally:
            os.chmod(folder, 0o700)

    def test_empty_prefix_offers_only_existing_log_folders(self):
        for item in complete("")["items"]:
            self.assertTrue(os.path.isdir(item["path"]))

    def test_log_names(self):
        for name in ("a.log", "a.log.1", "a.log-20261219", "a.gz", "a.txt", "access_log", "ssl_access.1"):
            self.assertTrue(is_log_name(name), name)
        for name in ("a.png", "id_rsa", "backup.tar.gz", "access.php", "passwd"):
            self.assertFalse(is_log_name(name), name)


class WhoisTests(unittest.TestCase):
    def service(self, answer=RIPE, **kw):
        self.calls = []

        def fetch(ip, deadline):
            self.calls.append(str(ip))
            if isinstance(answer, Exception):
                raise answer
            return answer, "rdap.db.ripe.net"
        return Whois(fetch, **kw)

    def test_private_and_reserved_never_reach_the_network(self):
        service = self.service()
        for ip in ("10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1", "::1", "169.254.1.1", "fe80::1", "fd00::1",
                   "100.64.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "ff02::1", "240.0.0.1", "::",
                   "::ffff:10.0.0.1", "::ffff:127.0.0.1"):
            found = service.lookup(ip)
            self.assertEqual((found["state"], found["org"]), ("private", "Réseau privé / local"), ip)
        for ip in ("192.0.2.1", "198.51.100.7", "203.0.113.9", "2001:db8::1"):
            self.assertEqual(service.lookup(ip)["state"], "doc", ip)
        self.assertEqual(self.calls, [])

    def test_strict_ip_validation(self):
        service = self.service()
        for bad in ("", "1.2.3", "1.2.3.4/24", "example.com", " 8.8.8.8", "8.8.8.8\n", "fe80::1%eth0", "010.1.1.1",
                    "8.8.8.8/../x", "1" * 99, "134744072"):
            with self.assertRaises(InvalidIP, msg=bad):
                service.lookup(bad)
        self.assertEqual(self.calls, [])

    def test_public_ip_is_asked_once(self):
        service = self.service()
        found = service.lookup("57.141.0.5")
        self.assertEqual({k: found[k] for k in ("state", "org", "country", "range", "source")},
                         {"state": "public", "org": "Meta Platforms Ireland Limited", "country": "IE",
                          "range": "57.141.0.0/16", "source": "rdap.db.ripe.net"})
        for _ in range(5):
            self.assertEqual(service.lookup("57.141.0.5"), found)
        self.assertEqual(self.calls, ["57.141.0.5"])

    def test_simultaneous_clicks_share_one_request(self):
        gate, calls = threading.Event(), []

        def fetch(ip, deadline):
            calls.append(ip)
            gate.wait(2)
            return RIPE, "rdap.db.ripe.net"
        service, out = Whois(fetch), []
        threads = [threading.Thread(target=lambda: out.append(service.lookup("8.8.4.4")["state"])) for _ in range(6)]
        for t in threads:
            t.start()
        time.sleep(0.05)
        gate.set()
        for t in threads:
            t.join()
        self.assertEqual((out, len(calls)), (["public"] * 6, 1))

    def test_total_delay_is_bounded(self):
        service = Whois(lambda ip, deadline: time.sleep(1.5), timeout=0.2)
        start = time.monotonic()
        found = service.lookup("8.8.8.8")
        self.assertLess(time.monotonic() - start, 1)
        self.assertEqual((found["state"], found["org"]), ("unavailable", "Indisponible"))
        self.assertEqual(whois.TIMEOUT, 2.5)

    def test_errors_are_clean_and_retried_later_only(self):
        for error in (OSError("/srv/secret"), ValueError("json"), TimeoutError(), NoRecord(), KeyError("x")):
            service = self.service(error)
            found = service.lookup("8.8.8.8")
            self.assertEqual((found["state"], found["org"]), ("unavailable", "Indisponible"))
            self.assertNotIn("secret", json.dumps(found))
            service.lookup("8.8.8.8")
            self.assertEqual(len(self.calls), 1, error)
        service = self.service(OSError())
        with mock.patch.object(whois, "RETRY_AFTER", -1.0):
            service.lookup("8.8.8.8")
        service.lookup("8.8.8.8")
        self.assertEqual(len(self.calls), 2)

    def test_cache_is_bounded(self):
        service = self.service()
        with mock.patch.object(whois, "MAX_CACHE", 5):
            for k in range(12):
                service.lookup(f"8.8.8.{k}")
        self.assertEqual(len(service._cache), 5)

    def test_parse_real_shapes_and_hostile_data(self):
        found = whois.parse_rdap(ARIN)
        self.assertEqual((found["org"], found["country"], found["range"], found["asn"]),
                         ("Google LLC", "US", "8.8.8.0/24", "AS15169"))
        free = {"startAddress": "88.160.0.0", "endAddress": "88.165.149.255", "name": "FR-PROXAD-ADSL",
                "remarks": [{"description": ["Proxad / Free SAS", "Freebox"]}], "country": "FR"}
        self.assertEqual(whois.parse_rdap(free)["org"], "Proxad / Free SAS")
        self.assertEqual(whois.parse_rdap(free)["range"], "88.160.0.0 – 88.165.149.255")
        self.assertEqual(whois.parse_rdap({"name": "A\x1b[31m\u202eB" + "x" * 500})["org"][:7], "A [31m ")
        self.assertLessEqual(len(whois.parse_rdap({"name": "x" * 5000})["org"]), 90)
        with self.assertRaises(NoRecord):
            whois.parse_rdap({"startAddress": "0.0.0.0", "endAddress": "255.255.255.255", "name": "IANA-BLK"})
        for junk in ({"entities": 3}, {"entities": [None, {"vcardArray": [1]}, {"roles": None, "vcardArray": ["v", [[]]]}]},
                     {"startAddress": [], "name": 4}, {}):
            with self.assertRaises(NoRecord):
                whois.parse_rdap(junk)

    def test_fetch_https_size_and_redirects(self):
        seen = []

        class Response(io.BytesIO):
            url = "https://rdap.arin.net/registry/ip/8.8.8.8"

        def opener(body):
            fake = mock.Mock()
            fake.open = lambda request, timeout: (seen.append((request.full_url, dict(request.header_items()), timeout)),
                                                  Response(body))[1]
            return mock.patch.object(urllib.request, "build_opener", return_value=fake)
        ip = whois.parse_ip("8.8.8.8")
        with opener(json.dumps(ARIN).encode()):
            data, host = whois.fetch_rdap(ip, time.monotonic() + 2.5)
        self.assertEqual((data["name"], host), ("GOGL", "rdap.arin.net"))
        url, headers, timeout = seen[0]
        self.assertEqual(url, "https://rdap.arin.net/registry/ip/8.8.8.8")
        self.assertLessEqual(timeout, 2.5)
        self.assertEqual(headers["User-agent"], "rdap-client")  # rien sur le poste ni sur l'outil
        with opener(b"[" + b" " * (whois.MAX_BYTES + 1)), self.assertRaises(ValueError):
            whois.fetch_rdap(ip, time.monotonic() + 2.5)
        with self.assertRaises(TimeoutError):
            whois.fetch_rdap(ip, time.monotonic() - 1)
        handler, request = whois._Redirect(), urllib.request.Request(url)
        ok = handler.redirect_request(request, None, 302, "", {}, "https://rdap.db.ripe.net/ip/8.8.8.8")
        self.assertEqual(ok.full_url, "https://rdap.db.ripe.net/ip/8.8.8.8")
        for bad in ("http://rdap.db.ripe.net/ip/8.8.8.8", "https://evil.example.com/", "https://127.0.0.1/",
                    "https://rdap.arin.net.evil.example.com/", "https://rdap.arin.net:8443/", "file:///etc/passwd",
                    "https://u:p@rdap.arin.net/"):
            with self.assertRaises(urllib.error.URLError, msg=bad):
                handler.redirect_request(request, None, 302, "", {}, bad)

    def test_demo_covers_every_ip_without_network(self):
        service = self.service()
        ips = {line.split(":443 ", 1)[1].split(" ", 1)[0] for line in demo.generate()}
        for ip in ips:
            found = service.lookup(ip, demo=demo.whois)
            self.assertEqual(found["state"], "demo", ip)
            self.assertIn("fictive", found["detail"])
        self.assertEqual(service.lookup("203.0.113.14", demo=demo.whois)["org"], "Meta Platforms, Inc.")
        self.assertEqual(service.lookup("8.8.8.8", demo=demo.whois)["state"], "unavailable")
        self.assertEqual(self.calls, [])


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.workspace = cli.Workspace(cli.build_parser().parse_args(["--no-open"]))
        self.server = ReportServer({"demo": False}, workspace=self.workspace)
        self.calls = []

        def fetch(ip, deadline):
            self.calls.append(str(ip))
            return RIPE, "rdap.db.ripe.net"
        self.server.whois = Whois(fetch)
        self.port = self.server.port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.cookie = f"{self.server.cookie_name}={self.server.new_session()}"
        self.tmp = tempfile.TemporaryDirectory()
        os.mkdir(os.path.join(self.tmp.name, "nginx"))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def get(self, path, host=None, method="GET", **over):
        headers = {"Host": host or f"127.0.0.1:{self.port}", "Cookie": self.cookie, "X-Logpeek": "1",
                   "Sec-Fetch-Site": "same-origin", **over}
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, headers={k: v for k, v in headers.items() if v is not None})
        resp = conn.getresponse()
        body = resp.read().decode()
        conn.close()
        return resp, (json.loads(body) if body.startswith("{") else body)

    def test_both_endpoints_share_the_api_guards(self):
        for path in ("/api/complete?prefix=" + quote(self.tmp.name + "/"), "/api/whois?ip=57.141.0.5"):
            resp, _ = self.get(path)
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.getheader("Cache-Control"), "no-store")
            self.assertIsNone(resp.getheader("Access-Control-Allow-Origin"))
            self.calls.clear()
            self.server.whois._cache.clear()
            refused = [{"X-Logpeek": None}, {"X-Logpeek": "0"}, {"Cookie": None}, {"Cookie": "logpeek_session=x"},
                       {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
                       {"host": "evil.example.com"}, {"host": f"evil.example.com:{self.port}"}]
            for over in refused:
                resp, body = self.get(path, **over)
                self.assertEqual(resp.status, 403, over)
                self.assertNotIn("items", body)
            self.assertEqual(self.get(path, method="POST")[0].status, 404)
            self.assertEqual(self.calls, [])  # refus avant toute requête sortante

    def test_complete_lists_and_validates(self):
        _, data = self.get("/api/complete?prefix=" + quote(self.tmp.name + "/ng"))
        self.assertEqual(data["items"], [{"path": self.tmp.name + "/nginx/", "name": "nginx/", "dir": True}])
        self.assertEqual(self.get("/api/complete?prefix=")[0].status, 200)
        for qs in ("", "?ip=1", "?prefix=a&prefix=b", "?prefix=a&x=1", "?prefix=%ff"):
            self.assertEqual(self.get("/api/complete" + qs)[0].status, 400, qs)
        self.assertEqual(self.get("/api/complete?prefix=" + "a" * 5000)[0].status, 413)

    def test_whois_answers_validates_and_blocks_private(self):
        _, data = self.get("/api/whois?ip=57.141.0.5")
        self.assertEqual(data["org"], "Meta Platforms Ireland Limited")
        self.assertEqual(self.calls, ["57.141.0.5"])
        _, data = self.get("/api/whois?ip=192.168.0.12")
        self.assertEqual(data["org"], "Réseau privé / local")
        for bad in ("nope", "10.0.0.0/8", "", "1.1.1.1&ip=2.2.2.2"):
            self.assertEqual(self.get("/api/whois?ip=" + bad)[0].status, 400, bad)
        self.assertEqual(self.calls, ["57.141.0.5"])

    def test_nothing_is_asked_until_someone_clicks(self):
        _, report, store = helpers.build_store(helpers.meta_incident_lines())
        try:
            self.server.report, self.server.store = report, store
            _, page = self.get("/")
            self.assertIn('"whois":true', page)
            self.get("/api/query")
            _, export = self.get("/export")
            self.assertIn('"whois":false', export)
            self.assertIn("connect-src &#x27;none&#x27;", export)
            self.assertEqual(self.calls, [])
        finally:
            store.close()
            self.server.store = None

    def test_availability(self):
        self.server.report = None  # accueil : rien à identifier
        self.assertEqual(self.get("/api/whois?ip=8.8.8.8")[0].status, 404)
        self.server.workspace = None  # serveur sans accueil : aucun accès au disque
        self.assertEqual(self.get("/api/complete?prefix=/")[0].status, 404)

    def test_stable_port_then_random(self):
        """Même origine d'un lancement à l'autre : sans elle, ``localStorage`` (récents) serait vide à chaque fois."""
        with mock.patch.object(cli, "DEFAULT_PORT", self.port):  # port déjà pris par le serveur de ce test
            other = cli._listen(None, port=0)
        self.assertNotEqual(other.port, self.port)
        free = other.port
        other.server_close()
        with mock.patch.object(cli, "DEFAULT_PORT", free):
            again = cli._listen(None, port=0)
        self.assertEqual(again.port, free)
        again.server_close()

    def test_recents_stay_out_of_analysis_and_export(self):
        from logpeek import render_html
        self.assertIn("localStorage", render_html._HOME_JS)
        self.assertNotIn("localStorage", render_html._JS)
        self.assertIsNone(re.search(r"data-cwd=\"/", render_html.render_home(nonce="n", csrf="t")))


if __name__ == "__main__":
    unittest.main()
