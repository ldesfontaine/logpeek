"""GET /api/query et /api/values (P0-4) : Host, cookie SameSite=Strict, Sec-Fetch-Site, X-Logpeek, 400/403/413/503,
fuzz sans 500 ; export avec cube figé ; parcours « 3 clics » Meta jusqu'à la règle copiée."""

import http.client
import json
import random
import re
import threading
import unittest
from urllib.parse import quote

import helpers
from logpeek.facets import FacetStore
from logpeek.server import ReportServer


class ApiCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records, cls.report, cls.store = helpers.build_store(helpers.meta_incident_lines())

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def setUp(self):
        self.server = ReportServer(self.report, None, store=self.store)
        self.port = self.server.port
        self.host = f"127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        resp, _ = self.request("/")
        self.cookie = resp.getheader("Set-Cookie").split(";")[0]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def request(self, path, headers=None, host="default"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        host = self.host if host == "default" else host
        if host is not None:
            conn.putheader("Host", host)
        for name, value in (headers or {}).items():
            conn.putheader(name, value)
        conn.endheaders()
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp, body

    def api(self, qs="", **extra):
        headers = {"Cookie": self.cookie, "X-Logpeek": "1", "Sec-Fetch-Site": "same-origin", **extra}
        headers = {k: v for k, v in headers.items() if v is not None}
        resp, body = self.request("/api/query?" + qs, headers)
        return resp, json.loads(body)


class ApiSecurityTests(ApiCase):
    def test_ok_same_origin(self):
        resp, data = self.api()
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Content-Type"), "application/json; charset=utf-8")
        self.assertEqual(resp.getheader("Cache-Control"), "no-store")
        self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
        self.assertIsNone(resp.getheader("Access-Control-Allow-Origin"))
        self.assertIn("default-src 'none'", resp.getheader("Content-Security-Policy"))
        self.assertIn("verdict", data)
        resp, _ = self.api(**{"Sec-Fetch-Site": "none"})
        self.assertEqual(resp.status, 200)
        resp, _ = self.api(**{"Sec-Fetch-Site": None})  # client hors navigateur : X-Logpeek + cookie suffisent
        self.assertEqual(resp.status, 200)

    def test_cross_site_is_refused(self):
        for site in ("cross-site", "same-site", "evil"):
            resp, data = self.api(**{"Sec-Fetch-Site": site})
            self.assertEqual(resp.status, 403, site)
        resp, data = self.api(**{"X-Logpeek": None})
        self.assertEqual(resp.status, 403)
        self.assertIn("X-Logpeek", data["error"])
        resp, _ = self.api(**{"X-Logpeek": "0"})
        self.assertEqual(resp.status, 403)
        resp, _ = self.api(Cookie=None)
        self.assertEqual(resp.status, 403)
        resp, _ = self.api(Cookie=f"logpeek_session_{self.port}=forged")
        self.assertEqual(resp.status, 403)

    def test_host_is_checked(self):
        headers = {"Cookie": self.cookie, "X-Logpeek": "1"}
        for host in ("evil.example.com", f"evil.example.com:{self.port}", "127.0.0.1", None):
            resp, _ = self.request("/api/query", headers, host=host)
            self.assertEqual(resp.status, 403, host)
        resp, _ = self.request("/api/query", headers, host=f"localhost:{self.port}")
        self.assertEqual(resp.status, 200)

    def test_bad_params_400_long_413(self):
        for qs in ("evil=1", "status=7xx", "ip=nope", "top=99", "vhost=" + quote("a\x00b"), "cls=robot"):
            resp, data = self.api(qs)
            self.assertEqual(resp.status, 400, qs)
            self.assertNotIn("/home", data["error"])
        resp, _ = self.api("q=" + "a" * 5000)
        self.assertEqual(resp.status, 413)
        resp, _ = self.api("fam=Inexistante")
        self.assertEqual(resp.status, 400)

    def test_fuzz_never_500(self):
        rnd = random.Random(7)
        keys = ["vhost", "no_vhost", "cls", "fam", "agent", "status", "ip", "uri", "from", "to", "q", "net", "top",
                "facets", "method", "zz", "no_", "%00"]
        alphabet = "ab/%&=+*?.:-_[]{}'\";$\\<>01259 x"
        for _ in range(250):
            qs = "&".join(f"{rnd.choice(keys)}={''.join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 10)))}"
                          for _ in range(rnd.randint(0, 5)))
            resp, body = self.request("/api/query?" + qs.replace(" ", "+").replace("#", "%23"),
                                      {"Cookie": self.cookie, "X-Logpeek": "1"})
            self.assertIn(resp.status, (200, 400, 413), qs)
            json.loads(body)

    def test_values(self):
        headers = {"Cookie": self.cookie, "X-Logpeek": "1"}
        resp, body = self.request("/api/values?facet=vhost&prefix=sh", headers)
        self.assertEqual(json.loads(body)["values"], ["shop.example.com"])
        resp, _ = self.request("/api/values?facet=vhost&prefix=sh", {"Cookie": self.cookie})
        self.assertEqual(resp.status, 403)
        resp, _ = self.request("/api/values?facet=nope&prefix=a", headers)
        self.assertEqual(resp.status, 400)
        resp, _ = self.request("/api/values?facet=vhost&prefix=a&extra=1", headers)
        self.assertEqual(resp.status, 400)

    def test_page_allows_fetch_to_self_only(self):
        resp, page = self.request("/")
        policy = resp.getheader("Content-Security-Policy")
        self.assertIn("connect-src 'self'", policy)
        self.assertIn('"mode":"live"', page.decode())

    def test_export_with_frozen_cube(self):
        resp, page = self.request("/export?vhost=shop.example.com")
        self.assertEqual(resp.status, 200)
        policy = resp.getheader("Content-Security-Policy")
        self.assertIn("connect-src 'none'", policy)
        text = page.decode()
        data = json.loads(re.search(r'id="lp-data">(.*?)</script>', text, re.S).group(1))
        self.assertEqual(data["_ui"]["mode"], "export")
        self.assertLessEqual(len(json.dumps(data["_ui"]["cube"])), 2 * 1024 * 1024)
        self.assertEqual(data["_ui"]["view"]["totals"]["n"],
                         sum(1 for r in self.records if r[2] == "shop.example.com"))
        self.assertIn("instantané de la vue exportée", text)
        self.assertNotIn("fbclid", text)
        self.assertNotIn("csrf", text)


class NotReadyTests(unittest.TestCase):
    def serve(self, store):
        server = ReportServer(helpers_report(), None, store=store)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
        conn.request("GET", "/", headers={"Host": f"127.0.0.1:{server.port}"})
        resp = conn.getresponse()
        resp.read()
        cookie = resp.getheader("Set-Cookie").split(";")[0]
        conn.request("GET", "/api/query", headers={"Host": f"127.0.0.1:{server.port}", "Cookie": cookie,
                                                   "X-Logpeek": "1"})
        resp = conn.getresponse()
        out = resp.status, json.loads(resp.read())
        conn.close()
        server.shutdown()
        server.server_close()
        return out

    def test_503_while_building(self):
        store = FacetStore()
        try:
            status, data = self.serve(store)
            self.assertEqual(status, 503)
            self.assertIn("progress", data)
            self.assertFalse(data["failed"])
        finally:
            store.close()

    def test_503_disabled_without_store(self):
        status, data = self.serve(None)
        self.assertEqual(status, 503)
        self.assertTrue(data["disabled"])


def helpers_report():
    from logpeek.analyzer import analyze
    from logpeek.formats import parse_vhost_combined
    records = [parse_vhost_combined(line, "web1")[0] for line in helpers.spike_lines(vhost=True)]
    return analyze(records, sources=helpers.SOURCES, window={"last": None}, fmt="vhost_combined", tz=3600)


class ThreeClicksMetaTests(ApiCase):
    """Acceptation P0-7 n° 2 : vhost → Meta → 5xx → ``c``, et la commande copiée est valide."""

    def test_three_clicks_to_valid_nginx_rule(self):
        peak = self.report["peaks"][0]
        base = f"from={peak['start']}&to={peak['end']}"
        _, view = self.api(base)  # accueil : pire pic pré-sélectionné (D9)
        self.assertIn("meta-externalagent", view["verdict"]["line"])
        self.assertTrue(view["verdict"]["line"].startswith("CAUSE crawl Meta"))
        self.assertIn("EFFETS 5xx", view["verdict"]["line"])
        self.assertEqual(view["facets"]["vhost"]["rows"][0]["v"], "shop.example.com")
        # clic 1 : vhost
        _, view = self.api(base + "&vhost=shop.example.com")
        fams = [r["fam"] for r in view["facets"]["bot"]["rows"]]
        self.assertEqual(fams[0], "Meta")
        # clic 2 : famille Meta (une famille, deux classes)
        _, view = self.api(base + "&vhost=shop.example.com&fam=Meta")
        classes = {r["v"]: r["cls"] for r in view["facets"]["bot"]["rows"] if r["fam"] == "Meta"}
        self.assertEqual(classes.get("meta-externalagent"), "bot-ai")
        self.assertEqual(classes.get("facebookexternalhit"), "bot-social")
        self.assertIn("502", [r["v"] for r in view["facets"]["status"]["rows"]])
        ids = [a["id"] for a in view["actions"]]
        self.assertIn("block-ua-meta_externalagent", ids)  # bot-ai : 444
        self.assertIn("limit-ua-meta", ids)  # bot-social : ralenti (429), pas bloqué
        limit = next(a for a in view["actions"] if a["id"] == "limit-ua-meta")
        self.assertIn("limit_req_status 429;", next(t["code"] for t in limit["tabs"] if t["name"] == "Nginx"))
        self.assertIn("aperçus", limit["warning"])
        # clic 3 : 5xx → action principale
        _, view = self.api(base + "&vhost=shop.example.com&fam=Meta&status=5xx")
        self.assertEqual(view["totals"]["cls"][3], view["totals"]["n"])
        primary = view["actions"][0]
        self.assertTrue(primary["primary"])
        block = primary
        self.assertEqual(block["id"], "block-ua-meta_externalagent")
        nginx = next(t["code"] for t in block["tabs"] if t["name"] == "Nginx")
        self.assertIn('"~*meta\\-externalagent" 1;', nginx)
        self.assertIn("return 444;", nginx)
        self.assertNotIn("facebookexternalhit", nginx)  # D4 : jamais bloqué avec meta-externalagent
        self.assertEqual(nginx.count("{"), nginx.count("}"))
        self.assertIn("nginx -t && systemctl reload nginx", block["reload"])
        self.assertIn("curl", block["test"])


if __name__ == "__main__":
    unittest.main()
