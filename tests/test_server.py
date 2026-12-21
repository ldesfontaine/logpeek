import http.client
import re
import threading
import unittest

from test_render import hostile_report
from logpeek.server import ReportServer


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.reloads = 0

        def reload():
            self.reloads += 1
            return hostile_report()

        self.server = ReportServer(hostile_report(), reload)
        self.port = self.server.port
        self.host = f"127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def request(self, method="GET", path="/", host="default", headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        host = self.host if host == "default" else host
        if host is not None:
            conn.putheader("Host", host)
        for name, value in (headers or {}).items():
            conn.putheader(name, value)
        data = body.encode() if body is not None else None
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

    def test_listens_on_loopback_only(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_page_headers_and_csp_nonce(self):
        resp, page = self.request()
        self.assertEqual(resp.status, 200)
        policy = resp.getheader("Content-Security-Policy")
        nonce = re.search(r"script-src 'nonce-([^']+)'", policy).group(1)
        self.assertIn(f'<script nonce="{nonce}">', page)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertIn("default-src 'none'", policy)
        self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.getheader("Cache-Control"), "no-store")
        self.assertIn("HttpOnly; SameSite=Strict", resp.getheader("Set-Cookie"))
        _, page2 = self.request()
        self.assertNotIn(f'nonce="{nonce}"', page2)  # nonce renouvelé
        self.assertNotIn("<script>alert(1)</script>", page)

    def test_host_header_checked(self):
        for host in ("evil.example.com", f"evil.example.com:{self.port}", "127.0.0.1", None):
            resp, _ = self.request(host=host)
            self.assertEqual(resp.status, 403, host)
        resp, _ = self.request(host=f"localhost:{self.port}")
        self.assertEqual(resp.status, 200)

    def test_refresh_requires_csrf_session_and_origin(self):
        cookie, token = self.session()
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        resp, _ = self.request("POST", "/refresh", headers=form, body=f"csrf={token}")
        self.assertEqual(resp.status, 403)  # pas de cookie
        resp, _ = self.request("POST", "/refresh", headers={**form, "Cookie": cookie}, body="csrf=deadbeef")
        self.assertEqual(resp.status, 403)
        resp, _ = self.request("POST", "/refresh", headers={**form, "Cookie": cookie,
                                                            "Origin": "http://evil.example.com"}, body=f"csrf={token}")
        self.assertEqual(resp.status, 403)
        resp, _ = self.request("POST", "/refresh", headers={"Content-Type": "text/plain", "Cookie": cookie},
                               body=f"csrf={token}")
        self.assertEqual(resp.status, 415)
        resp, _ = self.request("POST", "/refresh", headers={**form, "Cookie": cookie}, body="x" * 5000)
        self.assertEqual(resp.status, 413)
        self.assertEqual(self.reloads, 0)
        resp, _ = self.request("POST", "/refresh", headers={**form, "Cookie": cookie,
                                                            "Origin": f"http://127.0.0.1:{self.port}"},
                               body=f"csrf={token}")
        self.assertEqual(resp.status, 303)
        self.assertEqual(self.reloads, 1)

    def test_export_is_redacted(self):
        resp, page = self.request(path="/export")
        self.assertEqual(resp.status, 200)
        self.assertIn("attachment", resp.getheader("Content-Disposition"))
        self.assertNotIn("/home/", page)
        self.assertNotIn("csrf", page)

    def test_unknown_routes(self):
        self.assertEqual(self.request(path="/etc/passwd")[0].status, 404)
        self.assertEqual(self.request("POST", "/analyze", body="")[0].status, 404)


if __name__ == "__main__":
    unittest.main()
