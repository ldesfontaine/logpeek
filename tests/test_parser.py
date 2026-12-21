import unittest

import helpers  # noqa: F401
from logpeek.parser import (FormatError, compile_custom, detect, parse_clf_time, parse_combined, parse_json,
                            parse_vhost_combined, vhost_from_filename)


class ParserTests(unittest.TestCase):
    def test_combined(self):
        rec, tz = parse_combined(helpers.clf("203.0.113.5", 2, 11, "POST", "/wp-login.php?a=1", 401), "n1")
        self.assertEqual(rec[1:], ("n1", "—", "203.0.113.5", "POST", "/wp-login.php?…", 401, helpers.UA))
        self.assertEqual(tz, 3600)
        self.assertEqual(rec[0], parse_clf_time("19/Dec/2026:14:02:11 +0100")[0])

    def test_common_format_without_referer(self):
        rec, _ = parse_combined('192.0.2.1 - bob [19/Dec/2026:14:02:11 +0000] "GET / HTTP/1.0" 304 -', "n")
        self.assertEqual((rec[3], rec[6], rec[7]), ("192.0.2.1", 304, "-"))

    def test_vhost_combined(self):
        rec, _ = parse_vhost_combined(helpers.clf("2001:db8::1", 5, vhost="Shop.Example.com", status=502), "n")
        self.assertEqual((rec[2], rec[3], rec[6]), ("shop.example.com", "2001:db8::1", 502))
        self.assertIsNone(parse_vhost_combined(helpers.clf("192.0.2.1", 5), "n"))
        self.assertIsNone(parse_combined(helpers.clf("192.0.2.1", 5, vhost="a.example.com"), "n"))

    def test_escaped_quotes(self):
        line = '192.0.2.1 - - [19/Dec/2026:14:02:11 +0100] "GET /a HTTP/1.1" 200 1 "-" "x \\"quoted\\" y"'
        self.assertEqual(parse_combined(line, "n")[0][7], 'x \\"quoted\\" y')

    def test_json_nginx_traefik_caddy(self):
        nginx = ('{"time_iso8601":"2026-12-19T14:02:11+01:00","remote_addr":"192.0.2.9","request":"GET /x?y HTTP/1.1",'
                 '"status":"404","http_user_agent":"curl/8","host":"a.example.com"}')
        rec, _ = parse_json(nginx, "n")
        self.assertEqual(rec[2:], ("a.example.com", "192.0.2.9", "GET", "/x?…", 404, "curl/8"))
        traefik = ('{"ClientHost":"192.0.2.2","RequestHost":"t.example.com","RequestMethod":"POST","RequestPath":"/login",'
                   '"DownstreamStatus":502,"StartUTC":"2026-12-19T13:02:11.123456789Z","request_User-Agent":"ua"}')
        rec, _ = parse_json(traefik, "n")
        self.assertEqual(rec[0], parse_clf_time("19/Dec/2026:14:02:11 +0100")[0])
        self.assertEqual(rec[2:7], ("t.example.com", "192.0.2.2", "POST", "/login", 502))
        caddy = ('{"ts":1797685331.25,"status":200,"request":{"remote_ip":"192.0.2.3","host":"c.example.com:443",'
                 '"method":"GET","uri":"/","headers":{"User-Agent":["Caddy-UA"]}}}')
        rec, _ = parse_json(caddy, "n")
        self.assertEqual(rec[2:], ("c.example.com", "192.0.2.3", "GET", "/", 200, "Caddy-UA"))
        self.assertIsNone(parse_json('{"nope":1}', "n"))
        self.assertIsNone(parse_json("not json", "n"))

    def test_control_chars_are_neutralised(self):
        rec, _ = parse_combined(helpers.clf("192.0.2.1", 1, ua="evil\x1b[31m\u202eua"), "n")
        self.assertNotIn("\x1b", rec[7])
        self.assertNotIn("\u202e", rec[7])

    def test_detect(self):
        self.assertEqual(detect([helpers.clf("192.0.2.1", m) for m in range(5)]), "combined")
        self.assertEqual(detect([helpers.clf("192.0.2.1", m, vhost="a.example.com") for m in range(5)]), "vhost_combined")
        self.assertEqual(detect(['{"remote_addr":"192.0.2.1","time_local":"19/Dec/2026:14:02:11 +0100",'
                                 '"request":"GET / HTTP/1.1","status":200}']), "json")
        self.assertIsNone(detect(["hello", "world"]))

    def test_custom_format(self):
        parse = compile_custom(r"^(?P<time>\S+) (?P<ip>\S+) (?P<method>\S+) (?P<path>\S+) (?P<status>\d+)")
        rec, _ = parse("2026-12-19T14:02:11Z 192.0.2.4 GET /a 503", "n")
        self.assertEqual(rec[3:7], ("192.0.2.4", "GET", "/a", 503))
        with self.assertRaises(FormatError):
            compile_custom(r"(?P<ip>\S+)")
        with self.assertRaises(FormatError):
            compile_custom(r"(?P<ip>")

    def test_vhost_from_filename(self):
        self.assertEqual(vhost_from_filename("boutique.example.com.access.log.2.gz"), "boutique.example.com")
        self.assertEqual(vhost_from_filename("access_api.example.com.log"), "api.example.com")
        self.assertIsNone(vhost_from_filename("access.log.1"))


if __name__ == "__main__":
    unittest.main()
