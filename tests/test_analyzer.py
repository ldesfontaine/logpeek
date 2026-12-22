import os
import tempfile
import unittest
from dataclasses import asdict

import helpers
from logpeek.analyzer import analyze, command_templates, commands_for, detect_peaks, diff
from logpeek.formats import parse_combined, parse_vhost_combined
from logpeek.sources import LoadOptions, load_all, parse_source


def report_from(lines, vhost=False, **kw):
    parse = parse_vhost_combined if vhost else parse_combined
    records = [parse(line, "web1")[0] for line in lines]
    fmt = "vhost_combined" if vhost else "combined"
    return analyze(records, sources=[{"node": "web1", "spec": "x", "files": [], "error": None}],
                   window={"last": None}, fmt=fmt, tz=3600, **kw)


class PeakTests(unittest.TestCase):
    def test_detect_peaks_merges_neighbours(self):
        total = [10] * 30 + [80, 5, 90] + [10] * 10
        windows, base, threshold = detect_peaks(total, [0] * len(total), 1, 3.0)
        self.assertEqual(windows, [(30, 32)])
        self.assertEqual(base, 10)
        self.assertEqual(threshold, 30)

    def test_no_peak_when_flat(self):
        report = report_from([helpers.clf("192.0.2.1", m % 60, s, hour=13 + m // 60) for m in range(90) for s in range(5)])
        self.assertEqual(report["peaks"], [])
        self.assertEqual(report["verdict"]["level"], "ok")

    def test_spike_diff_vs_before(self):
        report = report_from(helpers.spike_lines(vhost=True), vhost=True)
        self.assertEqual(len(report["peaks"]), 1)
        peak = report["peaks"][0]
        self.assertEqual(peak["label"], "14:03–14:08")
        self.assertEqual(peak["ref"]["side"], "avant")
        self.assertIn("Brute-force probable", peak["badges"])
        self.assertIn("Erreurs 5xx", peak["badges"])
        self.assertEqual(peak["level"], "crit")
        by_kind = {}
        for f in peak["findings"]:
            by_kind.setdefault(f["kind"], f)
        ip = by_kind["ip"]
        self.assertEqual(ip["label"], "203.0.113.66")
        self.assertEqual(ip["share_before"], 0)
        self.assertAlmostEqual(ip["share"], 600 / 800, places=3)
        self.assertRegex(ip["main"], "^75\u00a0% du pic, [\\d\u202f]+ req$")
        self.assertEqual(ip["sub"], "0\u00a0% avant, 0 req")
        self.assertEqual(by_kind["req"]["label"], "POST /wp-login.php")
        self.assertIn("sensible", by_kind["req"]["tags"])
        self.assertEqual(by_kind["conc"]["vhost"], "api.example.com")
        self.assertEqual(by_kind["conc"]["label"], "502")
        self.assertTrue(by_kind["vhost"]["main"].startswith("+120"))
        deny = [c["cmd"] for c in ip["verify"]]
        self.assertIn("deny 203.0.113.66;", deny)
        self.assertIn("pfctl -t logpeek_block -T add 203.0.113.66", deny)
        self.assertIn("Pic ×", report["verdict"]["line"])
        self.assertIn("203.0.113.66", report["verdict"]["line"])
        self.assertEqual(report["verdict"]["peak"], 1)

    def test_diff_shares(self):
        from collections import Counter
        peak = {"ip": Counter({"a": 62, "b": 38}), "status": Counter({200: 100})}
        before = {"ip": Counter({"b": 100}), "status": Counter({200: 100})}
        found = diff(peak, before, 100, 100, 1, 1)
        self.assertEqual([(f["label"], f["main"], f["sub"]) for f in found],
                         [("a", "62\u00a0% du pic, 62 req", "0\u00a0% avant, 0 req")])

    def test_series_and_ui_dims(self):
        report = report_from(helpers.spike_lines(vhost=True), vhost=True)
        s = report["series"]
        self.assertEqual(s["n"], len(s["total"]))
        self.assertEqual(sum(s["total"]), report["totals"]["requests"])
        self.assertEqual(len(report["dims"]["ip"]["b"]), s["n"])
        self.assertIn("203.0.113.66", report["profiles"]["ip"])
        self.assertEqual(report["profiles"]["vhost"]["api.example.com"]["status"][0][0], "502")

    def test_empty(self):
        report = analyze([], sources=[], window={"last": 3600})
        self.assertTrue(report["empty"])

    def test_demo_fixture(self):
        import gen_demo
        with tempfile.TemporaryDirectory() as tmp:
            dirs = gen_demo.generate(tmp, hours=30, rate=0.4)
            sources = [parse_source(d) for d in dirs]
            records, reps = load_all(sources, LoadOptions(last=86400))
            report = analyze(records, sources=[asdict(r) for r in reps], window={"last": 86400},
                             fmt="vhost_combined", tz=reps[0].tz)
        self.assertEqual(report["totals"]["vhosts"], 8)
        self.assertEqual(report["nodes"], ["web1", "web2", "web3"])
        labels = {p["label"]: p["badges"] for p in report["peaks"]}
        self.assertEqual(labels.get("21:40–21:50"), ["Scan probable"])
        self.assertIn("Bot", labels.get("03:10–03:30", []))
        self.assertIn("Brute-force probable", report["verdict"]["badges"])
        self.assertIn("502/504 sur api.example.com", report["verdict"]["line"])


class CommandTests(unittest.TestCase):
    def test_hostile_values_are_quoted(self):
        tpl = command_templates("vhost_combined", "/var/log/nginx/access.log*")
        ua = "x'; rm -rf / #$(id)`id`"
        cmd = commands_for("ua", ua, tpl, "vhost_combined")[0]["cmd"]
        self.assertIn("""'x'"'"'; rm -rf / #$(id)`id`'""", cmd)
        cmd = commands_for("req", "GET /a';reboot;'?…", tpl, "vhost_combined")[0]["cmd"]
        self.assertIn("""-v u='/a'"'"';reboot;'"'"''""", cmd)

    def test_no_block_rule_for_invalid_ip(self):
        tpl = command_templates("combined", "/var/log/nginx/access.log*")
        cmds = [c["cmd"] for c in commands_for("ip", "1.2.3.4;rm", tpl, "combined")]
        self.assertFalse(any(c.startswith("deny") or c.startswith("pfctl") for c in cmds))
        cmds = [c["cmd"] for c in commands_for("ip", "2001:db8::1", tpl, "combined")]
        self.assertIn("deny 2001:db8::1;", cmds)

    def test_awk_fields_follow_format(self):
        self.assertIn("$1==ip", command_templates("combined", "L")["ip_count"]["cmd"])
        self.assertIn("$2==ip", command_templates("vhost_combined", "L")["ip_count"]["cmd"])
        self.assertIn("zgrep", command_templates("json", "L")["ip_count"]["cmd"])


if __name__ == "__main__":
    unittest.main()
