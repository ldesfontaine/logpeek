import json
import re
import unittest

import helpers
from logpeek.formats import parse_vhost_combined
from logpeek.analyzer import analyze
from logpeek.render_cli import render as render_cli
from logpeek.render_cli import render_json
from logpeek.render_html import PALETTE, csp, json_for_html, render

XSS_UA = "<script>alert(1)</script>"
XSS_PATH = '/"><img src=x onerror=alert(1)>'


def hostile_report():
    lines = helpers.spike_lines(vhost=True)
    for m in range(3, 8):
        for k in range(200):
            lines.append(helpers.clf("203.0.113.9", m, k % 60, path=XSS_PATH.replace('"', "%22") + "</script>",
                                     ua=XSS_UA, vhost="<b>evil</b>.example.com", hour=14))
    records = [parse_vhost_combined(line, "web1")[0] for line in lines]
    sources = [{"node": "web1", "spec": "/home/someone/private/logs", "path": "/home/someone/private/logs",
                "files": [], "error": "introuvable : /home/someone/private/x", "kind": "local", "user": None}]
    return analyze(records, sources=sources, window={"last": None}, fmt="vhost_combined", tz=3600)


class HtmlTests(unittest.TestCase):
    def setUp(self):
        self.report = hostile_report()

    def test_no_raw_hostile_markup(self):
        page = render(self.report, nonce="n0nce")
        self.assertIn('"Brute-force probable"', json.dumps(self.report["verdict"]["badges"]))
        # aucune balise hostile ne survit telle quelle ; le seul <script> exécutable porte le nonce
        self.assertNotIn(XSS_UA, page)
        self.assertNotIn("<img src=x", page)
        self.assertNotIn("<b>evil</b>", page)
        scripts = re.findall(r"<script[^>]*>", page)
        self.assertEqual(scripts, ['<script type="application/json" id="lp-data">', '<script nonce="n0nce">'])
        self.assertEqual(page.count("</script>"), 2)
        data = re.search(r'id="lp-data">(.*?)</script>', page, re.S).group(1)
        self.assertIn(XSS_UA, json.dumps(json.loads(data), ensure_ascii=False))  # intact, mais inerte

    def test_js_never_uses_html_sinks(self):
        from logpeek import render_html
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
                     "setAttribute(\"on", "href"):
            self.assertNotIn(sink, render_html._JS, sink)

    def test_json_for_html_escapes(self):
        out = json_for_html({"a": "</script><!--\u2028&"})
        self.assertNotIn("<", out)
        self.assertNotIn(">", out)
        self.assertNotIn("&", out)
        self.assertNotIn("\u2028", out)
        self.assertEqual(json.loads(out)["a"], "</script><!--\u2028&")

    def test_csp(self):
        page = render(self.report, nonce="abc")
        import html
        self.assertIn(html.escape("default-src 'none'; style-src 'nonce-abc'; script-src 'nonce-abc'"), page)
        self.assertIn("form-action 'none'", csp("x"))
        self.assertNotIn("style=", page)
        self.assertNotIn("http://", page.replace("http://www.w3.org/2000/svg", ""))
        self.assertNotRegex(page, r"https://(?!bot\.example\.org)")

    def test_export_redacts_local_data(self):
        page = render(self.report, nonce="abc", export=True)
        self.assertNotIn("/home/", page)
        self.assertNotIn("someone", page)
        self.assertNotIn("Relire les logs", page)
        self.assertNotIn("csrf", page)
        self.assertIn("source illisible", page)

    def test_palette_has_no_green(self):
        page = render(self.report, nonce="abc")
        colors = set(re.findall(r"#([0-9a-fA-F]{6})\b", page))
        self.assertTrue(colors)
        for c in colors:
            r, g, b = (int(c[i:i + 2], 16) for i in (0, 2, 4))
            self.assertFalse(g > r and g > b, f"couleur verte : #{c}")
        for token in ("#18131f", "#201927", "#2a2132", "#69407b", "#b999c7", "#d96542", "#f2555a", "#f5f1f4", "#aaa1ae"):
            self.assertIn(token, page)
        self.assertEqual(PALETTE["mauve-light"], "#b999c7")

    def test_one_column_under_900px(self):
        page = render(self.report, nonce="abc")
        narrow = page[page.index("@media (max-width:900px)"):]
        self.assertIn(".grid{grid-template-columns:minmax(0,1fr)", narrow)
        self.assertIn("position:sticky", page)
        self.assertNotIn("scrollIntoView", page)
        self.assertNotIn('href="#', page)


class CliRenderTests(unittest.TestCase):
    def test_cli_and_json(self):
        report = hostile_report()
        text = render_cli(report, color=False)
        self.assertIn("Brute-force probable", text)
        self.assertNotIn("\x1b", text)
        colored = render_cli(report, color=True)
        self.assertIn("\x1b[1;38;2;242;85;90m", colored)
        data = json.loads(render_json(report))
        self.assertNotIn("dims", data)
        self.assertEqual(data["peaks"][0]["findings"][0]["level"], "crit")


if __name__ == "__main__":
    unittest.main()
