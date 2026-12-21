"""UI « zéro friction » (P0-7) : DA prune (``--crit #f2555a``, zéro vert), clavier AZERTY sans Vim (Item 32),
silhouette fantôme, chips +/−, export autonome à cube figé."""

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

import helpers
from logpeek import render_html
from logpeek.render_html import render
from test_render import hostile_report

HEX = re.compile(r"#([0-9a-fA-F]{6})\b")
RGB = re.compile(r"rgb\(\s*(\d+)[ ,]+(\d+)[ ,]+(\d+)")


def colors(text):
    out = [tuple(int(c[i:i + 2], 16) for i in (0, 2, 4)) for c in HEX.findall(text)]
    out += [tuple(int(x) for x in m) for m in RGB.findall(text)]
    return out


class PaletteTests(unittest.TestCase):
    def test_crit_token_and_no_green_anywhere(self):
        page = render(hostile_report(), nonce="n")
        self.assertIn("--crit:#f2555a", render_html._CSS)
        self.assertIn('"#f2555a"', render_html._JS)
        self.assertNotIn("f05a5a", page)
        self.assertNotIn("--red", page)
        found = colors(render_html._CSS + render_html._JS)
        self.assertTrue(found)
        for r, g, b in found:
            self.assertFalse(g > r and g > b, f"vert/teal : {(r, g, b)}")
            self.assertFalse(g > r and b > r and abs(g - b) < 40 and g > 120, f"teal : {(r, g, b)}")
        for name in ("green", "teal", "lime", "#0f0", "#00ff", "seagreen"):
            self.assertNotIn(name, (render_html._CSS + render_html._JS).lower())

    def test_tokens_from_design_file(self):
        for token in ("--ink:#18131f", "--ink-raised:#201927", "--ink-high:#2a2132", "--mauve:#69407b",
                      "--mauve-light:#b999c7", "--orange:#d96542", "--orange-hover:#ed7752", "--crit:#f2555a",
                      "--text:#f5f1f4", "--text-soft:#ded6e0", "--muted:#aaa1ae", "--radius:14px"):
            self.assertIn(token, render_html._CSS)
        self.assertNotRegex(render_html._CSS, r"box-shadow:[^;}]*\d+px \d+px [1-9]")  # aucun halo flou
        self.assertIn("overflow-anchor:none", render_html._CSS)

    def test_3xx_is_muted_and_classes_have_shapes(self):
        self.assertIn('const HCOL = ["#b999c7", "#aaa1ae", "#d96542", "#f2555a"', render_html._JS)  # D13
        self.assertNotIn("#69407b\", \"#d96542", render_html._JS)
        for glyph in ("●", "◆", "▲", "✕"):
            self.assertIn(glyph, render_html._JS)

    def test_ghost_silhouette_behind_filtered(self):
        js = render_html._JS
        self.assertIn('GHOST_FILL = "#b999c7", GHOST_OPACITY = 0.14', js)
        ghost, stacked = js.index("fill: GHOST_FILL"), js.index("fill: HCOL[k]")
        self.assertLess(ghost, stacked)  # le fantôme est dessiné d'abord, donc derrière


class KeyboardTests(unittest.TestCase):
    js = render_html._JS

    def test_no_vim_navigation(self):
        for key in "hjk":
            self.assertNotRegex(self.js, rf'key === "{key}"')
            self.assertNotRegex(self.js, rf'keys: "{key}"')
        self.assertNotRegex(self.js, r'key === "[HJKL]"')
        self.assertNotRegex(self.js, r'key === "[gGdDxXyYpPuUoO]"')  # aucune autre touche Vim
        # « k » n'existe qu'en accord Mod+K ; « l » ouvre l'échantillon (jamais une navigation)
        for m in re.finditer(r'lower === "k"', self.js):
            line = self.js[self.js.rfind("\n", 0, m.start()):m.end()]
            self.assertIn("mod &&", line)
        self.assertIn('if (key === "l") { ev.preventDefault(); openSample(); }', self.js)
        self.assertNotIn('"?"', self.js)  # D12 : pas de « ? »
        self.assertNotIn("AltGraph", self.js)

    def test_item32_bindings(self):
        js = self.js
        self.assertIn('if (key === "/") { ev.preventDefault(); input.focus(); input.select(); return; }', js)
        self.assertIn('/^(?:Digit|Numpad)([0-9])$/.exec(ev.code || "")', js)  # chiffres sans ⇧ en AZERTY
        self.assertIn('mod && !ev.altKey && !ev.shiftKey && lower === "k"', js)
        self.assertIn('if (key === "c") { ev.preventDefault(); copyPrimary(); return; }', js)
        self.assertIn('mod && ev.shiftKey && !ev.altKey && lower === "l"', js)
        self.assertIn('mod && ev.shiftKey && !ev.altKey && lower === "m"', js)
        self.assertIn('if (key === "-") { ev.preventDefault(); excludeFocused(); return; }', js)
        self.assertIn("ev.shiftKey || (IS_MAC && ev.metaKey)", js)  # ⇧Esc / ⌘Esc : tout effacer
        self.assertIn("if (typing) return;", js)  # touches seules neutralisées pendant la saisie
        typing_guard = js.index("if (typing) return;")
        for single in ('key === "c"', 'key === "r"', 'key === "i"', 'key === "/"', "Digit|Numpad"):
            self.assertGreater(js.index(single), typing_guard, single)

    def test_escape_layers_in_order(self):
        body = self.js[self.js.index("function escLayer()"):self.js.index("function moveFocus")]
        steps = [body.index(s) for s in ('$("palette").hidden', "closeWhois()", "panelState", "input.value", "input.blur()",
                                         "removeLast()")]
        self.assertEqual(steps, sorted(steps))

    def test_mouse_paths(self):
        js = self.js
        self.assertIn('addFilter(dim, value, ev.altKey)', js)  # clic = inclure, Alt+clic = exclure
        self.assertIn('btn("fx", "−", () => addFilter(dim, value, true), "Exclure (−)")', js)  # bouton visible
        self.assertIn('svg.addEventListener("dblclick", () => clearTime());', js)
        self.assertIn('invertDim(side, dim), "Inverser inclure / exclure (i)")', js)
        self.assertIn("visibility:hidden", render_html._CSS)  # − réservé : pas de saut de mise en page

    def test_js_never_uses_html_sinks(self):
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
                     "href", "setAttribute(\"on", "style="):
            self.assertNotIn(sink, self.js, sink)

    @unittest.skipUnless(shutil.which("node"), "node indisponible")
    def test_js_syntax(self):
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as fh:
            fh.write(self.js)
        try:
            out = subprocess.run(["node", "--check", fh.name], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
        finally:
            os.unlink(fh.name)


class LayoutTests(unittest.TestCase):
    def test_two_second_screen_components(self):
        page = render(hostile_report(), nonce="n", toolbar={"csrf": "x", "live": True})
        for anchor in ('id="verdict"', 'id="bar"', 'id="q"', 'id="chips"', 'id="kpis"', 'id="tl-svg"', 'id="facets"',
                       'id="actionbar"', 'id="palette"', 'id="toast"'):
            self.assertIn(anchor, page)
        self.assertLess(page.index('id="verdict"'), page.index('id="bar"'))
        self.assertLess(page.index('id="bar"'), page.index('id="kpis"'))
        self.assertLess(page.index('id="kpis"'), page.index('id="tl-svg"'))
        self.assertLess(page.index('id="tl-svg"'), page.index('id="facets"'))
        self.assertIn(".fbar{position:sticky;top:0", render_html._CSS)
        self.assertIn("@media (min-width:1100px){.grid{grid-template-columns:repeat(6,minmax(0,1fr))}", render_html._CSS)
        self.assertIn("#tl-svg{display:block;width:100%;height:98px", render_html._CSS)
        for title in ('"Vhosts"', '"Bots & UA"', '"Codes HTTP"', '"Pages les plus appelées"', '"IP / réseaux"'):
            self.assertIn(title, render_html._JS)
        self.assertIn('[["ip", "IP"], ["24", "/24·/64"], ["16", "/16·/48"]]', render_html._JS)

    def test_csp_connect(self):
        self.assertIn("connect-src 'self'", render_html.csp("n", forms=True, connect=True))
        self.assertIn("connect-src 'none'", render_html.csp("n"))


class ExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records, cls.report, cls.store = helpers.build_store(helpers.meta_incident_lines())

    @classmethod
    def tearDownClass(cls):
        cls.store.close()

    def test_export_page_is_autonomous_and_bounded(self):
        from logpeek.cli import default_query
        cube = self.store.export_cube()
        view = self.store.query(default_query(self.report))
        page = render(self.report, nonce="n", export=True, cube=cube, view=view)
        data = json.loads(re.search(r'id="lp-data">(.*?)</script>', page, re.S).group(1))
        self.assertEqual(data["_ui"]["mode"], "export")
        self.assertLessEqual(len(json.dumps(data["_ui"]["cube"])), 2 * 1024 * 1024)
        self.assertIn("connect-src &#x27;none&#x27;", page)
        self.assertIn("form-action &#x27;none&#x27;", page)
        self.assertIn("instantané de la vue exportée", page)
        self.assertNotRegex(page, r"<(?!link rel=\"icon\" type=\"image/svg\+xml\" href=\"data:)(link|img|iframe)\b")
        self.assertNotRegex(page, r"(src|href)=\"https?:")
        self.assertNotIn("fbclid", page)

    def test_export_mask_ip(self):
        from logpeek.cli import default_query
        view = self.store.query(default_query(self.report))
        page = render(self.report, nonce="n", export=True, cube=self.store.export_cube(mask_ip=True), view=view,
                      mask_ip=True)
        data = json.loads(re.search(r'id="lp-data">(.*?)</script>', page, re.S).group(1))
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?\b", json.dumps(data["_ui"])):
            self.assertTrue(ip.endswith("/24"), ip)
        self.assertFalse(any("ip" in a["id"] for a in data["_ui"]["view"]["actions"]))
        for ip, _ in data["top"]["ip"]:
            self.assertRegex(ip, r"/(24|48)$|^non-IP$|^[^.:]+$")


if __name__ == "__main__":
    unittest.main()
