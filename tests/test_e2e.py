"""Parcours complet dans un vrai Chromium (souris et clavier réels, protocole DevTools en stdlib).

Ignoré si Chromium est absent ou ne démarre pas. ``LOGPEEK_CHROME`` : binaire à utiliser ; ``LOGPEEK_SHOTS`` : dossier
où écrire les captures 1280×800 de l'accueil et de l'analyse.
"""

import os
import tempfile
import threading
import unittest

import helpers
from cdp import Browser, BrowserError
from logpeek import cli
from logpeek.server import ReportServer
from logpeek.whois import Whois

ACTIVE = "document.activeElement.id"
PATH = "document.getElementById('path')"
OPTIONS = "[...document.querySelectorAll('#comp-list .opt')].map((o) => o.textContent)"
SELECTED = "(document.querySelector('.opt[aria-selected=true]') || {}).textContent"
OPEN = "!document.getElementById('comp').hidden"
READY = ("document.querySelectorAll('.facet').length === 5 && document.getElementById('banner').textContent === ''"
         " && !!document.querySelector('#facets .who')")
CHIPS = "[...document.querySelectorAll('#chips .lab')].map((c) => c.textContent)"
# éléments visibles qui sortent de la fenêtre, ou textes qui débordent sans ellipse
OVERFLOW = """(() => {
  const out = [], W = document.documentElement.clientWidth;
  if (document.documentElement.scrollWidth > W) out.push("page " + document.documentElement.scrollWidth);
  for (const e of document.querySelectorAll("body *")) {
    const r = e.getBoundingClientRect(), s = getComputedStyle(e);
    if (!r.width || !r.height || e.closest("svg") || s.visibility === "hidden") continue;
    if (r.right > W + 1 || r.left < -1) out.push("hors écran " + e.tagName + "." + e.className);
    if (![...e.childNodes].some((n) => n.nodeType === 3 && n.data.trim())) continue;
    if (e.scrollWidth > e.clientWidth + 1 && s.display !== "inline" && s.overflowX === "visible") out.push("déborde " + e.tagName + "." + e.className + " " + e.textContent.slice(0, 40));
  }
  return out; })()"""


def row(facet, text):
    return (f"[...document.querySelectorAll('.facet[data-facet={facet}] .fv')]"
            f".find((b) => b.dataset.val === '{text}')")


class BrowserJourney(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.browser = Browser()
        except BrowserError as exc:
            raise unittest.SkipTest(str(exc)) from None
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        os.makedirs(os.path.join(self.root, "nginx"))
        os.mkdir(os.path.join(self.root, "nginx-old"))
        self.log = helpers.write(os.path.join(self.root, "nginx", "shop.access.log"), helpers.meta_incident_lines())
        helpers.write(os.path.join(self.root, "nginx", "shop.error.log"), ["x"])
        workspace = cli.Workspace(cli.build_parser().parse_args(["--no-open"]))
        self.server = ReportServer(None, workspace=workspace)
        self.outgoing = []

        def fetch(ip, deadline):
            self.outgoing.append(str(ip))
            raise OSError("aucun réseau dans les tests")
        self.server.whois = Whois(fetch)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (self.server.shutdown(), self.server.server_close(), self.server.close_store(),
                                 workspace.cleanup()))
        self.browser.errors.clear()
        self.browser.requests.clear()

    def shot(self, name):
        folder = os.environ.get("LOGPEEK_SHOTS")
        if folder:
            self.browser.screenshot(os.path.join(folder, name))

    def check_page(self):
        for width, height in ((1440, 900), (1280, 800)):
            self.browser.resize(width, height)
            self.assertEqual(self.browser.js(OVERFLOW), [], (width, height))
        # 503 : réponse normale de /api/query tant que la base se construit (l'UI réessaie seule)
        self.assertEqual([e for e in self.browser.errors if "/api/query" not in e or "503" not in e], [])
        self.assertTrue(all(u.startswith((self.server.url, "about:", "data:")) for u in self.browser.requests))

    def test_1_home_tab_completion_then_analysis_then_recents(self):
        b = self.browser
        b.goto(self.server.url)
        b.wait(f"{ACTIVE} === 'demo-btn'")
        self.assertTrue(b.js("document.getElementById('recents').hidden"))  # rien à montrer : pas de bloc vide
        self.shot("home.png")
        b.click(PATH)
        b.text(self.root + "/ng")
        b.key("Tab")  # plus rapide que la réponse : complète quand même
        b.wait(f"{PATH}.value === '{self.root}/nginx'")
        b.wait(f"{OPTIONS}.length === 2")
        self.assertEqual(b.js(OPTIONS), ["nginx/", "nginx-old/"])
        self.assertEqual(b.js(ACTIVE), "path")
        self.check_page()
        for key, choice in (("ArrowDown", "nginx/"), ("ArrowDown", "nginx-old/"), ("ArrowUp", "nginx/")):
            b.key(key)
            b.wait(f"{SELECTED} === '{choice}'")
        b.key("Enter")  # choisit, sans lancer l'analyse
        b.wait(f"{PATH}.value === '{self.root}/nginx/' && {OPTIONS}.length === 2")
        self.assertIsNone(self.server.report)
        b.key("Tab")
        b.wait(f"{PATH}.value === '{self.root}/nginx/shop.'")
        b.key("Escape")
        self.assertFalse(b.js(OPEN))
        b.text("a")  # la frappe rouvre la liste
        b.wait(OPEN)
        b.key("Tab")
        b.wait(f"{PATH}.value === '{self.log}'")
        b.wait("document.getElementById('comp').hidden")  # chemin complet : plus rien à proposer
        b.key("Tab")  # Tab redevient natif
        self.assertEqual(b.js("document.activeElement.textContent"), "Analyser")
        b.key("Enter")
        b.wait(READY, 40)
        self.check_page()
        # IP de documentation hors démo : réponse immédiate, sans réseau
        b.click("document.querySelector('#facets .who')")
        b.wait("document.querySelector('#whois .src')")
        self.assertIn("documentation", b.js("document.getElementById('whois').textContent"))
        self.assertEqual(self.outgoing, [])
        # retour à l'accueil : la source est proposée, 1 clic la relance
        b.goto(self.server.url + "accueil")
        self.assertEqual(b.js("[...document.querySelectorAll('.re')].map((r) => r.title)"), ["Relancer " + self.log])
        self.shot("home-recents.png")
        b.click("document.querySelector('.re')")
        b.wait(READY, 40)
        b.goto(self.server.url + "accueil")
        self.assertEqual(b.js("document.querySelectorAll('.re').length"), 1)  # pas de doublon
        b.click(PATH)
        b.text("/nonexistent/logs")
        b.wait("document.getElementById('comp-foot').textContent.startsWith('Aucun')")
        b.key("Enter")
        b.wait("document.querySelector('.flash')")
        self.assertEqual(b.js("document.querySelectorAll('.re').length"), 1)  # échec : non mémorisé
        self.check_page()
        b.click("document.querySelector('.forget')")
        self.assertTrue(b.js("document.getElementById('recents').hidden && localStorage.length === 0"))

    def test_2_demo_three_clicks_and_whois_never_filters(self):
        b = self.browser
        b.goto(self.server.url)
        b.wait(f"{ACTIVE} === 'demo-btn'")
        b.key("Enter")  # bouton de la démo déjà au point : ↵ suffit
        b.wait(READY, 40)
        self.check_page()
        bar = b.js("document.getElementById('actionbar').getBoundingClientRect().top")
        last = b.js("Math.max(...[...document.querySelectorAll('.facet .frow')].map((r) => r.getBoundingClientRect().bottom))")
        self.assertLessEqual(last, bar, "les 5 facettes tiennent dans 1280×800")
        self.shot("analysis.png")
        before = b.js("location.hash")

        self.assertFalse(any("/api/whois" in u for u in b.requests))  # rien tant que personne ne clique
        b.click("document.querySelector('#facets .who')")
        b.wait("document.querySelector('#whois dl')")
        self.assertEqual(b.js("document.querySelector('#whois .org').textContent"), "Meta Platforms, Inc.")
        for text in ("États-Unis (US)", "203.0.113.0/24", "AS64503", "fictive"):
            self.assertIn(text, b.js("document.getElementById('whois').textContent"))
        self.assertEqual(b.js("location.hash"), before)  # le filtre n'a pas bougé
        self.assertEqual(b.js(CHIPS), ["14:05–14:25"])
        self.assertEqual(sum("/api/whois" in u for u in b.requests), 1)
        self.check_page()
        self.shot("analysis-whois.png")
        b.key("Escape")
        self.assertTrue(b.js("document.getElementById('whois').hidden"))
        self.assertEqual(b.js(CHIPS), ["14:05–14:25"])  # Esc ferme la bulle, pas le filtre
        b.click("document.querySelector('#facets .who')")
        b.wait("!document.getElementById('whois').hidden")
        self.assertEqual(sum("/api/whois" in u for u in b.requests), 1)  # déjà connue : aucun nouvel appel
        b.click("document.querySelector('#kpis')")
        self.assertTrue(b.js("document.getElementById('whois').hidden"))

        # 3 clics : vhost → Meta → 502, puis « c »
        for facet, value, chip in (("vhost", "boutique.example.com", "vhost: boutique.example.com"),
                                   ("bot", "Meta", "famille: Meta"), ("status", "502", "code: 502")):
            b.wait(f"!!{row(facet, value)}")
            b.click(row(facet, value))
            b.wait(f"{CHIPS}.includes('{chip}')")
        self.assertEqual(len(b.js(CHIPS)), 4)
        b.wait(f"[...document.querySelectorAll('.kpi .v')].some((v) => v.textContent.includes('100\\u00a0% 5xx'))")
        self.check_page()
        # la ligne IP entière filtre, « whois » non
        ip = b.js("document.querySelector('.facet[data-facet=ip] .fv').dataset.val")
        b.click("document.querySelector('.facet[data-facet=ip] .frow .n')")
        b.wait(f"{CHIPS}.includes('IP: {ip}')")
        b.key("c")
        b.wait("document.getElementById('toast').classList.contains('on')")
        self.check_page()
        self.assertEqual(self.outgoing, [])

    def test_3_calm_log_without_vhost_has_no_empty_block(self):
        path = helpers.write(os.path.join(self.root, "access.log"),
                             [helpers.clf(ip, m, path=f"/p/{m}") for m in range(30) for ip in ("10.0.0.4", "10.0.0.5")])
        self.assertIsNone(self.server.load("path", path))
        b = self.browser
        b.goto(self.server.url)
        b.wait(READY.replace("5", "4"), 40)  # ni vhost ni période de référence : ni carte ni colonne vides
        self.assertFalse(b.js("document.getElementById('facets').textContent.includes('—')"))
        self.assertFalse(b.js("[...document.querySelectorAll('.frow .x')].some((x) => x.offsetWidth)"))
        b.js("document.querySelector('#facets .fv[data-dim=ip]').focus()")
        b.key("w")
        b.wait("document.querySelector('#whois .src')")
        self.assertEqual(b.js("document.querySelector('#whois .org').textContent"), "Réseau privé / local")
        self.assertEqual(self.outgoing, [])
        self.check_page()

    def test_4_postmortem_probes_and_latency_with_hostile_logs(self):
        evil = "/.env`![x](https://evil.example/p.png)<!channel>"
        lines = [helpers.clf(f"198.51.100.{k + 1}", m, k, path=f"/p/{k}", vhost="www.example.com") + " 0.080 0.070"
                 for m in range(40) for k in range(6)]
        lines += [helpers.clf("203.0.113.9", 20, k, path=p, status=404, vhost="www.example.com", ua="zgrab/0.x") + " 0.001 -"
                  for k, p in enumerate([evil] * 9 + ["/.git/config"] * 3)]
        self.server.mask_ip = True
        self.assertIsNone(self.server.load("path", helpers.write(os.path.join(self.root, "access.log"), lines)))
        b = self.browser
        b.goto(self.server.url)
        b.wait(READY, 40)
        self.assertEqual(b.js("document.querySelectorAll('.kpi').length"), 5)  # latence loggée : 5e carte
        b.js("navigator.clipboard.writeText = (t) => { window.copied = t; return Promise.resolve(); }; 0")
        self.check_page()

        b.click("document.querySelector('button.probe')")  # 1 clic : seulement les sondes
        b.wait(f"{CHIPS}.includes('sondes: toutes')")
        b.wait("document.querySelector('.kpi .v').textContent === '12 req'")
        self.assertEqual(b.js("document.querySelectorAll('.facet[data-facet=uri] .tag').length"), 2)
        self.check_page()
        b.click("document.getElementById('pm-btn')")
        b.wait("window.copied")
        text = b.js("window.copied")
        for part in ("## Post-mortem · 19/12/2026", "**Cause** : `scanner", "sondes: toutes", "**Codes HTTP**", "`404` : 12 req",
                     "`/.git/config` : 3 req · aucun 2xx", "- Latence : p95", "Fermer les chemins sondés", "return 444;"):
            self.assertIn(part, text)
        self.assertNotIn("203.0.113.9", text)  # --export-mask-ip vaut aussi pour le ticket
        self.assertIn("203.0.113.0/24", text)
        outside, fenced = [], False  # hors blocs de code, rien des logs n'est interprétable (lien, image, mention)
        for line in text.splitlines():
            if line.startswith("```"):
                fenced = not fenced
            elif not fenced:
                self.assertEqual(line.count("`") % 2, 0, line)
                outside.append("".join(line.split("`")[::2]))
        self.assertFalse(fenced)
        for bit in ("evil", "![", "<!", "https:"):
            self.assertNotIn(bit, "\n".join(outside))
        b.click("document.querySelector('button.probe')")  # 2e clic : filtre retiré
        b.wait(f"!{CHIPS}.includes('sondes: toutes')")


if __name__ == "__main__":
    unittest.main()
