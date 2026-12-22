"""Parcours complet dans un vrai Chromium (souris et clavier réels, protocole DevTools en stdlib).

Ignoré si Chromium est absent ou ne démarre pas. ``LOGPEEK_CHROME`` : binaire à utiliser ; ``LOGPEEK_SHOTS`` : dossier
où écrire les captures 1280×800 de l'accueil et de l'analyse.
"""

import itertools
import os
import tempfile
import threading
import unittest

import helpers  # chemins de tests/fixtures compris
import gen_vhost_node as gen
from cdp import Browser, BrowserError
from logpeek import cli
from logpeek.server import ReportServer
from logpeek.whois import Whois

ACTIVE = "document.activeElement.id"
PATH = "document.getElementById('path')"
OPTIONS = "[...document.querySelectorAll('.comp .row .nm')].map((o) => o.textContent)"
ROWS = "[...document.querySelectorAll('#list > .row .nm')].map((o) => o.textContent)"
SELECTED = "(document.querySelector('.row[aria-selected=true] .nm') || {}).textContent"
OPEN = "!!document.querySelector('.comp')"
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
        b.wait(f"{ACTIVE} === 'path' && {ROWS}.length === 1")  # aucun récent : la démo seule, présélectionnée
        self.assertEqual(b.js(SELECTED), "Incident de démonstration")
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
        self.assertFalse(b.js(OPEN))  # Esc rend la liste des sources
        self.assertEqual(b.js(ROWS), ["Incident de démonstration"])
        b.text("a")  # la frappe rouvre la liste
        b.wait(OPEN)
        b.key("Tab")
        b.wait(f"{PATH}.value === '{self.log}'")
        b.wait(f"!({OPEN})")  # chemin complet : plus rien à proposer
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
        self.assertEqual(b.js(ROWS), [self.log, "Incident de démonstration"])
        self.assertEqual(b.js("document.querySelector('.row .when').textContent"), "aujourd'hui")
        self.shot("home-recents.png")
        b.key("Enter")  # le plus récent est présélectionné : ↵ le rouvre
        b.wait(READY, 40)
        b.goto(self.server.url + "accueil")
        self.assertEqual(b.js(ROWS), [self.log, "Incident de démonstration"])  # pas de doublon
        b.click(PATH)
        b.text("/nonexistent/logs")
        b.wait("document.querySelector('.comp').textContent.startsWith('Aucun')")
        b.key("Enter")
        b.wait("document.querySelector('.say.err')")
        self.assertEqual(b.js(f"{PATH}.value"), "/nonexistent/logs")  # la saisie reste, à corriger
        self.assertEqual(b.js("document.querySelectorAll('#forget').length + " + ROWS + ".length"), 3)  # échec : non mémorisé
        self.check_page()
        b.click("document.getElementById('forget')")
        self.assertEqual(b.js(ROWS), ["Incident de démonstration"])
        self.assertEqual(b.js("localStorage.length"), 0)
        # un serveur : la garantie s'affiche à ce moment-là, sans complétion locale
        b.js(f"{PATH}.value = ''")
        b.click(PATH)
        b.text("web1:/var/log/nginx/")
        b.wait("document.getElementById('status').textContent === 'Lecture seule par SSH, limitée à 5 Mo/s.'")
        self.assertFalse(b.js(OPEN))

    def test_2_demo_three_clicks_and_whois_never_filters(self):
        b = self.browser
        b.goto(self.server.url)
        b.wait(f"{ACTIVE} === 'path' && {ROWS}.length === 1")
        b.key("Enter")  # démo présélectionnée : ↵ suffit
        b.wait(READY, 40)
        self.check_page()
        bar = b.js("document.querySelector('.actionbar').getBoundingClientRect().top")
        last = b.js("Math.max(...[...document.querySelectorAll('.facet .frow')].map((r) => r.getBoundingClientRect().bottom))")
        self.assertLessEqual(last, bar, "les 5 facettes tiennent dans 1280×800")
        self.assertEqual(b.js("[...document.fonts].filter((f) => f.status === 'loaded').length"), 4)
        edges = b.js("['.brand', '#verdict', '#bar', '.kpi', '#tl-svg', '.facet', '#actionbar .t'].map((q) => Math.round("
                     "document.querySelector(q).getBoundingClientRect().left))")
        self.assertEqual(len(set(edges)), 1, edges)  # une seule arête gauche, du haut au bas
        self.shot("analysis.png")
        b.resize(1366, 768)
        self.assertLessEqual(b.js("Math.max(...[...document.querySelectorAll('.facet .frow')].map((r) => r.getBoundingClientRect().bottom))"),
                             b.js("document.querySelector('.actionbar').getBoundingClientRect().top"))
        b.resize(390, 844)
        self.assertEqual(b.js(OVERFLOW), [])
        b.resize(1280, 800)
        before = b.js("location.hash")

        self.assertFalse(any("/api/whois" in u for u in b.requests))  # rien tant que personne ne clique
        b.click("document.querySelector('#facets .who')")
        b.wait("document.querySelector('#whois .org')")
        b.wait("document.querySelector('#whois .org').textContent === 'Meta Platforms, Inc.'")
        for text in ("États-Unis (US)", "203.0.113.0/24", "AS64503"):
            self.assertIn(text, b.js("document.getElementById('whois').textContent"))
        self.assertEqual(b.js("location.hash"), before)  # le filtre n'a pas bougé
        self.assertEqual(b.js(CHIPS), ["14:05 à 14:25"])
        self.assertEqual(sum("/api/whois" in u for u in b.requests), 1)
        self.check_page()
        self.shot("analysis-whois.png")
        self.assertEqual(b.js("document.getElementById('whois').previousElementSibling.className.split(' ')[0]"), "frow")  # sous sa ligne
        b.key("Escape")
        self.assertIsNone(b.js("document.getElementById('whois')"))
        self.assertEqual(b.js(CHIPS), ["14:05 à 14:25"])  # Esc ferme la bulle, pas le filtre
        b.click("document.querySelector('#facets .who')")
        b.wait("document.getElementById('whois')")
        self.assertEqual(sum("/api/whois" in u for u in b.requests), 1)  # déjà connue : aucun nouvel appel
        b.key("Escape")

        # 3 clics : vhost → Meta → 502, puis « c »
        for facet, value, chip in (("vhost", "boutique.example.com", "vhost: boutique.example.com"),
                                   ("bot", "Meta", "famille: Meta"), ("status", "502", "code: 502")):
            b.wait(f"!!{row(facet, value)}")
            b.click(row(facet, value))
            b.wait(f"{CHIPS}.includes('{chip}')")
        self.assertEqual(len(b.js(CHIPS)), 4)
        b.wait(f"[...document.querySelectorAll('.kpi .v')].some((v) => v.textContent.includes('100\\u00a0% de 5xx'))")
        self.check_page()
        # la ligne IP entière filtre, « whois » non
        ip = b.js("document.querySelector('.facet[data-facet=ip] .fv').dataset.val")
        b.click("document.querySelector('.facet[data-facet=ip] .frow .n')")
        b.wait(f"{CHIPS}.includes('IP: {ip}')")
        b.key("c")
        b.wait("document.getElementById('rule-btn').textContent === 'Copié'")  # sur place, sans notification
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
        b.wait(READY.replace("5", "6", 1), 40)  # durées loggées : la carte « Les plus lents » s'ajoute
        self.assertEqual(b.js("document.querySelectorAll('.kpi').length"), 5)  # latence loggée : 5e carte
        b.js("navigator.clipboard.writeText = (t) => { window.copied = t; return Promise.resolve(); }; 0")
        self.check_page()

        b.click("document.querySelector('button.probe')")  # 1 clic : seulement les sondes
        b.wait(f"{CHIPS}.includes('sondes: toutes')")
        b.wait("document.querySelector('.kpi[data-kpi=volume] .v').textContent === '12 req'")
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

    def test_5_vhost_node_folder_slowest_nodes_and_refused_line(self):
        folder = os.path.join(self.root, "vhost_node")
        os.mkdir(folder)
        evil = "<img/src=x/onerror=document.title='pirate'>"  # Apache échapperait un guillemet double
        for k in range(1, 5):
            rows = list(itertools.islice(gen.lines(f"front-{k}", per_s=0.5, sites=4), 1500))
            rows += [gen.line(node=f"front-{k}", site="site1.example.com", ts=gen.T0 + i, micros="90000000", ua=evil,
                              request=f"GET /{evil} HTTP/1.1") for i in range(30)]
            helpers.write(os.path.join(folder, f"node{k}.log"), rows + ["bruit"])
        self.assertIsNone(self.server.load("path", folder))
        b = self.browser
        b.goto(self.server.url)
        b.wait(READY.replace("5", "7", 1), 40)
        self.assertEqual(b.js("document.querySelector('.read').textContent"), "format vhost_node, 4 lignes ignorées")
        self.assertIn("approchés (±12 %)", b.js("document.querySelector('.slow').textContent"))
        self.check_page()
        b.click("[...document.querySelectorAll('.slow .tog')].find((t) => t.textContent === 'Pages')")
        first = "document.querySelector('.slow .fv')"
        b.wait(f"{first}.textContent.startsWith('site1.example.com/')")
        self.assertIn(evil, b.js(f"{first}.textContent"))  # affiché tel quel, jamais interprété
        self.assertEqual(b.js("document.querySelectorAll('img').length"), 0)
        self.assertNotEqual(b.js("document.title"), "pirate")
        b.click(first)  # une page lente = son site et son adresse
        b.wait(f"{CHIPS}.length === 2 && {CHIPS}.includes('vhost: site1.example.com')")
        b.wait("document.querySelector('.kpi[data-kpi=volume] .v').textContent === '120 req'")
        b.click(row("node", "front-2"))
        b.wait(f"{CHIPS}.includes('nœud: front-2')")
        b.wait("document.querySelector('.kpi[data-kpi=volume] .v').textContent === '30 req'")
        self.check_page()
        b.resize(390, 844)
        self.assertEqual(b.js(OVERFLOW), [])
        b.resize(1280, 800)
        # rien de reconnu : formats essayés et première ligne refusée, en texte
        nothing = helpers.write(os.path.join(self.root, "nginx", "app.access.log"), [evil + " bruit"] * 3)
        b.goto(self.server.url + "accueil")
        b.wait(f"{ACTIVE} === 'path'")
        b.text(nothing)
        b.wait(f"!({OPEN})")
        b.key("Enter")
        b.wait("document.querySelector('.refused .code')")
        self.assertEqual(b.js("document.querySelector('.refused .code').textContent"), evil + " bruit")
        self.assertIn("Formats essayés : vhost_node", b.js("document.getElementById('status').textContent"))
        self.assertEqual(b.js("document.querySelectorAll('img').length"), 0)
        self.check_page()


if __name__ == "__main__":
    unittest.main()
