"""Parcours complet dans un vrai Chromium (souris et clavier réels, protocole DevTools en stdlib).

Ignoré si Chromium est absent ou ne démarre pas. ``LOGPEEK_CHROME`` : binaire à utiliser ; ``LOGPEEK_SHOTS`` : dossier
où écrire les captures 1280×800 de l'accueil et de l'analyse.
"""

import itertools
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest

import helpers  # chemins de tests/fixtures compris
import gen_vhost_node as gen
import test_watch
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


def gen_json(value):
    return repr(json.dumps(value, ensure_ascii=False, separators=(",", ":")))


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
        edges = b.js("['.brand', '.watch', '#headline', '#bar', '#causes', '.kpi', '#tl-svg', '.facet', '#actionbar .t'].map((q) => Math.round("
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
                     "`/.git/config` : 3 req · aucun 200", "- Latence : p95", "Fermer les chemins sondés", "return 444;"):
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

    def open_lines(self, name, lines, facets=6):
        self.assertIsNone(self.server.load("path", helpers.write(os.path.join(self.root, name), lines)))
        self.browser.goto(self.server.url)
        self.browser.wait(READY.replace("5", str(facets), 1), 40)

    def test_6_watch_block_applies_the_right_filter_and_never_moves(self):
        b = self.browser
        spread = [gen.line(site=f"s{i % 9}.example.com", ip=f"198.51.100.{i % 250 + 1}", ts=gen.T0 + i * 20, micros="20000") for i in range(3000)]
        self.open_lines("calm.log", spread)
        self.assertEqual(b.js("document.getElementById('headline').textContent"), "Rien de critique")
        self.assertIn("Aucun des 9 sites ne dépasse un seuil, sur 3\u202f000 requêtes.", b.js("document.getElementById('watch').textContent"))
        self.assertEqual(b.js("document.querySelectorAll('.alert, #headline .ic').length"), 0)
        self.check_page()

        bad = [gen.line(site=f"e{k}.example.com", ip=f"198.51.100.{i + 1}", ts=gen.T0 + 30_000 + i * 60, micros="20000", status="502" if i < 12 + k else "200")
               for k in range(3) for i in range(100)]
        bad += [gen.line(site="lent.example.com", ip=f"198.51.100.{i + 1}", ts=gen.T0 + 100 + i * 60, micros="8000000") for i in range(40)]
        bad += [gen.line(site="api.example.com", ip="203.0.113.40", ts=gen.T0 + 40_000 + i, micros="20000") for i in range(250)]
        bad += [gen.line(site="s1.example.com", ip="203.0.113.77", ts=gen.T0 + 50_000 + i, micros="20000", status="404") for i in range(60)]
        leak = [gen.line(site="s2.example.com", ts=gen.T0 + 60_000 + i, status=s, micros="20000", request="GET /.git/config HTTP/1.1") for i, s in enumerate(("200", "206", "404"))]
        self.open_lines("leak.log", spread + leak)
        self.assertEqual(b.js("document.getElementById('headline').textContent"), "s2.example.com a répondu 200 ou 206 sur /.git/config, à vérifier")
        b.js("document.getElementById('clear').click()")
        b.wait(f"{CHIPS}.length === 0")
        self.assertNotRegex(b.js("document.getElementById('causes').textContent"), "200|206|config|2xx")  # le constat n'est écrit qu'à un endroit
        self.assertEqual(b.js("document.querySelectorAll('.probe.leak').length"), 0)
        b.click("document.querySelector('.alert')")
        b.wait(f"JSON.stringify({CHIPS}) === {gen_json(['vhost: s2.example.com', 'sondes: à ne jamais servir', 'code: 200, 206'])}")
        b.wait("document.querySelector('.kpi[data-kpi=volume] .v').textContent === '2 req'")
        self.check_page()
        self.open_lines("bad.log", spread + bad)
        alerts = "[...document.querySelectorAll('.alert')]"
        titles = b.js(f"{alerts}.map((a) => a.querySelector('.site').textContent + (a.classList.contains('crit') ? ' rouge' : ' orange'))")
        self.assertEqual(titles, ["e2.example.com rouge", "e1.example.com rouge", "e0.example.com rouge", "lent.example.com rouge", "api.example.com orange"])
        self.assertEqual(b.js("document.getElementById('headline').textContent"), "e2.example.com répond souvent en erreur")  # la première ligne
        self.assertEqual(b.js("document.querySelector('#watch > p').textContent"), "1 autre alerte non affichée")
        self.assertEqual(b.js("document.querySelector('.note').textContent"), "À regarder Sur tous les logs chargés, le filtre actif n'y change rien")
        text = "document.querySelector('.alerts').textContent"
        block = b.js(text)
        for k, chips, volume in ((0, ["vhost: e2.example.com", "code: 5xx"], "14 req"), (3, ["vhost: lent.example.com"], "40 req"),
                                 (4, ["vhost: api.example.com", "IP: 203.0.113.40"], "250 req")):
            b.click(f"{alerts}[{k}]")  # remplace la période et les filtres : la vue montre les chiffres de l'alerte
            b.wait(f"JSON.stringify({CHIPS}) === {gen_json(chips)}")
            b.wait(f"document.querySelector('.kpi[data-kpi=volume] .v').textContent === '{volume}'")
            self.assertEqual(b.js(f"{alerts}.map((a) => a.getAttribute('aria-pressed')).indexOf('true')"), k)
            self.assertEqual(b.js(text), block)  # stable, et l'écran dit que le filtre n'y change rien
            self.assertIn("le filtre actif n'y change rien", b.js("document.querySelector('.note').textContent"))
        self.check_page()
        b.js("location.hash = 'vhost=e2.example.com&status=404'")
        b.goto("about:blank")
        b.goto(self.server.url + "#vhost=e2.example.com&status=404")  # aucune requête : dit en clair, avec le filtre à retirer
        b.wait("document.getElementById('causes').textContent.startsWith('Aucune requête pour cette combinaison.')", 40)
        self.assertIn("Dernier filtre : + code: 404", b.js("document.getElementById('causes').textContent"))
        self.assertEqual(b.js("document.getElementById('headline').textContent"), "e2.example.com répond souvent en erreur")
        b.click("document.querySelector('#causes .link')")
        b.wait(f"JSON.stringify({CHIPS}) === {gen_json(['vhost: e2.example.com'])}")
        b.click(f"{alerts}[4]")
        b.wait("document.querySelector('.kpi[data-kpi=volume] .v').textContent === '250 req'")
        b.js(f"{alerts}[4].focus()")
        b.key("Enter")  # au clavier : second appui, filtre retiré ; le focus reste sur l'alerte
        b.wait(f"{CHIPS}.length === 0")
        self.assertEqual(b.js(f"{alerts}.indexOf(document.activeElement)"), 4)
        self.assertEqual(b.js("document.querySelector('.note').textContent"), "")
        b.resize(390, 844)
        self.assertEqual(b.js(OVERFLOW), [])
        b.resize(1280, 800)

    def test_7_two_thousand_sites_searched_and_sorted(self):
        b = self.browser
        evil = "<img/src=x/onerror=document.title='pirate'>"
        lines = [gen.line(site=f"s{k}.example.com", ip=f"198.51.100.{k % 250 + 1}", ts=gen.T0 + k, micros="20000") for k in range(2000) for _ in range(2)]
        lines += [gen.line(site="gros.example.com", ts=gen.T0 + i, micros="30000", status="500" if i < 3 else "200", ip=f"198.51.100.{i + 1}") for i in range(200)]
        lines += [gen.line(site="lent.example.com", ts=gen.T0 + i, micros="3000000" if i % 9 == 0 else "20000", ip=f"198.51.100.{i + 1}") for i in range(30)]
        lines += [gen.line(site="casse.example.com", ts=gen.T0 + i, micros="20000", status="500", ip=f"198.51.100.{i + 1}") for i in range(4)]
        lines += [gen.line(site=evil, ts=gen.T0 + i, micros="20000", ip=f"198.51.100.{i + 1}") for i in range(7)]
        self.open_lines("many.log", lines)
        names = "[...document.querySelectorAll('.sites .fv')].map((v) => v.dataset.val)"
        find, first = "document.querySelector('.sites .find')", "document.querySelector('.sites .fv').dataset.val"
        before = b.js("location.hash")
        self.assertEqual(b.js(f"{names}.length"), 5)
        self.assertEqual(b.js(first), "gros.example.com")
        for key, top in (("5xx", "casse.example.com"), ("p95", "lent.example.com"), ("req", "gros.example.com")):
            b.click(f"[...document.querySelectorAll('.sites .sort')].find((x) => x.textContent.startsWith('{key}'))")
            self.assertEqual(b.js(first), top)
            self.assertEqual(b.js("document.querySelector('.sites .sort[aria-pressed=true]').textContent"), key + " ↓")
            self.assertEqual(b.js("document.activeElement.textContent"), key + " ↓")  # le focus suit le bouton redessiné
        b.click(find)
        b.text("S199")  # casse indifférente, pendant la frappe
        self.assertEqual(b.js("document.querySelector('.sites [role=status]').textContent"), "11 sites sur 2\u202f004")
        self.assertEqual(b.js(f"{names}.length"), 11)
        self.assertEqual(b.js(f"document.activeElement === {find}"), True)
        self.assertEqual(b.js("location.hash"), before)  # la recherche ne touche pas au filtre
        b.key("Escape")
        self.assertEqual(b.js(f"{find}.value"), "")
        b.text("onerror")
        self.assertEqual(b.js(names), [evil])  # du texte, jamais interprété
        self.assertEqual(b.js("document.querySelectorAll('img').length"), 0)
        self.assertNotEqual(b.js("document.title"), "pirate")
        b.key("Escape")
        b.text("introuvable")
        self.assertEqual(b.js("document.querySelector('.sites [role=status]').textContent"), "Aucun site ne contient « introuvable »")
        b.key("Escape")
        b.text("s1999.")
        b.key("Enter")  # va au premier résultat, sans filtrer
        self.assertEqual((b.js("document.activeElement.dataset.val"), b.js("location.hash")), ("s1999.example.com", before))
        b.key("ArrowUp")
        self.assertTrue(b.js(f"document.activeElement === {find}"))
        b.key("ArrowDown")
        b.key("Enter")
        b.wait(f"{CHIPS}.includes('vhost: s1999.example.com')")
        self.assertEqual(b.js(f"{find}.value"), "s1999.")  # et le filtre ne vide pas la recherche
        self.check_page()
        b.click("document.getElementById('clear')")
        b.wait(f"{CHIPS}.length === 0")
        # un filtre qui ne laisse qu'un site ne cache pas le champ : la recherche active reste visible et effaçable
        b.js(f"{find}.focus()")
        b.key("Escape")
        b.text("s19")
        b.click("[...document.querySelectorAll('.facet[data-facet=status] .fv')].find((v) => v.dataset.val === '500')")
        b.wait(f"{CHIPS}.includes('code: 500')")
        b.wait("document.querySelector('.sites [role=status]').textContent === 'Aucun site ne contient « s19 »'")
        self.assertEqual(b.js(f"[{find}.value, {find}.offsetWidth > 50]"), ["s19", True])
        self.check_page()
        b.click(find)
        b.key("Escape")  # effacée : les 2 sites en erreur reviennent, et le champ reste en place
        self.assertEqual(b.js(names), ["casse.example.com", "gros.example.com"])
        self.assertEqual(b.js(f"[{find}.value, document.activeElement === {find}]"), ["", True])
        b.click("document.getElementById('clear')")
        b.wait(f"{CHIPS}.length === 0")
        b.click(find)
        b.key("Escape")
        # tous les sites se déroulent : au clavier la liste continue, à la souris le défilement la complète
        b.click("document.querySelector('.sites .more')")
        self.assertEqual(b.js(f"{names}.length"), 100)
        b.js("[...document.querySelectorAll('.sites .fv')].pop().focus()")
        b.key("ArrowDown")
        self.assertEqual(b.js(f"[{names}.length, [...document.querySelectorAll('.sites .fv')].indexOf(document.activeElement)]"), [200, 100])
        for _ in range(60):
            if b.js(f"{names}.length") == 2004:
                break
            b.js("(() => { const s = document.querySelector('.sites .scroll'); s.scrollTop = s.scrollHeight; return new Promise((ok) => requestAnimationFrame(() => setTimeout(ok, 20))); })()")
        self.assertEqual(b.js(f"new Set({names}).size"), 2004)
        self.check_page()
        b.resize(390, 844)
        self.assertEqual(b.js(OVERFLOW), [])
        self.assertGreaterEqual(b.js("Math.min(...[...document.querySelectorAll('.sites .sort, .sites .find, .sites .frow')].map((e) => e.offsetHeight))"), 36)
        b.click("[...document.querySelectorAll('.sites .sort')].find((x) => x.textContent.startsWith('p95'))")
        self.assertEqual(b.js(first), "lent.example.com")
        b.resize(1280, 800)

    def test_8_real_case_same_five_lines_on_screen_and_in_check(self):
        """1 rouge, 1 × 5xx orange, 8 médianes, 6 IP dominantes, 1 scan : le scan est visible, et ``--check`` montre la même liste."""
        evil = "<img/src=x/onerror=document.title='pirate'>\u202e\x1b[31m"

        def many(site, n, start=0, ms=20, status="200"):
            return [gen.line(site=site, ip=f"198.51.{100 + i // 250}.{i % 250 + 1}", ts=gen.T0 + (start + i) * 11, micros=str(ms * 1000), status=status) for i in range(n)]
        lines = many("panne" + evil, 200) + many("panne" + evil, 40, 200, status="502") + many("hoquet.example.com", 700) + many("hoquet.example.com", 9, 700, status="500")
        for k in range(8):
            lines += many(f"lent{k}{evil}", 60, ms=int(1100 * 1.2 ** k))
        for k in range(6):
            lines += many(f"api{k}.example.com", 200) + [gen.line(site=f"api{k}.example.com", ip=f"203.0.113.{k + 1}", ts=gen.T0 + i * 5, micros="9000") for i in range(150 + k)]
        lines += [gen.line(site=f"s{i % 5}{evil}", ip="203.0.113.77", ts=gen.T0 + i, micros="9000", status="404") for i in range(60)]
        self.open_lines("reel.log", lines)
        b = self.browser
        cells = b.js("[...document.querySelectorAll('.alert')].map((a) => [a.classList.contains('crit') ? 'critique' : 'à surveiller', ...[...a.querySelectorAll('.nums span')].map((x) => x.textContent)])")
        out = subprocess.run([sys.executable, os.path.join(helpers.ROOT, "bin", "logpeek"), os.path.join(self.root, "reel.log"), "--check"],
                             capture_output=True, text=True, timeout=60).stdout
        rows = re.findall(r"^  \d\. (critique|à surveiller) +(?:site \w+|\d+ sites)(?:, IP \d+)? +(.+)$", out, re.M)
        self.assertEqual([(level, f"{figure}, {basis}") for level, figure, basis in cells], rows)
        phrases = b.js("[...document.querySelectorAll('.alert')].map((a) => a.children[2].textContent)")
        self.assertEqual(phrases, ["répond souvent en erreur", "renvoie des erreurs", "est lent", "a une IP dominante, 203.0.113.6",
                                   "subissent un scan possible depuis 203.0.113.77"])
        self.assertEqual(b.js("document.querySelector('#watch > p').textContent"), "12 autres alertes non affichées")
        self.assertIn("17, dont 1 critique et 5 affichées", out)
        self.assertEqual(b.js("document.getElementById('headline').textContent"), b.js("document.querySelector('.alert .site').textContent") + " répond souvent en erreur")
        # noms piégés : du texte, sans balise créée ni caractère qui retourne la ligne
        self.assertIn("<img/src=x/onerror=", b.js("document.getElementById('headline').textContent"))
        self.assertEqual(b.js("document.querySelectorAll('img').length"), 0)
        self.assertFalse(b.js(r"/[\u202e\u001b]/.test(document.body.textContent + document.title)"))
        self.assertNotEqual(b.js("document.title"), "pirate")
        self.check_page()
        b.click("document.querySelectorAll('.alert')[4]")  # le scan, longtemps caché, filtre bien
        b.wait("document.querySelector('.kpi[data-kpi=volume] .v').textContent === '60 req'")
        self.check_page()

    def test_9_block_says_its_period_and_one_click_checks_the_whole_file(self):
        lines = [gen.line(site=f"s{i % 9}.example.com", ip=f"198.51.100.{i % 250 + 1}", ts=gen.T0 + i * 120, micros="20000", status="500" if i < 400 else "200") for i in range(2160)]
        self.open_lines("trois-jours.log", lines)  # 3 jours, tout le mal est le premier
        b = self.browser
        self.assertEqual(b.js("document.getElementById('headline').textContent"), "Rien de critique sur les dernières 24 h")
        text = b.js("document.querySelector('.watch').textContent")
        self.assertRegex(text, r"Sur les dernières 24 h, 22 déc\. 23:5\d au 23 déc\. 23:58")
        self.assertRegex(text, r"Non contrôlé : 1\u202f43\d lignes plus anciennes, depuis le 21 déc\. 00:00\.")
        self.check_page()
        b.resize(390, 844)
        self.assertEqual(b.js(OVERFLOW), [])
        b.resize(1280, 800)
        b.click("[...document.querySelectorAll('.left button')].find((x) => x.textContent === 'Contrôler tout le fichier')")
        b.wait("document.readyState === 'complete' && document.querySelector('.alert') && !document.querySelector('.left')", 40)
        self.assertRegex(b.js("document.getElementById('headline').textContent"), r"^s\d\.example\.com répond souvent en erreur$")
        self.assertIn("Sur tout le fichier, 21 déc. 00:00 au 23 déc. 23:58", b.js("document.querySelector('.watch').textContent"))
        self.check_page()

        whole = [gen.line(site="www.example.com", ip=f"198.51.100.{i % 250 + 1}", ts=gen.T0 + i * 60, micros="20000") for i in range(600)]
        self.open_lines("dix-heures.log", whole)  # rien n'a été laissé de côté : pas de réserve, pas de bouton
        self.assertEqual(b.js("document.getElementById('headline').textContent"), "Rien de critique")
        self.assertIn("Sur tout le fichier, 21 déc. 00:00–09:59", b.js("document.querySelector('.watch').textContent"))
        self.assertFalse(b.js("!!document.querySelector('.left')"))

    def test_10_sites_are_sorted_by_share_of_5xx_not_by_their_number(self):
        def site(name, n, bad, ms=20):
            return [gen.line(site=name, ip=f"198.51.100.{i % 250 + 1}", ts=gen.T0 + i * 30, micros=str(ms * 1000), status="503" if i < bad else "200") for i in range(n)]
        self.open_lines("tri.log", site("beaucoup.example.com", 900, 60) + site("moitie.example.com", 40, 20, 90) + site("tout.example.com", 5, 5) + site("rien.example.com", 300, 0, 400)
                        + site("un.example.com", 200, 2, 50) + site("zero.example.com", 100, 0, 30), facets=5)  # pic du début présélectionné : trop court pour « Les plus lents »
        b = self.browser
        b.click("document.getElementById('clear')")
        b.wait("document.querySelector('.kpi[data-kpi=volume] .v').textContent === '1\u202f545 req'")
        names = "[...document.querySelectorAll('.sites .fv')].map((v) => v.dataset.val.split('.')[0])"
        b.click("document.querySelector('.sites .more')")
        for key, want in (("5xx", ["tout", "moitie", "beaucoup", "un", "rien", "zero"]), ("p95", ["rien", "moitie", "un", "zero", "beaucoup", "tout"]),
                          ("req", ["beaucoup", "rien", "un", "zero", "moitie", "tout"])):
            b.click(f"[...document.querySelectorAll('.sites .sort')].find((x) => x.textContent.startsWith('{key}'))")
            self.assertEqual(b.js(names), want, key)

    def test_11_unreadable_lines_and_missing_base_are_said_in_the_block(self):
        b = self.browser
        good = [gen.line(site=f"s{i % 9}.example.com", ip=f"198.51.100.{i % 250 + 1}", ts=gen.T0 + i * 60, micros="20000") for i in range(300)]
        self.open_lines("abime.log", good + ["bruit"] * 2700)
        self.assertEqual(b.js("document.getElementById('headline').textContent"), "Rien de critique sur les lignes lues")
        self.assertEqual(b.js("document.querySelector('.left').textContent"), "Non contrôlé : 2\u202f700 lignes illisibles sur 3\u202f000.")  # et pas de bouton : relire n'y changerait rien
        self.check_page()
        self.open_lines("presque.log", good + ["bruit"] * 2)
        self.assertEqual(b.js("document.getElementById('headline').textContent"), "Rien de critique")
        self.assertIn("Sur tout le fichier, 21 déc. 00:00–04:59, 2 lignes illisibles", b.js("document.querySelector('.watch').textContent"))

        bad = helpers.write(os.path.join(self.root, "sans-base.log"), [gen.line(ts=gen.T0 + i * 60, status="500") for i in range(300)])
        proc = subprocess.Popen([sys.executable, os.path.join(helpers.ROOT, "bin", "logpeek"), bad, "--no-open", "--no-facets", "--port", "0"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            b.goto(re.search(r"http://\S+/", proc.stderr.readline()).group())
            b.wait("document.querySelector('.watch .left')", 40)
            self.assertEqual(b.js("document.getElementById('headline').textContent"), "Sites non contrôlés : la base de filtres manque")
            text = b.js("document.querySelector('.page').textContent")
            self.assertIn("Aucune règle n'a été vérifiée", text)
            self.assertNotIn("Rien de critique", text)
            self.assertNotIn("Rapport complet", text)
            self.assertEqual(b.js(OVERFLOW), [])
        finally:
            b.goto("about:blank")  # la page quitte avant son serveur : sinon elle tente de s'y reconnecter pendant le test suivant
            proc.terminate()
            proc.wait(20)
            proc.stderr.close()

    def test_12_ambiguous_names_and_what_is_lost(self):
        """Nom ambigu : rouge pour ce qu'une IP qui sonde a reçu, orange pour le reste du site ; chaque clic montre ses réponses."""
        b, ask, spy = self.browser, test_watch.LogTests.ask, "203.0.113.66"
        spread = [gen.line(site=f"s{i % 9}.example.com", ip=f"198.51.100.{i % 250 + 1}", ts=gen.T0 + i * 20, micros="20000") for i in range(3000)]
        odd = ask("/certs/monkey.pem", 2, ip=spy) + ask("/langues/fr.key", 30, size="8123") + [x for p in ("/.env", "/.git/config", "/actuator", "/backup.zip", "/vendor/phpunit/x") for x in ask(p, ip=spy, status="404")]
        self.open_lines("ambigu.log", spread + odd + ask("/bilan.key.zip", 3, site="docs.example.com", size="2456789"))
        self.assertEqual(b.js("document.getElementById('headline').textContent"), "a.example.com a répondu 200 sur /certs/monkey.pem, nom ambigu, à vérifier")
        self.assertEqual([t.replace("\u00a0", " ") for t in b.js("[...document.querySelectorAll('.alert .nums')].map((x) => [...x.children].map((c) => c.textContent).join(' | '))")],
                         ["2 réponses 200 | 1,7 Ko, reçu par 1 IP qui sonde", "30 réponses 200 | 8,1 Ko, reçu par 30 IP", "3 réponses 200 | 2,4 Mo, trop gros pour une clé, reçu par 3 IP"])
        self.assertEqual(b.js("[...document.querySelectorAll('.alert')].map((x) => x.className)"), ["alert crit", "alert warn", "alert warn"])
        self.check_page()
        self.shot("nom-ambigu.png")
        for k, n in ((0, 2), (1, 30), (2, 3)):
            b.js(f"document.querySelectorAll('.alert')[{k}].click()")
            b.wait(f"document.querySelector('.kpi[data-kpi=volume] .v').textContent === '{n} req'")
            self.assertEqual(b.js("[...document.querySelectorAll('.alert')].map((x) => x.getAttribute('aria-pressed'))"), [str(i == k).lower() for i in range(3)])
            self.assertEqual(b.js(OVERFLOW), [])
        b.js("document.getElementById('clear').click()")

        self.open_lines("une.log", spread[:50] + ["bruit"], facets=5)
        self.assertEqual(b.js("document.querySelector('.left').textContent"), "Non contrôlé : 1 ligne illisible sur 51.")

        # logpeek s'arrête juste après avoir servi la page : le titre ne promet plus une réponse, et un clic réessaie
        lost = b.call("Page.addScriptToEvaluateOnNewDocument", source="""window.down = true; const real = window.fetch;
            window.fetch = (url, ...rest) => !window.down || !String(url).startsWith("/api/query") ? real(url, ...rest)
                : window.down === "occupé" ? Promise.resolve(new Response('{"progress": {}}', {status: 503})) : Promise.reject(new TypeError("arrêté"));""")
        try:
            b.goto("about:blank")
            b.goto(self.server.url)
            b.wait("document.getElementById('headline').textContent === 'Sites non contrôlés : logpeek ne répond plus'")
            self.assertIn("Aucune règle n'a été vérifiée", b.js("document.getElementById('watch').textContent"))
            b.js("window.down = 'occupé'; document.getElementById('clear').click()")
            b.wait("document.getElementById('headline').textContent === \"Recherche de ce qu'il faut regarder…\"")  # il répond de nouveau, sans avoir fini
            b.js("window.down = false")
            b.wait("document.getElementById('headline').textContent.startsWith('Rien de critique')")
        finally:
            b.call("Page.removeScriptToEvaluateOnNewDocument", identifier=lost["identifier"])


if __name__ == "__main__":
    unittest.main()
