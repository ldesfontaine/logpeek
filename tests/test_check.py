"""``--check`` (aucun contenu des logs), classement des plus lents, filtre par nœud, écrans. Données fictives."""

import itertools
import json
import math
import os
import random
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import helpers  # chemins de tests/fixtures compris
import gen_vhost_node as gen
from logpeek import analyzer, cli, facets, latency
from logpeek.actions import verify_command
from logpeek.facets import QueryError, parse_query
from logpeek.formats import parse_vhost_node
from logpeek.formats.vhost_node import SED
from logpeek.parser import NO_VALUE, NODE, PATH, RT, STATUS, VHOST
from logpeek.render_cli import render as render_cli
from logpeek.render_cli import render_json
from logpeek.render_html import render, render_home
from test_formats import USERS

BIN = os.path.join(helpers.ROOT, "bin", "logpeek")
HOSTILE = '<img src=x onerror="alert(1)"> 203.0.113.99 /secret-path'


def load(path, *options):
    """Rapport et base de filtres prêts, comme l'interface."""
    report, store = cli.run_with_facets(cli.build_parser().parse_args([path, "--all", *options]), gate=False)
    if store is not None:
        store.build()
    return report, store


def exact_quantile(values, q):
    return sorted(values)[math.ceil(len(values) * q) - 1]


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def run_check(self, name, lines):
        path = helpers.write(os.path.join(self.tmp.name, name), lines)
        out = subprocess.run([sys.executable, BIN, path, "--check"], capture_output=True, text=True, timeout=60)
        return out, re.sub(r"[\u202f ]+", " ", out.stdout)

    def test_counts_and_reasons_without_any_content(self):
        good = list(itertools.islice(gen.lines("noeud-prive"), 2000))
        good += [gen.line(node="noeud-prive", status="-", ts=gen.T0 + 90_000 + i) for i in range(3)]
        out, text = self.run_check("node1.log", good + [gen.line()[:-4], HOSTILE, "", HOSTILE])
        self.assertEqual((out.returncode, out.stderr), (0, ""))
        for part in ("format vhost_node", "lignes 2 007", "lues 2 003", "ignorées 3", "1 guillemets non fermés, ligne coupée",
                     "2 pas de date entre crochets", "vides 1", "lues, ignorées 2 003, 3", "nœuds, sites 1, 13", "mémoire max", "durée"):
            self.assertIn(part, text)
        without = sum(' StatusCode:- ' in x for x in good)
        self.assertIn(f"sans code HTTP {without}", text)
        for leak in ("example.com", "noeud-prive", "203.0.113", "2001:db8", "192.0.2", "Mozilla", "/produit", "secret", "<img"):
            self.assertNotIn(leak, out.stdout)

    def test_user_forms_in_real_proportions(self):
        """20 000 lignes : 31 utilisateurs vides, 3 nommés, 205 sans IP, 7 qui ne sont pas des requêtes."""
        good = itertools.islice(gen.lines("node1"), 19_993 - 31 - 3 - 205)
        lines = [*good, *(gen.line(user='"" ' if i % 2 else '""', ts=gen.T0 + i) for i in range(31)),
                 *(gen.line(user=u) for u in ("personne-privee ", "personne-privee", r'personne \"privee\" ')),
                 *(gen.line(ip="-", ts=gen.T0 + i) for i in range(205)), *["redemarrage du service"] * 7]
        random.Random(5).shuffle(lines)
        out, text = self.run_check("node1.log", lines)
        for part in ("format vhost_node", "lignes 20 000", "lues 19 993", "ignorées 7", "7 pas de date entre crochets", "sans IP 205"):
            self.assertIn(part, text)
        self.assertNotIn("privee", out.stdout + out.stderr)

    @unittest.skipUnless(os.path.exists("/proc/self/status"), "Linux seulement")
    def test_memory_is_not_the_one_of_the_launcher(self):
        path = helpers.write(os.path.join(self.tmp.name, "node1.log"), itertools.islice(gen.lines(), 50))
        code = ("import subprocess, sys; big = bytearray(b'x') * (400 * 1024 * 1024); "
                "subprocess.run([sys.executable, *sys.argv[1:]])")
        out = subprocess.run([sys.executable, "-c", code, BIN, path, "--check"], capture_output=True, text=True, timeout=60)
        self.assertLess(int(re.search(r"mémoire max\s+(\d+) Mo", out.stdout).group(1)), 200)

    def test_nothing_recognised(self):
        out, text = self.run_check("node1.log", [HOSTILE] * 3)
        self.assertEqual(out.returncode, 3)
        self.assertIn("format inconnu", text)
        self.assertIn("formats essayés vhost_node, vhost_combined, combined, JSON", text)
        self.assertNotIn("secret", out.stdout)

    def test_approximate_detection_is_said(self):
        _, text = self.run_check("proxy.log", ['x [21/Dec/2026:08:00:00 +0100] 192.0.2.1 "GET / HTTP/1.1" 200'] * 5)
        self.assertIn("format inconnu, détection approximative", text)


class RankingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.records = []
        for k in range(1, 5):
            lines = list(itertools.islice(gen.lines(f"front-{k}", per_s=0.5, sites=5), 3000))
            lines += [gen.line(node=f"front-{k}", site="rare.example.com", request="GET /rare HTTP/1.1", micros="90000000")] * 4
            helpers.write(os.path.join(cls.tmp.name, f"node{k}.log"), lines)
            cls.records += [parse_vhost_node(x, "")[0] for x in lines]
        cls.report, cls.store = load(cls.tmp.name)
        cls.addClassCleanup(cls.store.close)

    def durations(self, key, keep=lambda r: True):
        out = {}
        for r in self.records:
            if keep(r):
                out.setdefault(key(r), []).append(r[RT])
        return {k: v for k, v in out.items() if len(v) >= latency.MIN_RANKED}

    def assert_ranking(self, rows, want):
        self.assertEqual({k: n for k, n, *_ in rows}, {k: len(want[k]) for k, *_ in rows})
        for key, _, p50, p95 in rows:
            for got, q in ((p50, 0.5), (p95, 0.95)):
                exact = exact_quantile(want[key], q)
                self.assertLessEqual(abs(got - exact), 0.123 * exact + 1, (key, q, got, exact))  # ±12 %, à 1 ms près
        self.assertEqual([r[3] for r in rows], sorted((r[3] for r in rows), reverse=True))

    def test_sites_and_pages_match_a_python_reference(self):
        for qs, keep in (("", lambda r: True), ("node=front-2", lambda r: r[NODE] == "front-2"),
                         ("vhost=site1.example.com&no_status=5xx", lambda r: r[VHOST] == "site1.example.com" and r[STATUS] < 500),
                         ("method=GET&node=front-1", lambda r: r[NODE] == "front-1")):
            slow = self.store.query(parse_query(qs + "&top=50"))["slow"]
            sites, pages = self.durations(lambda r: r[VHOST], keep), self.durations(lambda r: (r[VHOST], r[PATH]), keep)
            self.assertEqual({r["v"] for r in slow["vhost"]}, set(sites), qs)
            self.assertEqual({(r["vhost"], r["v"]) for r in slow["uri"]}, set(pages), qs)
            self.assert_ranking([(r["v"], r["n"], r["p50"], r["p95"]) for r in slow["vhost"]], sites)
            self.assert_ranking([((r["vhost"], r["v"]), r["n"], r["p50"], r["p95"]) for r in slow["uri"]], pages)

    def test_same_ranking_with_and_without_rollups(self):
        lines = list(itertools.islice(gen.lines(sites=5), 4000))
        views = []
        for ratio in (0, 10 ** 9):  # tous les rollups gardés, puis aucun
            args = cli.build_parser().parse_args([helpers.write(os.path.join(self.tmp.name, f"r{ratio}.txt"), lines), "--all"])
            _, store = cli.run_with_facets(args, gate=False)
            self.addCleanup(store.close)
            store.rollup_ratio = ratio
            store.build()
            self.assertEqual("rlw" in store.rollups, ratio == 0)
            views.append([store.query(parse_query(qs)) for qs in ("", "status=404", "cls=bot-*", "method=GET")])
        for kept, facts in zip(*views):
            self.assertEqual((kept["slow"], kept["totals"]), (facts["slow"], facts["totals"]))

    def test_periods_give_the_same_numbers_with_and_without_rollups(self):
        """Périodes qui ne tombent pas sur des heures pleines, seules ou avec un site, une page, un nœud : résumés et lignes brutes
        doivent donner exactement la même vue."""
        lines = list(itertools.islice(gen.lines(per_s=0.4, sites=6), 9000))  # 6 h 15
        views = []
        for ratio in (0, 10 ** 9):
            args = cli.build_parser().parse_args([helpers.write(os.path.join(self.tmp.name, f"p{ratio}.txt"), lines), "--all"])
            report, store = cli.run_with_facets(args, gate=False)
            self.addCleanup(store.close)
            store.rollup_ratio = ratio
            store.build()
            self.assertEqual({"rlh", "rsip", "rlw"} <= store.rollups, ratio == 0)
            t0, got = report["series"]["t0"], {}
            for a, b in ((20, 220), (0, 50), (70, 110), (61, 179), (60, 180), (130, 375)):
                for extra in ("", "&vhost=site1.example.com", "&vhost=site1.example.com&uri=/produit/{n}", "&uri=/produit/{n}", "&no_vhost=site1.example.com", "&node=node1"):
                    view = store.query(parse_query(f"from={t0 + a * 60}&to={t0 + b * 60}{extra}"), budget=30)
                    got[(a, b, extra)] = {k: view[k] for k in ("totals", "base_totals", "slow", "facets", "timeline", "causes")}
            views.append(got)
        for key, kept in views[0].items():
            self.assertEqual(kept, views[1][key], key)
        inside = [r for r in (parse_vhost_node(x, "")[0] for x in lines if "StatusCode" in x) if t0 + 20 * 60 <= r[0] < t0 + 220 * 60]
        self.assertEqual(views[0][(20, 220, "")]["totals"]["latency"]["n"], sum(r[RT] is not None for r in inside))

    def test_rare_pages_are_not_ranked(self):
        slow = self.store.query(parse_query("top=50"))["slow"]
        self.assertEqual(sum(r[VHOST] == "rare.example.com" for r in self.records), 16)  # 90 s, mais 16 requêtes
        self.assertNotIn("rare.example.com", [r["v"] for r in slow["vhost"]])
        self.assertEqual(slow["min"], 20)

    def test_narrow_period_uses_another_path_and_stays_exact(self):
        t0 = self.report["series"]["t0"]
        a, b = t0 + 600, t0 + 1200
        slow = self.store.query(parse_query(f"from={a}&to={b}&top=50"))["slow"]
        self.assert_ranking([(r["v"], r["n"], r["p50"], r["p95"]) for r in slow["vhost"]],
                            self.durations(lambda r: r[VHOST], lambda r: a <= r[0] < b))

    def test_node_filter_and_facet(self):
        view = self.store.query(parse_query("node=front-3"))
        self.assertEqual(view["totals"]["n"], 3004)
        self.assertEqual({r["v"]: r["n"] for r in view["facets"]["node"]["rows"]}, {f"front-{k}": 3004 for k in range(1, 5)})
        self.assertEqual(self.store.query(parse_query("no_node=front-3"))["totals"]["n"], 3 * 3004)
        self.assertEqual(self.report["nodes"], [f"front-{k}" for k in range(1, 5)])
        self.assertEqual(self.store.values("node", "front"), self.report["nodes"])

    def test_missing_code_is_kept_apart_from_errors(self):
        missing = sum(r[STATUS] == 0 for r in self.records)
        self.assertGreater(missing, 0)
        view = self.store.query(parse_query("status=-"))
        self.assertEqual((view["totals"]["n"], view["totals"]["cls"]), (missing, [0, 0, 0, 0, missing]))
        self.assertIn({"v": "-", "n": missing}, [{k: r[k] for k in ("v", "n")} for r in view["facets"]["status"]["rows"]])
        self.assertEqual(self.report["totals"]["classes"]["5xx"], sum(r[STATUS] >= 500 for r in self.records))
        with self.assertRaises(QueryError):
            parse_query("status=--")

    def test_too_long_ranking_leaves_the_view_intact(self):
        q = parse_query("vhost=site2.example.com")
        with mock.patch.object(latency, "histograms", side_effect=facets.sqlite3.OperationalError("interrupted")):
            view = self.store.query(q)
        self.assertEqual((view["partial"], view["slow"]["partial"]), (False, True))
        self.assertGreater(view["totals"]["n"], 0)
        self.assertNotIn("partial", self.store.query(q)["slow"])  # résultat incomplet : jamais gardé en cache

    def test_no_duration_no_ranking(self):
        _, _, store = helpers.build_store(helpers.meta_incident_lines()[:200])
        self.addCleanup(store.close)
        view = store.query(parse_query(""))
        self.assertNotIn("slow", view)
        self.assertEqual(view["facets"]["node"]["rows"], [])  # un seul nœud : rien à filtrer


class CommandTests(unittest.TestCase):
    def test_copied_commands_find_the_right_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = helpers.write(os.path.join(tmp, "node1.log"),
                                 [gen.line(ip="203.0.113.9", status="502", request="GET /a HTTP/1.1")] * 3 +
                                 [gen.line(ip="203.0.113.8", status="-")] * 2 + [gen.line(status="200")])

            def sh(command):
                return subprocess.run(["sh", "-c", command], capture_output=True, text=True, check=True).stdout.split()
            for value, count in (("502", "3"), ("5xx", "3"), ("-", "2")):
                self.assertEqual(sh(verify_command({"inc": {"status": [value]}}, path, "vhost_node")), [count], value)
            tpl = {k: v["cmd"] for k, v in analyzer.command_templates("vhost_node", path).items()}
            self.assertEqual(sh(tpl["ip_count"].replace("{v}", "203.0.113.9")), ["3"])
            self.assertEqual(sh(tpl["ip_urls"].replace("{v}", "203.0.113.9")), ["3", '"GET', "/a"])
            self.assertEqual(sh(tpl["status_where"].replace("{v}", "502")), ["3", "www.example.com"])
            self.assertEqual(sh(tpl["vhost_codes"].replace("{v}", "www.example.com"))[:2], ["3", "StatusCode:502"])

    def test_user_field_never_shifts_nor_leaks(self):
        """Une ligne par forme : chaque commande trouve les bonnes colonnes, et le nom ne sort jamais."""
        lines = [gen.line(ip="203.0.113.9", status="502", request="GET /a HTTP/1.1", user=u, ua="Foo/1.0 BadBot") for u in USERS]
        name = re.compile(r"alice|jean|dupont|faux|al\\|203\.0\.113\.77|StatusCode:500")
        with tempfile.TemporaryDirectory() as tmp:
            path, n = helpers.write(os.path.join(tmp, "node1.log"), lines), str(len(lines))

            def sh(command):
                out = subprocess.run(["sh", "-c", command], capture_output=True, text=True, check=True)
                self.assertEqual(out.stderr, "")
                self.assertNotRegex(out.stdout, name)
                return out.stdout.split()
            tpl = {k: v["cmd"] for k, v in analyzer.command_templates("vhost_node", path).items()}
            for key, value, want in (("ip_count", "203.0.113.9", [n]), ("ip_urls", "203.0.113.9", [n, '"GET', "/a"]),
                                     ("req_who", "/a", [n, "203.0.113.9"]), ("status_where", "502", [n, "www.example.com"]),
                                     ("vhost_codes", "www.example.com", [n, "StatusCode:502"]), ("ua_who", "BadBot", [n, "203.0.113.9"]),
                                     ("minute", "[21/Dec/2026:00:00", [n])):
                self.assertEqual(sh(tpl[key].replace("{v}", shlex.quote(value))), want, key)
            for inc in ({}, {"status": ["502"]}, {"status": ["5xx"], "agent": ["BadBot"]}, {"ip": ["203.0.113.9"], "vhost": ["www.example.com"]}):
                self.assertEqual(sh(verify_command({"inc": inc}, path, "vhost_node")), [n], inc)
            self.assertIn("StatusCode:502", sh(verify_command({"inc": {}}, path, "vhost_node", tail="head -n 10")))  # échantillon

            report, store = load(path)  # ni dans le rapport, ni dans la base de filtres
            self.addCleanup(store.close)
            values = [v for v, in store.reader.execute("SELECT val FROM dim")]
            self.assertNotRegex(json.dumps([report, values], ensure_ascii=False), name)
            self.assertEqual(report["totals"]["requests"], len(lines))
        self.assertNotIn("sed", analyzer.command_templates("combined", "x")["ip_urls"]["cmd"])  # autres formats inchangés

    def test_sed_filter_is_portable_to_bsd(self):
        """macOS et BSD : seulement ce que POSIX définit, et le même résultat avec chaque ``sed`` présent."""
        script = re.fullmatch(r"LC_ALL=C sed -E '(s/.+/.+/)'", SED).group(1)  # -E seul : ni -r, ni -z, ni -i, ni \'
        pattern = script.split("/")[1]
        self.assertEqual(script.count("/"), 3)  # aucun drapeau, aucun « / » à échapper
        brackets = re.findall(r"\[\^?[^\]]+\]", pattern)
        self.assertEqual(set(brackets), {"[^ ]", '[^"]', r'[^"\\]'})  # antislash doublé : un seul, avant « ] », serait lu autrement en BSD
        outside = re.sub(r"\[\^?[^\]]+\]", "x", pattern)
        self.assertEqual(set(re.findall(r"\\.", outside)), {r"\\", r"\["})  # ni \s, \w, \b, \+, \|, \n : propres à GNU
        self.assertNotRegex(outside, r"\(\||\|\||\|\)|\(\?")  # alternative vide ou groupe (?:…) : refusés en BSD
        text = "\n".join([gen.line(user=u, host=r'a\"b', request=r'GET /x\"[y] HTTP/1.1') for u in USERS] + ["bruit", ""]) + "\n"
        want = "\n".join([gen.line(user="- ", host="-", request=r'GET /x\"[y] HTTP/1.1')] * len(USERS) + ["bruit", ""]) + "\n"
        gnu = subprocess.run(["sed", "--version"], capture_output=True, text=True).returncode == 0
        for tool in ("sed", *(["sed --posix"] if gnu else []), "gsed", "bsdsed", "busybox sed"):
            if shutil.which(tool.split()[0]):
                out = subprocess.run(["sh", "-c", SED.replace(" sed ", f" {tool} ")], input=text.encode(), capture_output=True)
                self.assertEqual((out.stdout.decode(), out.stderr), (want, b""), tool)

    def test_fail2ban_rule_reads_the_client_ip(self):
        from logpeek.actions import _fail2ban, _probe_block
        sample = gen.line(ip="203.0.113.9", request="GET /.env HTTP/1.1", ua="Foo/1.0 BadBot")
        jail = next(t["code"] for t in _probe_block(["/.env"], None, "/x/node1.log", "vhost_node")["tabs"] if t["name"] == "fail2ban")
        for text in (_fail2ban("x", "BadBot", "/x/node1.log", "vhost_node"), jail):
            rule = re.search(r"failregex = (.*)", text).group(1).replace("<HOST>", r"(?P<host>\S+)")
            for line in (sample, re.sub(r"\[[^]]*\]", "[]", sample)):  # fail2ban retire la date avant de comparer
                self.assertEqual(re.search(rule, line).group("host"), "203.0.113.9")
            self.assertIsNone(re.search(rule, gen.line()))
            for user in USERS:
                line = gen.line(ip="203.0.113.9", request="GET /.env HTTP/1.1", ua="Foo/1.0 BadBot", user=user)
                self.assertEqual(re.search(rule, line).group("host"), "203.0.113.9", user)
                self.assertIsNone(re.search(rule, gen.line(user=user)), user)
            # un nom d'utilisateur ne peut pas faire bannir quelqu'un
            self.assertIsNone(re.search(rule, gen.line(user=r'x [01/Jan/2020:00:00:00 +0000] \"GET /.env HTTP/1.1\" ')))
        tabs = [t["name"] for t in _probe_block(["/.env"], None, "/x/node1.log", "secours")["tabs"]]
        self.assertNotIn("fail2ban", tabs)  # format inconnu : aucune règle sûre


class ScreenTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def load(self, lines):
        report, store = load(helpers.write(os.path.join(self.tmp.name, "node1.log"), lines))
        if store is not None:
            self.addCleanup(store.close)
        return report

    def test_format_and_ignored_lines_are_on_screen(self):
        report = self.load(list(itertools.islice(gen.lines(), 100)) + ["bruit"] * 2)
        page = render(report, nonce="n")
        self.assertIn(">format vhost_node, 2 lignes ignorées</span>", page)
        self.assertIn("pas de date entre crochets : 2", page)
        self.assertNotIn("détection approximative", page.split('id="lp-data"')[0])
        self.assertIn("format vhost_node · 2 lignes ignorées", render_cli(report))

    def test_fallback_is_announced(self):
        report = self.load([f'x [21/Dec/2026:08:{m:02d}:00 +0100] "GET /{m} HTTP/1.1" 200' for m in range(30)])
        self.assertIn("détection approximative, 0 ligne ignorée</span>", render(report, nonce="n"))
        self.assertIn("▲ détection approximative", render_cli(report))
        self.assertEqual((report["totals"]["ips"], report["top"]["ip"]), (0, [[NO_VALUE, 30]]))  # IP non lue : pas comptée

    def test_nothing_read_shows_formats_and_the_escaped_line_on_this_screen_only(self):
        report = self.load([HOSTILE])
        page = render(report, nonce="n", toolbar={"csrf": "x"})
        self.assertIn("Formats essayés : vhost_node, vhost_combined, combined, JSON", page)
        self.assertIn("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;", page)
        self.assertNotIn("<img", page)
        self.assertIn("secret-path", render_cli(report))
        for public in (render(report, nonce="n", export=True), render_json(report)):
            self.assertNotIn("secret-path", public)

    def test_home_keeps_the_refused_line_as_text(self):
        workspace = cli.Workspace(cli.build_parser().parse_args(["--no-open"]))
        path = helpers.write(os.path.join(self.tmp.name, "access.log"), [HOSTILE])
        with self.assertRaises(cli.NothingRead) as caught:
            workspace.load("path", path)
        self.assertIn("Formats essayés : vhost_node", str(caught.exception))
        self.assertNotIn("secret-path", str(caught.exception))
        page = render_home(nonce="n", csrf="x", error=str(caught.exception), refused=caught.exception.line)
        self.assertIn("Première ligne refusée", page)
        self.assertNotIn("<img", page)
        self.assertNotIn("Première ligne refusée", render_home(nonce="n", csrf="x", error="autre erreur"))

    def test_report_stays_serialisable(self):
        report = self.load(list(itertools.islice(gen.lines(), 50)))
        info = json.loads(render_json(report))["reading"]
        self.assertEqual((info["formats"], info["approx"], info["parsed"], info["skipped"]), (["vhost_node"], False, 50, 0))


class HistogramTests(unittest.TestCase):
    def test_every_percentile_is_within_twelve_percent(self):
        rnd = random.Random(3)
        for _ in range(200):
            values = [int(rnd.lognormvariate(rnd.uniform(3, 8), rnd.uniform(0, 1.5))) + 10 for _ in range(rnd.randrange(20, 300))]
            hist = {}
            for v in values:
                hist[latency.bin_of(v)] = hist.get(latency.bin_of(v), 0) + 1
            for q in (0.5, 0.95):
                exact = exact_quantile(values, q)
                if exact < 100_000:  # dernière classe ouverte : 100 s et plus
                    self.assertLessEqual(abs(latency.quantile(hist, q) / exact - 1), 0.123, (exact, q))


if __name__ == "__main__":
    unittest.main()
