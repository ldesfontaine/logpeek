"""Bloc « À regarder » : une règle par test, aux bornes de chaque seuil, puis sur de vraies lignes. Données fictives."""

import itertools
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import helpers  # chemins de tests/fixtures compris
import gen_vhost_node as gen
from logpeek import analyzer, check, cli, latency, thresholds, watch
from logpeek.facets import parse_query
from logpeek.parser import NO_VALUE
from logpeek.render_html import mask_view

BIN = os.path.join(helpers.ROOT, "bin", "logpeek")
SITE = "a.example.com"


def hist(*groups):
    """``(durée en ms, nombre)`` → histogramme du site."""
    out = {}
    for ms, n in groups:
        out[latency.bin_of(ms)] = out.get(latency.bin_of(ms), 0) + n
    return out


def site(n=1000, c5=0, rt=None, v=SITE):
    return {"v": v, "n": n, "c5": c5, "rt": rt or {}}


def rules(*sites, **kw):
    return [(a["level"], a["rule"]) for a in watch.evaluate(list(sites), **kw)["rows"]]


class ThresholdTests(unittest.TestCase):
    """Une règle par test : juste dessous, pile au seuil, et le minimum de requêtes ou d'erreurs non atteint."""

    def test_thresholds_live_in_one_file(self):
        self.assertEqual({k: v for k, v in vars(thresholds).items() if k.isupper()}, {
            "LEAK_MIN": 1, "LEAK_CODES": (200, 206), "ERR_CRIT_SHARE": 0.05, "ERR_CRIT_MIN": 10, "P95_CRIT_MS": 5000, "P95_MIN": 20, "ERR_WARN_SHARE": 0.01, "ERR_WARN_MIN": 5,
            "MEDIAN_WARN_MS": 1000, "MEDIAN_MIN": 20, "IP_SHARE": 0.30, "IP_SITE_MIN": 200, "SCAN_CODES": (401, 403, 404),
            "SCAN_MIN": 50, "MAX_LINES": 5, "MAX_PER_RULE": 2})

    def test_sensitive_file_served(self):
        """Une seule réponse suffit ; aucune, rien. Passe avant tout autre rouge."""
        self.assertEqual(rules(site(), leaks=[(SITE, {}, 900)]), [])
        self.assertEqual(rules(site(), leaks=[(SITE, {("/.env", 200): 1}, 1)]), [("crit", "leak")])
        self.assertEqual([r for _, r in rules(site(100, 90, hist((9000, 100))), leaks=[("z.example.com", {("/.env", 206): 1}, 1)])],
                         ["leak", "err-crit", "p95"])
        with mock.patch.object(thresholds, "LEAK_MIN", 3):
            for n, want in ((2, []), (3, [("crit", "leak")])):
                self.assertEqual(rules(site(), leaks=[(SITE, {("/.env", 200): n}, 9)]), want, n)

    def test_errors_critical(self):
        for n, c5, want in ((200, 10, "err-crit"), (201, 10, "err-warn"), (1000, 50, "err-crit"), (1000, 49, "err-warn"),
                            (20, 9, "err-warn"), (180, 9, "err-warn"), (10, 10, "err-crit")):
            self.assertEqual([r for _, r in rules(site(n, c5))], [want], (n, c5))

    def test_errors_to_watch(self):
        for n, c5, want in ((500, 5, ["err-warn"]), (501, 5, []), (700, 7, ["err-warn"]), (1000, 10, ["err-warn"]), (1000, 9, []),
                            (100, 4, []), (4, 4, [])):
            self.assertEqual([r for _, r in rules(site(n, c5))], want, (n, c5))

    def test_p95_critical(self):
        for fast, slow_ms, slow, want in ((19, 5000, 1, []), (18, 5000, 2, ["p95"]), (18, 4999, 2, []), (94, 5000, 6, ["p95"]),
                                          (95, 5000, 5, []), (17, 9000, 2, []), (0, 5000, 20, ["p95"]), (0, 90_000, 19, [])):
            found = rules(site(fast + slow, rt=hist((40, fast), (slow_ms, slow)) if fast else hist((slow_ms, slow))))
            self.assertEqual([r for _, r in found], want, (fast, slow_ms, slow))

    def test_median_to_watch(self):
        for fast, slow_ms, slow, want in ((10, 1000, 10, []), (9, 1000, 11, ["median"]), (9, 999, 11, []), (50, 1000, 50, []),
                                          (49, 1000, 51, ["median"]), (8, 1000, 11, [])):
            self.assertEqual([r for _, r in rules(site(fast + slow, rt=hist((40, fast), (slow_ms, slow))))], want, (fast, slow_ms, slow))

    def test_dominant_ip(self):
        for hits, n, want in ((61, 200, ["ip"]), (60, 200, []), (199, 199, []), (301, 1000, ["ip"]), (300, 1000, [])):
            self.assertEqual([r for _, r in rules(site(n), shares=[(SITE, "203.0.113.9", hits, n)])], want, (hits, n))

    def test_scan(self):
        for hits, want in ((49, []), (50, ["scan"])):
            self.assertEqual([r for _, r in rules(site(), scans=[("203.0.113.9", hits, 80, [SITE])])], want, hits)

    def test_threshold_is_exact_at_the_millisecond(self):
        """La décision est un compte exact, même si la valeur affichée est lue dans une classe à ±12 %."""
        rnd = random.Random(4)
        for limit, percent in ((thresholds.P95_CRIT_MS, 95), (thresholds.MEDIAN_WARN_MS, 50)):
            self.assertIn(limit, latency.EDGES)
            for _ in range(400):
                values = sorted(limit + rnd.randrange(-3, 3) for _ in range(rnd.randrange(20, 80)))
                exact = values[-(-percent * len(values) // 100) - 1]
                self.assertEqual(latency.reaches(hist(*((v, 1) for v in values)), percent, limit), exact >= limit, values)


class BlockTests(unittest.TestCase):
    def test_one_line_per_site_and_measure(self):
        slow = hist((2000, 80), (9000, 20))
        found = watch.evaluate([site(100, 50, slow)], timed=True)
        self.assertEqual([a["rule"] for a in found["rows"]], ["err-crit", "p95"])  # ni « err-warn » ni « median » en plus
        self.assertIn("médiane ≈ 2,", found["rows"][1]["figure"])  # la médiane n'est pas perdue pour autant
        self.assertEqual((found["total"], found["rules"]["median"], found["rules"]["err-warn"]), (2, 0, 0))

    def test_order_is_defined_and_stable(self):
        sites = [site(1000, 60, v="b.example.com"), site(1000, 20, v="c.example.com"), site(4000, 300, v="d.example.com"),
                 site(1000, 60, v="a.example.com"), site(100, rt=hist((7000, 100)), v="z.example.com"),
                 site(2000, 20, v="e.example.com")]
        extra = {"shares": [(SITE, "203.0.113.9", 900, 1000)], "scans": [("203.0.113.8", 5000, 5000, [SITE])]}
        want = ["d.example.com", "a.example.com", "b.example.com", "z.example.com", "e.example.com"]  # égalité : plus de requêtes, puis nom
        for seed in range(20):
            random.Random(seed).shuffle(sites)
            found = watch.evaluate(sites, **extra)
            self.assertEqual([a["site"] for a in found["rows"]], want)
            self.assertEqual((found["total"], found["crit"]), (8, 4))
        self.assertEqual([r for r, _, _ in watch.RULES], ["leak", "err-crit", "p95", "err-warn", "median", "ip", "scan"])

    def test_nothing_is_invented(self):
        found = watch.evaluate([site(5000, 4)])
        self.assertEqual((found["rows"], found["total"], found["sites"], found["n"]), ([], 0, 1, 5000))
        self.assertEqual(watch.evaluate([])["total"], 0)

    def test_a_share_never_comes_without_its_requests(self):
        found = watch.evaluate([site(1000, 60)], shares=[(SITE, "203.0.113.9", 900, 1000)])["rows"]
        self.assertEqual([(a["figure"], a["basis"]) for a in found],
                         [("6,0\u00a0% de 5xx", "60 sur 1\u202f000 requêtes"), ("90\u00a0% du trafic", "900 sur 1\u202f000 requêtes")])

    def test_a_share_next_to_a_threshold_never_reads_as_the_threshold(self):
        """61 sur 200 déclenche « plus de 30 % » : 30,5 %, pas 30 %. Et ce qui ne déclenche rien ne s'affiche pas au seuil."""
        def figure(**kw):
            return watch.evaluate([site(kw.pop("n", 200), kw.pop("c5", 0), kw.pop("rt", None))], **kw)["rows"][0]["figure"]
        self.assertEqual(figure(shares=[(SITE, "203.0.113.9", 61, 200)]), "30,5\u00a0% du trafic")
        self.assertEqual(figure(shares=[(SITE, "203.0.113.9", 30_001, 100_000)]), "30,001\u00a0% du trafic")
        self.assertEqual(figure(n=1000, c5=50), "5,0\u00a0% de 5xx")  # pile au seuil, qui déclenche : il s'affiche
        self.assertEqual(figure(n=2010, c5=101), "5,02\u00a0% de 5xx")
        self.assertEqual(figure(n=2010, c5=100), "4,98\u00a0% de 5xx")  # orange, pas rouge
        self.assertEqual(figure(n=9990, c5=100), "1,001\u00a0% de 5xx")
        self.assertEqual([analyzer.fmt_pct(x) for x in (0, 0.0001, 0.0006)], ["0\u00a0%", "< 0,1\u00a0%", "0,1\u00a0%"])
        for limit in analyzer.LIMITS:
            for k in range(1, 400):
                share = limit / 100 + k * (-1) ** k / 50_000
                if 0 < share < 1:
                    shown = float(analyzer.fmt_pct(share).split("\u00a0")[0].replace(",", "."))
                    self.assertEqual(shown > limit, share * 100 > limit, share)
                    self.assertNotEqual(shown, limit, share)
        for ms, want in ((4960, "4,9\u00a0s"), (4999, "4,9\u00a0s"), (5000, "5,0\u00a0s"), (999, "990\u00a0ms"), (125, "130\u00a0ms"), (1000, "1,0\u00a0s")):
            self.assertEqual(latency.fmt_ms(ms), want)
        self.assertLess(latency.quantile(hist((4999, 20)), 1.0), 5000)  # interpolé dans sa classe, sans atteindre le seuil

    def test_unreadable_ip_and_missing_site(self):
        for ip in (NO_VALUE, "-", "unknown", ""):
            self.assertEqual(rules(site(), shares=[(SITE, ip, 900, 1000)], scans=[(ip, 900, 900, [SITE])]), [], ip)
        title = watch.evaluate([site(1000, 60, v=NO_VALUE)])["rows"][0]["title"]
        self.assertEqual(title, "Ce log répond souvent en erreur")
        found = watch.evaluate([site(1000, 60, v=NO_VALUE), site()])["rows"][0]
        self.assertEqual((found["title"], found["filter"]["vhost"]), ("Le trafic sans vhost répond souvent en erreur", [NO_VALUE]))


class SelectionTests(unittest.TestCase):
    """Quelles alertes prennent les 5 lignes : chaque règle a sa chance, le rouge ne cède jamais sa place à l'orange."""

    @staticmethod
    def crits(n, v="crit"):
        return [site(1000, 100 + k, v=f"{v}{k}.example.com") for k in range(n)]

    @staticmethod
    def warns(n, v="warn"):
        return [site(1000, 20 + k, v=f"{v}{k}.example.com") for k in range(n)]

    @staticmethod
    def medians(n, v="lent"):
        return [site(100, rt=hist((int(1100 * 1.2 ** k), 100)), v=f"{v}{k}.example.com") for k in range(n)]

    @staticmethod
    def p95s(n, v="tres-lent"):
        return [site(100, rt=hist((int(6000 * 1.2 ** k), 100)), v=f"{v}{k}.example.com") for k in range(n)]

    @staticmethod
    def shares(n):
        return [(f"ip{k}.example.com", f"203.0.113.{k + 1}", 500 + k, 1000) for k in range(n)]

    @staticmethod
    def scans(n):
        return [(f"198.51.100.{k + 1}", 60 + k, 90, [SITE]) for k in range(n)]

    @staticmethod
    def leaks(n):
        return [(f"fuite{k}.example.com", {("/.env", 200): 1 + k}, 9) for k in range(n)]

    def check(self, found, rows):
        """Ce qui doit rester vrai de toute sélection ; ``rows`` : règles attendues, dans l'ordre affiché."""
        shown = found["rows"]
        self.assertEqual([a["rule"] for a in shown], rows)
        self.assertEqual(len(shown), min(found["total"], thresholds.MAX_LINES))
        self.assertEqual(found["total"], sum(found["rules"].values()))
        ranks = [[r for r, _, _ in watch.RULES].index(a["rule"]) for a in shown]
        self.assertEqual(ranks, sorted(ranks))  # du plus grave au moins grave
        self.assertEqual(sum(a["level"] == "crit" for a in shown), min(found["crit"], thresholds.MAX_LINES))  # aucun rouge écarté pour un orange
        self.assertEqual(len({(a["rule"], a["site"], a["ip"]) for a in shown}), len(shown))  # jamais deux fois la même

    def test_real_case_shows_the_scan_and_a_dominant_ip(self):
        """17 alertes, dont 1 rouge : les 8 médianes ne cachent plus le scan ni les IP dominantes."""
        found = watch.evaluate(self.crits(1) + self.warns(1) + self.medians(8), self.shares(6), self.scans(1), timed=True)
        self.assertEqual((found["total"], found["crit"]), (17, 1))
        self.assertEqual({r: n for r, n in found["rules"].items() if n}, {"err-crit": 1, "err-warn": 1, "median": 8, "ip": 6, "scan": 1})
        self.check(found, ["err-crit", "err-warn", "median", "ip", "scan"])
        self.assertEqual([a["site"] for a in found["rows"][1:4]], ["warn0.example.com", "lent7.example.com", "ip5.example.com"])  # la pire de chaque règle

    def test_at_most_two_lines_while_another_rule_waits(self):
        self.check(watch.evaluate(self.medians(8), self.shares(6), timed=True), ["median", "median", "median", "ip", "ip"])
        self.check(watch.evaluate(self.medians(8), self.shares(6), self.scans(1), timed=True), ["median", "median", "ip", "ip", "scan"])
        self.check(watch.evaluate(self.medians(8), self.shares(6), self.scans(4), timed=True), ["median", "median", "ip", "ip", "scan"])
        self.check(watch.evaluate(self.medians(8), self.shares(1), timed=True), ["median"] * 4 + ["ip"])  # place restante : complétée

    def test_single_rule_with_more_than_five_alerts_fills_the_block(self):
        found = watch.evaluate(self.medians(9), timed=True)
        self.check(found, ["median"] * 5)
        self.assertEqual([a["site"] for a in found["rows"]], [f"lent{k}.example.com" for k in (8, 7, 6, 5, 4)])
        self.assertEqual(found["total"] - len(found["rows"]), 4)

    def test_more_than_five_critical_leave_no_room_for_orange(self):
        crowd = (self.shares(6), self.scans(3))
        self.check(watch.evaluate(self.crits(7) + self.medians(8), *crowd, timed=True), ["err-crit"] * 5)
        self.check(watch.evaluate(self.crits(7) + self.p95s(7) + self.medians(3), *crowd, timed=True), ["err-crit"] * 3 + ["p95"] * 2)
        found = watch.evaluate(self.crits(7) + self.p95s(7), *crowd, self.leaks(7), timed=True)
        self.check(found, ["leak", "leak", "err-crit", "err-crit", "p95"])
        self.assertEqual((found["crit"], found["total"]), (21, 30))
        self.assertEqual(found["rows"][0]["site"], "fuite6.example.com")
        self.check(watch.evaluate(self.crits(4) + self.medians(8), *crowd, timed=True), ["err-crit"] * 4 + ["median"])  # 4 rouges de la même règle

    def test_fewer_than_five_are_all_shown(self):
        self.check(watch.evaluate([site()]), [])
        self.check(watch.evaluate(self.medians(4), timed=True), ["median"] * 4)
        self.check(watch.evaluate(self.crits(1) + self.medians(3), timed=True), ["err-crit"] + ["median"] * 3)
        self.check(watch.evaluate(self.crits(3), self.shares(2)), ["err-crit"] * 3 + ["ip"] * 2)

    def test_ties_give_the_same_block_whatever_the_reading_order(self):
        sites = [site(1000, 100, v=f"r{k}.example.com") for k in range(3)] + [site(100, rt=hist((1500, 100)), v=f"m{k}.example.com") for k in range(6)]
        shares = [(f"i{k}.example.com", f"203.0.113.{k + 1}", 500, 1000) for k in range(6)]
        want = ["r0.example.com", "r1.example.com", "r2.example.com", "m0.example.com", "i0.example.com"]  # égalité : le nom départage
        for seed in range(30):
            rnd = random.Random(seed)
            rnd.shuffle(sites)
            rnd.shuffle(shares)
            self.assertEqual([a["site"] for a in watch.evaluate(sites, shares, timed=True)["rows"]], want, seed)

    def test_first_line_is_always_the_worst_alert(self):
        rnd = random.Random(11)
        for _ in range(300):
            many = [self.crits(rnd.randrange(8)) + self.warns(rnd.randrange(8)) + self.medians(rnd.randrange(8)) + self.p95s(rnd.randrange(4)),
                    self.shares(rnd.randrange(8)), self.scans(rnd.randrange(8)), self.leaks(rnd.randrange(3))]
            found = watch.evaluate(*many, timed=True)
            self.check(found, [a["rule"] for a in found["rows"]])
            with mock.patch.object(thresholds, "MAX_LINES", 1000):
                every = watch.evaluate(*many, timed=True)["rows"]
            self.assertEqual(found["rows"][:1], every[:1])
            keys = [a["title"] for a in every]
            self.assertEqual([a["title"] for a in found["rows"]], sorted((a["title"] for a in found["rows"]), key=keys.index))
            for level in ("crit", "warn"):  # la règle demandée, telle quelle : plus de 2 lignes seulement si personne n'attend
                shown = [a["rule"] for a in found["rows"] if a["level"] == level]
                waiting = {r for r, n in found["rules"].items() if n and dict((x, y) for x, y, _ in watch.RULES)[r] == level and r not in shown}
                if waiting:
                    self.assertLessEqual(max((shown.count(r) for r in shown), default=0), 2, (shown, waiting))

    def test_cap_is_a_setting(self):
        self.assertEqual(thresholds.MAX_PER_RULE, 2)
        with mock.patch.object(thresholds, "MAX_PER_RULE", 1):
            self.check(watch.evaluate(self.medians(8), self.shares(6), timed=True), ["median"] * 4 + ["ip"])


class LogTests(unittest.TestCase):
    """Depuis de vraies lignes jusqu'à la vue filtrée."""

    def store(self, lines, ratio=3, name="node1.log"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = helpers.write(os.path.join(tmp.name, name), lines)
        report, store = cli.run_with_facets(cli.build_parser().parse_args([path, "--all"]), gate=False)
        self.addCleanup(store.close)
        store.rollup_ratio = ratio
        store.build()
        self.assertEqual(store.status, "ready", store.error)
        return report, store

    @staticmethod
    def many(n, start=0, **kw):
        """``n`` lignes d'autant d'IP différentes : aucune ne domine."""
        return [gen.line(ip=f"198.51.{100 + i // 250}.{i % 250 + 1}", ts=gen.T0 + (start + i) * 7, micros=kw.get("micros", "20000"),
                         **{k: v for k, v in kw.items() if k != "micros"}) for i in range(n)]

    def incident(self):
        lines = self.many(300, site="err.example.com") + self.many(40, 300, site="err.example.com", status="502")
        lines += self.many(100, site="lent.example.com", micros="7000000")
        lines += self.many(700, site="peu.example.com") + self.many(8, 700, site="peu.example.com", status="500")
        lines += self.many(100, site="moyen.example.com", micros="1500000")
        lines += self.many(150, site="api.example.com") + [gen.line(site="api.example.com", ip="203.0.113.40", ts=gen.T0 + i, micros="9000") for i in range(150)]
        lines += [gen.line(site=f"s{i % 7}.example.com", ip="203.0.113.77", ts=gen.T0 + i, status=("401", "403", "404")[i % 3], micros="9000") for i in range(90)]
        lines += [gen.line(site="s1.example.com", ip="203.0.113.77", ts=gen.T0 + i, micros="9000") for i in range(10)]
        return lines

    def test_every_rule_from_real_lines_and_its_filter_shows_the_same_numbers(self):
        blocks = []
        for ratio in (3, 0, 10 ** 9):  # rollups choisis, tous gardés, aucun
            _, store = self.store(self.incident(), ratio)
            blocks.append(store.watch)
            shown = {a["rule"]: a for a in store.watch["rows"]}
            self.assertEqual(list(shown), ["err-crit", "p95", "err-warn", "median", "ip"])
            self.assertEqual((store.watch["total"], store.watch["rules"]["scan"]), (6, 1))
            for a, count in ((shown["err-crit"], 40), (shown["p95"], 100), (shown["err-warn"], 8), (shown["median"], 100), (shown["ip"], 150)):
                qs = "&".join(f"{dim}={v}" for dim, values in a["filter"].items() for v in values)
                view = store.query(parse_query(qs))
                self.assertEqual(view["totals"]["n"], count, qs)
                self.assertEqual(view["watch"], store.watch)  # le bloc ne bouge pas quand on filtre
        self.assertEqual(blocks[0], blocks[1])
        self.assertEqual(blocks[0], blocks[2])

    def test_peak_rate_is_never_below_the_median(self):
        """24 requêtes éparses sur 24 h : le pic est petit, pas nul, et la médiane des mêmes barres ne le dépasse pas."""
        lines = [gen.line(site="www.example.com", ts=gen.T0 + i * 60) for i in range(1440)]
        lines += [gen.line(site="rare.example.com", ts=gen.T0 + i * 3600, status="500") for i in range(24)]
        lines += [gen.line(site="www.example.com", ts=gen.T0 + 50_000 + i) for i in range(600)]
        report, store = self.store(lines)
        t0, step = report["series"]["t0"], report["series"]["step"]
        calm = f"from={t0 + 3 * step}&to={t0 + 40 * step}"
        for qs in ("", "vhost=rare.example.com", "vhost=rare.example.com&status=5xx", calm, calm + "&vhost=rare.example.com"):
            view = store.query(parse_query(qs))
            self.assertGreater(view["totals"]["max_rpm"], 0, qs)
            self.assertLessEqual(view["totals"]["median_rpm"], view["totals"]["max_rpm"], qs)
        view = store.query(parse_query("vhost=rare.example.com&status=5xx"))
        rate = next(k for k in view["kpis"] if k["id"] == "rate")
        self.assertEqual((rate["value"], rate["sub"]), (f"{analyzer.fmt_rpm(60 / step)} req/min", "au pic, médiane 0"))
        self.assertNotEqual(rate["value"], "0 req/min")
        self.assertEqual([analyzer.fmt_rpm(x) for x in (0, 0.03, 0.2, 1, 9.96, 215)], ["0", "< 0,1", "0,2", "1", "10", "215"])

    def test_scan_counts_one_ip_on_all_sites(self):
        lines = self.many(500, site="www.example.com")
        lines += [gen.line(site=f"s{i % 7}.example.com", ip="203.0.113.77", ts=gen.T0 + i, status=("401", "403", "404")[i % 3]) for i in range(50)]
        lines += [gen.line(site="www.example.com", ip="203.0.113.78", ts=gen.T0 + i, status="404") for i in range(60)]
        _, store = self.store(lines)
        one, many = store.watch["rows"]
        self.assertEqual(one["title"], "www.example.com subit un scan possible depuis 203.0.113.78")  # un seul site : nommé
        self.assertEqual((many["title"], many["n"]), ("7 sites subissent un scan possible depuis 203.0.113.77", 50))
        view = store.query(parse_query("ip=203.0.113.77&status=401&status=403&status=404"))
        self.assertEqual(view["totals"]["n"], 50)

    def test_sensitive_file_only_counts_when_content_was_sent(self):
        calm = self.many(300, site="www.example.com")
        paths = ("/.env", "/.git/config", "/backup.zip", "/dump.sql.gz", "/wp-config.php.bak", "/actuator/heapdump")
        def ask(status, path, site="a.example.com", k=0):
            return gen.line(site=site, ip="203.0.113.7", ts=gen.T0 + k, status=status, request=f"GET {path} HTTP/1.1", micros="9000")
        refused = [ask(s, p, k=i) for i, p in enumerate(paths) for s in ("301", "302", "304", "403", "404", "204", "500", "-")]
        ordinary = [ask("200", p) for p in ("/", "/wp-config.php", "/wp-login.php", "/.well-known/security.txt", "/environment", "/actuator/health")]
        _, store = self.store(calm + refused + ordinary)
        self.assertEqual(store.watch["rules"]["leak"], 0)
        for ratio in (3, 0, 10 ** 9):
            for path in paths:
                for code in ("200", "206"):
                    _, store = self.store(calm + refused + ordinary + [ask(code, path)], ratio)
                    first = store.watch["rows"][0]
                    self.assertEqual((first["rule"], first["level"], first["figure"]), ("leak", "crit", f"1 réponse {code}"))
                    self.assertEqual(first["title"], f"a.example.com a répondu {code} sur {path}, à vérifier")
                    self.assertEqual(first["basis"], "sur 49 requêtes de fichiers sensibles")
                    if ratio:
                        break

    def test_one_line_per_site_for_sensitive_files_and_its_filter(self):
        def ask(site, path, status, n):
            return [gen.line(site=site, ip="203.0.113.7", ts=gen.T0 + i, status=status, request=f"GET {path} HTTP/1.1") for i in range(n)]
        long = "/" + "x" * 90 + "/.env"
        lines = self.many(300, site="www.example.com") + ask("a.example.com", "/.env", "200", 2) + ask("a.example.com", "/.git/HEAD", "206", 3)
        lines += ask("a.example.com", "/.git/config", "200", 1) + ask("a.example.com", "/.env", "404", 4) + ask("a.example.com", "/", "200", 9)
        lines += ask("b.example.com", long, "200", 1) + [gen.line(site="www.example.com", ts=gen.T0, status="500")] * 40
        _, store = self.store(lines)
        a, b, errors = store.watch["rows"][:3]
        self.assertEqual((a["title"], a["figure"], a["basis"]), ("a.example.com a répondu 200 ou 206 sur /.git/HEAD et 2 autres chemins, à vérifier",
                                                                 "6 réponses 200 ou 206", "sur 10 requêtes de fichiers sensibles"))
        self.assertEqual((b["site"], errors["rule"], store.watch["rules"]["leak"]), ("b.example.com", "err-crit", 2))
        self.assertIn("…, à vérifier", b["phrase"])
        for alert, count, seen in ((a, 6, {"/.env", "/.git/HEAD", "/.git/config"}), (b, 1, {long})):
            qs = "&".join(f"{dim}={v}" for dim, values in alert["filter"].items() for v in values)
            view = store.query(parse_query(qs))
            self.assertEqual(view["totals"]["n"], count)
            self.assertEqual({r["v"] for r in view["facets"]["uri"]["rows"]}, seen)  # le clic montre les chemins entiers
            self.assertEqual(view["actions"][0]["id"], "block-probes")
            self.assertEqual(view["causes"], [])  # le bloc l'a déjà dit

    def test_head_alone_is_no_red_alert_and_never_counted(self):
        def ask(method, n, path="/.env", site="a.example.com"):
            return [gen.line(site=site, ip="203.0.113.7", ts=gen.T0 + i, request=f"{method} {path} HTTP/1.1") for i in range(n)]
        calm = self.many(300, site="www.example.com")
        for ratio in (3, 0, 10 ** 9):
            _, store = self.store(calm + ask("HEAD", 9), ratio)
            self.assertEqual(store.watch["rules"]["leak"], 0)
            _, store = self.store(calm + ask("HEAD", 9) + ask("GET", 2) + ask("HEAD", 4, site="b.example.com"), ratio)
            alert = store.watch["rows"][0]
            self.assertEqual((store.watch["rules"]["leak"], alert["site"], alert["figure"]), (1, "a.example.com", "2 réponses 200"))
            qs = "&".join(f"{dim}={v}" for dim, values in alert["filter"].items() for v in values)
            self.assertEqual(store.query(parse_query(qs))["totals"]["n"], 2, qs)  # le clic écarte aussi les HEAD

    def test_encoded_long_and_key_paths_reach_the_block(self):
        calm = self.many(300, site="www.example.com")
        for path, shown in (("/%2eenv", "/.env"), ("/.%65nv", "/.env"), ("/" + "a" * 170 + "/.env", None), ("/id_rsa", "/id_rsa"), ("/server.key", "/server.key")):
            _, store = self.store(calm + [gen.line(site="a.example.com", ts=gen.T0, request=f"GET {path} HTTP/1.1")])
            self.assertEqual(store.watch["rules"]["leak"], 1, path)
            if shown:
                self.assertIn(f"a répondu 200 sur {shown}, à vérifier", store.watch["rows"][0]["phrase"])
        _, store = self.store(calm + [gen.line(site="a.example.com", ts=gen.T0, request=f"GET {p} HTTP/1.1") for p in ("/.gitignore", "/%252eenv", "/id_rsa.pub", "/cert.pem")])
        self.assertEqual(store.watch["total"], 0)

    def test_client_closed_request_is_not_a_server_error(self):
        """499 (visiteur parti) et 600 ne sont pas des 5xx ; 500 et 599 en sont."""
        for ratio in (3, 0, 10 ** 9):
            _, store = self.store(self.many(100, site="a.example.com") + self.many(60, 100, site="a.example.com", status="499") + self.many(60, 200, site="a.example.com", status="600"), ratio)
            self.assertEqual(store.watch["total"], 0, store.watch["rows"])
            _, store = self.store(self.many(100, site="a.example.com") + self.many(6, 100, site="a.example.com", status="500") + self.many(6, 200, site="a.example.com", status="599"), ratio)
            self.assertEqual([(a["rule"], a["basis"]) for a in store.watch["rows"]], [("err-crit", "12 sur 112 requêtes")])

    def test_scan_only_counts_its_three_codes(self):
        for ratio in (3, 0, 10 ** 9):
            calm = self.many(300, site="www.example.com")
            others = [gen.line(site="www.example.com", ip="203.0.113.7", ts=gen.T0 + i * 9 + k, status=code) for k, code in enumerate(("429", "400", "402", "405", "410")) for i in range(17)]
            _, store = self.store(calm + others, ratio)  # 85 refus, aucun en 401, 403 ou 404
            self.assertEqual(store.watch["rules"]["scan"], 0)
            _, store = self.store(calm + others + [gen.line(site="www.example.com", ip="203.0.113.7", ts=gen.T0 + i, status="403") for i in range(50)], ratio)
            self.assertEqual([a["figure"] for a in store.watch["rows"] if a["rule"] == "scan"], ["50 réponses 401, 403, 404"])

    def test_dominant_ip_at_its_threshold_from_real_lines(self):
        """61 requêtes sur 200 (30,5 %) déclenchent, 60 non : le tri préalable fait en base ne doit pas être plus sévère."""
        for ratio in (3, 0, 10 ** 9):
            for hits, want in ((60, 0), (61, 1)):
                one = [gen.line(site="a.example.com", ip="203.0.113.7", ts=gen.T0 + i, micros="9000") for i in range(hits)]
                _, store = self.store(self.many(200 - hits, site="a.example.com") + one, ratio)
                self.assertEqual(store.watch["rules"]["ip"], want, (hits, ratio))

    def test_redirects_and_304_alone_are_never_an_alert(self):
        lines = [x for code in ("301", "302", "304") for x in self.many(400, site=f"r{code}.example.com", status=code)]
        lines += [gen.line(site="r301.example.com", ip="203.0.113.5", ts=gen.T0 + i, status=code) for code in ("301", "302", "304") for i in range(55)]
        _, store = self.store(lines)
        self.assertEqual(store.watch["total"], 0)
        self.assertEqual(store.query(parse_query("vhost=r301.example.com"))["causes"], [])

    def test_lines_without_ip_code_or_duration(self):
        lines = self.many(300, site="www.example.com")
        lines += [gen.line(site="www.example.com", ip="-", ts=gen.T0 + i) for i in range(400)]  # 57 % sans IP : pas « une IP »
        lines += [gen.line(site="www.example.com", ip="-", ts=gen.T0 + i, status="404") for i in range(90)]
        lines += self.many(100, 400, site="coupe.example.com", status="-") + self.many(4, 500, site="coupe.example.com", status="500")
        lines += self.many(60, site="muet.example.com", micros="-") + self.many(19, 60, site="muet.example.com", micros="8000000")
        _, store = self.store(lines)
        self.assertEqual(store.watch["total"], 0, store.watch["rows"])
        _, store = self.store(self.many(100, site="coupe.example.com", status="-") + self.many(5, 100, site="coupe.example.com", status="500"))
        self.assertEqual([a["basis"] for a in store.watch["rows"]], ["5 sur 105 requêtes"])  # sans code : comptées, jamais en erreur
        _, store = self.store(lines + self.many(1, 90, site="muet.example.com", micros="8000000"))  # 20e durée : la règle s'applique
        self.assertEqual([(a["rule"], a["n"], a["basis"]) for a in store.watch["rows"]], [("p95", 20, "20 requêtes avec une durée")])

    def test_no_duration_in_the_log_no_time_rule(self):
        _, report, store = helpers.build_store(helpers.meta_incident_lines())
        self.addCleanup(store.close)
        self.assertFalse(store.watch["timed"])
        self.assertEqual((store.watch["rules"]["p95"], store.watch["rules"]["median"]), (0, 0))
        self.assertNotIn("p95", store.query(parse_query(""))["facets"]["vhost"]["rows"][0])

    def test_masked_export_hides_the_ip(self):
        _, store = self.store(self.incident())
        view = mask_view(store.query(parse_query("")))
        self.assertNotIn("203.0.113.40", json.dumps(view))
        self.assertIn("203.0.113.0/24", json.dumps(view["watch"]))

    def test_every_site_of_the_view_with_its_numbers(self):
        """194 puis 2 000 sites : tous dans la réponse, 5xx et p95 compris, le filtre de site n'en retire aucun."""
        for count in (194, 2000):
            rnd, want, lines = random.Random(count), {}, []
            for k in range(count):
                name, n = f"s{k}.example.com", rnd.randrange(1, 40 if count == 194 else 4)
                bad = rnd.randrange(0, n + 1)
                want[name] = (n, bad)
                lines += self.many(n - bad, k, site=name) + self.many(bad, k, site=name, status="503")
            _, store = self.store(lines)
            for qs in ("", "vhost=s3.example.com", "no_vhost=s3.example.com"):
                rows = store.query(parse_query(qs))["facets"]["vhost"]["rows"]
                self.assertEqual({r["v"]: (r["n"], r["c5"]) for r in rows}, want, (count, qs))
                self.assertEqual({r["v"] for r in rows if r["p95"] is not None}, {v for v, (n, _) in want.items() if n >= 20})
            self.assertEqual([r["n"] for r in rows], sorted((r["n"] for r in rows), reverse=True))


class CoverageTests(unittest.TestCase):
    """Ce que le bloc a contrôlé est écrit, et « Rien de critique » n'est jamais dit d'un fichier lu en partie."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name

    def days(self, name="node1.log", start=0, days=3, status="200"):
        """Une requête toutes les 10 minutes ; le premier jour, tout en ``status``."""
        return helpers.write(os.path.join(self.root, name), [gen.line(ip=f"198.51.100.{i % 250 + 1}", ts=gen.T0 + start * 86400 + i * 600, status=status if i < 144 else "200")
                                                            for i in range(144 * days)])

    def cover(self, *argv):
        return cli.run_with_facets(cli.build_parser().parse_args(list(argv)), gate=False, facets=False)[0]["coverage"]

    def test_each_way_of_reading_part_of_a_file(self):
        path = self.days()
        for options, on, whole in ((["--all"], "sur tout le fichier", True), ([], "sur les dernières 24 h", False), (["--last", "1h"], "sur la dernière heure", False),
                                   (["--last", "90m"], "sur les dernières 90 min", False), (["--since", "2026-12-22T10:00:00+01:00"], "depuis le 22 déc. 10:00", False),
                                   (["--last", "4d"], "sur tout le fichier", True), (["--all", "--max-lines", "50"], "sur les lignes lues", False)):
            c = self.cover(path, *options)
            self.assertEqual((c["on"], c["whole"]), (on, whole), options)
        c = self.cover(path)
        self.assertEqual((c["first"], c["period"]), ("21 déc. 00:00", "22 déc. 23:50 au 23 déc. 23:50"))
        self.assertGreater(c["older"], 280)
        self.assertEqual(self.cover(path, "--all")["period"], "21 déc. 00:00 au 23 déc. 23:50")

    def test_skipped_rotations_and_unreadable_files_are_said(self):
        self.days("access.log", start=6, days=3)
        self.days("access.log.1", start=3)
        self.days("access.log.2", start=0)
        c = self.cover(self.root)
        self.assertEqual((c["whole"], c["unread"], c["on"]), (False, 2, "sur les dernières 24 h"))
        c = self.cover(self.root, "--all")
        self.assertEqual((c["whole"], c["on"]), (True, "sur tous les fichiers"))
        helpers.write(os.path.join(self.root, "autre.access.log"), ["illisible"] * 9)
        c = self.cover(self.root, "--all")
        self.assertEqual((c["whole"], c["failed"], c["on"]), (False, 1, "sur les fichiers lus"))

    def test_check_says_its_period(self):
        path = self.days(status="500")
        run = lambda *o: subprocess.run([sys.executable, BIN, path, "--check", *o], capture_output=True, text=True, timeout=60).stdout  # noqa: E731
        self.assertIn("À regarder, sur tout le fichier, noms remplacés\n  période           21 déc. 00:00 au 23 déc. 23:50, heure des logs\n", run())
        part = run("--max-lines", "20")
        self.assertIn("À regarder, sur les lignes lues, noms remplacés", part)
        self.assertIn("21 déc. 00:00–03:10, heure des logs ; le reste n'est pas contrôlé", part)
        self.days()
        self.assertIn("Rien de critique sur les lignes lues", run("--max-lines", "20"))
        self.assertIn("Rien de critique sur tout le fichier", run())

    def test_whole_file_is_read_again_on_request_and_stays_so(self):
        path = self.days(status="500")
        workspace = cli.Workspace(cli.build_parser().parse_args(["--no-open"]))
        report, store, reload = workspace.load("path", path)
        self.addCleanup(store.close)
        self.assertFalse(report["coverage"]["whole"])
        for whole in (True, False):  # « Relire » ensuite ne revient pas à 24 h
            report, store = reload(whole) if whole else reload()
            self.addCleanup(store.close)
            self.assertTrue(report["coverage"]["whole"])
            self.assertEqual(store.watch["rules"]["err-crit"], 1)


class CheckTests(unittest.TestCase):
    def test_same_alerts_without_any_name(self):
        lines = LogTests("incident").incident()
        with tempfile.TemporaryDirectory() as tmp:
            lines += [gen.line(site="fuite.example.com", status=s, ts=gen.T0 + k, request="GET /.env HTTP/1.1") for k, s in enumerate(("200", "206", "404"))]
            path = helpers.write(os.path.join(tmp, "node1.log"), lines)
            out = subprocess.run([sys.executable, BIN, path, "--check"], capture_output=True, text=True, timeout=60)
            bare = subprocess.run([sys.executable, BIN, path, "--check", "--no-facets"], capture_output=True, text=True, timeout=60)
        self.assertEqual((out.returncode, out.stderr), (0, ""))
        text = re.sub(r"[\u00a0\u202f ]+", " ", out.stdout)
        for part in ("1. critique site A 2 réponses 200 ou 206, sur 3 requêtes de fichiers sensibles", "2. critique site B 12 % de 5xx, 40 sur 340 requêtes",
                     "3. critique site C p95 ≈ 7,", "4. à surveiller site D 1,1 % de 5xx, 8 sur 708 requêtes", "alertes 7, dont 3 critiques et 5 affichées",
                     "critique fichier sensible servi, 1 réponse 200 ou 206 au moins 1", "à surveiller une IP, plus de 30 % d'un site 1",
                     "critique 5xx, 5 % et 10 erreurs au moins 1", "à surveiller une IP, 50 réponses 401, 403, 404 au moins 1"):
            self.assertIn(part, text)
        for leak in ("example", "err.", "lent.", "fuite.", "/.env", ".env", "203.0.113", "198.51", "2001:db8", "/produit", "Mozilla"):
            self.assertNotIn(leak, out.stdout)
        self.assertIn("non calculé", bare.stdout)

    def test_letters_go_on_after_z_and_several_sites_are_counted(self):
        self.assertEqual([check._letters(k) for k in (0, 25, 26, 51, 52, 701, 702)], ["A", "Z", "AA", "AZ", "BA", "ZZ", "AAA"])
        seen = watch.evaluate([site()], scans=[("203.0.113.9", 70, 80, ["x.example.com", "y.example.com"])])
        text = "\n".join(check._watch(seen))
        self.assertIn("2 sites, IP 1", text)
        self.assertIn("aucune durée dans le log", text)
        self.assertNotIn("example", text)
        self.assertIn("Rien de critique", "\n".join(check._watch(watch.evaluate([site()]))))

    def test_labels_are_aligned_and_agree_in_number(self):
        def lines(seen):
            return [x.replace("\u202f", " ").replace("\u00a0", " ") for x in check._watch(seen)]
        one = lines(watch.evaluate([site(1000, 100)] + SelectionTests.medians(2), timed=True))
        self.assertIn("  alertes           3, dont 1 critique et 3 affichées", one)
        self.assertIn("  alertes           1, dont 0 critique et 1 affichée", lines(watch.evaluate(SelectionTests.medians(1), timed=True)))
        self.assertIn("  alertes           9, dont 9 critiques et 5 affichées", lines(watch.evaluate(SelectionTests.crits(9))))
        self.assertIn("  alertes           0, dont 0 critique et 0 affichée", lines(watch.evaluate([site()])))
        table = one[one.index("Alertes par règle") + 1:]
        self.assertEqual(len(table), len(watch.RULES))
        starts = {re.search(r" {2,}(\d+)$", x).start(1) for x in table}  # deux espaces au moins, même colonne partout
        self.assertEqual(len(starts), 1, "\n".join(table))

    def test_calm_log(self):
        lines = list(itertools.islice(gen.lines(per_s=1), 300))
        lines = [x for x in lines if "StatusCode:500" not in x and "/export/" not in x]
        with tempfile.TemporaryDirectory() as tmp:
            out = subprocess.run([sys.executable, BIN, helpers.write(os.path.join(tmp, "node1.log"), lines), "--check"],
                                 capture_output=True, text=True, timeout=60)
        self.assertIn("aucun seuil dépassé", out.stdout)


if __name__ == "__main__":
    unittest.main()
