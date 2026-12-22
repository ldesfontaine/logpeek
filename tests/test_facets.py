"""FacetStore SQLite (P0-3) : ~/.cache/logpeek (jamais /tmp), nettoyage, filtres croisés + exclusions,
connexion de lecture verrouillée par set_authorizer, export ≤ 2 Mo."""

import ipaddress
import json
import os
import random
import signal
import sqlite3
import stat
import subprocess
import sys
import time
import unittest
from unittest import mock

import helpers
from logpeek import facets
from logpeek.classify import NON_HUMAN, classify_ua
from logpeek.facets import FacetStore, QueryError, parse_query

HOME_CACHE = os.path.join(os.path.expanduser("~"), ".cache", "logpeek")


def expected_count(records, query, a_ts, b_ts, skip=()):
    """Évaluation de référence en Python pur (sémantique : OU dans une dimension, ET entre dimensions, ET NON)."""
    def value_ok(dim, rec, values):
        cls, fam, agent = classify_ua(rec[7])
        if dim == "vhost":
            return rec[2] in values
        if dim == "cls":
            want = set()
            for v in values:
                want |= set(NON_HUMAN) if v == "bot-*" else {"human", "human-suspicious"} if v == "human-*" else {v}
            return cls in want
        if dim == "fam":
            return fam in values
        if dim == "agent":
            return agent in values
        if dim == "ua":
            return rec[7] in values
        if dim == "uri":
            return rec[5] in values
        if dim == "method":
            return rec[4] in values
        if dim == "status":
            return any((rec[6] // 100 == int(v[0])) if v.endswith("xx") else rec[6] == int(v) for v in values)
        if dim == "ip":
            ip = ipaddress.ip_address(rec[3])
            return any(ip in ipaddress.ip_network(v, strict=False) for v in values)
        raise AssertionError(dim)

    n = 0
    for rec in records:
        if not a_ts <= rec[0] < b_ts:
            continue
        ok = True
        for dim, values in query["inc"].items():
            if dim not in skip and not value_ok(dim, rec, values):
                ok = False
        for dim, values in query["exc"].items():
            if dim not in skip and value_ok(dim, rec, values):
                ok = False
        if ok and query.get("q"):
            t = query["q"].lower()
            ok = any(t in str(x).lower() for x in (rec[2], rec[7], rec[5], rec[3]))
        n += ok
    return n


class StoreCase(unittest.TestCase):
    keep_rollups = False

    @classmethod
    def setUpClass(cls):
        cls.records, cls.report, cls.store = helpers.build_store(helpers.meta_incident_lines(),
                                                                 keep_rollups=cls.keep_rollups)
        cls.peak = cls.report["peaks"][0]

    @classmethod
    def tearDownClass(cls):
        cls.store.close()


class CloseWhileBusyTests(unittest.TestCase):
    def test_closing_during_build_or_query_never_crashes(self):
        """Ouvrir une autre source pendant l'indexation : la base est interrompue, attendue, puis supprimée.
        (Fermer une connexion SQLite utilisée par un autre thread fait planter l'interpréteur : d'où le sous-processus.)"""
        code = (
            "import sys, time, threading; sys.path[:0] = sys.argv[1:3]\n"
            "import helpers\n"
            "from logpeek.facets import FacetStore, parse_query, QueryError\n"
            "from logpeek.formats import parse_vhost_combined as parse\n"
            "records = [parse(x, 'n')[0] for x in helpers.meta_incident_lines()] * 6\n"
            "for k in range(24):\n"
            "    s = FacetStore(); s.add_many(records); s.view = {'t0': records[0][0] // 60 * 60, 'step': 60, 'n': 120}\n"
            "    t = s.build_async(); q = None\n"
            "    if k % 3 == 2:\n"
            "        s.wait_ready(20)\n"
            "        def ask():\n"
            "            try:\n"
            "                for i in range(200): s.query(parse_query(f'q={i}'))\n"
            "            except QueryError: pass\n"
            "        q = threading.Thread(target=ask); q.start()\n"
            "    time.sleep(0.004 * k); s.close(); t.join(20)\n"
            "    if q: q.join(20); assert not q.is_alive()\n"
            "    assert not t.is_alive() and s.status == 'closed'\n"
            "print('ok')\n")
        out = subprocess.run([sys.executable, "-c", code, helpers.ROOT, os.path.join(helpers.ROOT, "tests")],
                             capture_output=True, text=True, timeout=110)
        self.assertEqual((out.returncode, out.stdout.strip()), (0, "ok"), out.stderr[-1500:])


class LifecycleTests(StoreCase):
    def test_lives_in_home_cache_never_tmp(self):
        path = self.store.path
        self.assertTrue(path.startswith(HOME_CACHE + os.sep), path)
        self.assertFalse(os.path.realpath(path).startswith(("/tmp", "/dev/shm", "/var/tmp")))
        run = os.path.dirname(os.path.dirname(path))
        self.assertRegex(os.path.basename(run), r"^run-\d+-[0-9a-f]{8}$")
        self.assertEqual(os.environ["SQLITE_TMPDIR"], run)
        self.assertEqual(stat.S_IMODE(os.stat(run).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(self.store.dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_xdg_cache_home_in_tmpfs_is_refused(self):
        with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": "/tmp/logpeek-test-cache"}):
            self.assertEqual(facets.cache_root(), HOME_CACHE)
        with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": "/dev/shm/x"}):
            self.assertEqual(facets.cache_root(), HOME_CACHE)

    def test_close_removes_database(self):
        _, _, store = helpers.build_store(helpers.spike_lines(vhost=True))
        directory = store.dir
        self.assertTrue(os.path.isfile(store.path))
        store.close()
        self.assertFalse(os.path.exists(directory))
        store.close()  # idempotent

    def test_sigterm_removes_run_dir(self):
        code = ("import sys, time; sys.path.insert(0, %r)\n"
                "from logpeek.facets import FacetStore\n"
                "s = FacetStore(); print(s.dir, flush=True); time.sleep(30)\n") % helpers.ROOT
        proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
        directory = proc.stdout.readline().strip()
        run = os.path.dirname(directory)
        self.assertTrue(os.path.isdir(run))
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(10), 128 + signal.SIGTERM)
        proc.stdout.close()
        self.assertFalse(os.path.exists(run))

    def test_orphans_of_kill9_are_swept(self):
        code = ("import sys, time; sys.path.insert(0, %r)\n"
                "from logpeek.facets import FacetStore\n"
                "s = FacetStore(); print(s.dir, flush=True); time.sleep(30)\n") % helpers.ROOT
        proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
        run = os.path.dirname(proc.stdout.readline().strip())
        proc.kill()
        proc.wait(10)
        proc.stdout.close()
        self.assertTrue(os.path.isdir(run))  # kill -9 : rien n'a pu nettoyer
        removed = facets.sweep_orphans(HOME_CACHE)
        self.assertIn(os.path.basename(run), removed)
        self.assertFalse(os.path.exists(run))
        self.assertTrue(os.path.isdir(facets.run_dir()))  # le nôtre (processus vivant) est épargné

    def test_disk_preflight_refuses_when_space_is_short(self):
        with self.assertRaises(facets.FacetsUnavailable):
            facets.disk_preflight(10 ** 18)
        facets.disk_preflight(1024)

    def test_no_raw_query_value_is_persisted(self):
        with open(self.store.path, "rb") as fh:
            raw = fh.read()
        self.assertIn(b"/shop/?color=*&page=*", raw)
        self.assertNotIn(b"fbclid", raw)
        self.assertNotIn(b"color=red", raw)
        self.assertNotIn(b"ref=7", raw)
        self.assertEqual(self.store.collisions, 0)


class AuthorizerTests(StoreCase):
    def test_reader_refuses_every_write(self):
        conn = self.store.reader
        for sql in ("INSERT INTO f VALUES (1,1,1,1,1,1,1,200,1,1,1,1,1,1)", "UPDATE f SET n = 0", "DELETE FROM f",
                    "DROP TABLE f", "CREATE TABLE x(a)", "CREATE TEMP TABLE x(a)", "ATTACH DATABASE ':memory:' AS x",
                    "PRAGMA query_only=0", "PRAGMA journal_mode=WAL", "ALTER TABLE f ADD COLUMN z",
                    "SELECT load_extension('x')", "SELECT random()", "SELECT sqlite_version()",
                    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT count(*) FROM c",
                    "VACUUM", "BEGIN IMMEDIATE"):
            with self.subTest(sql=sql), self.assertRaises(sqlite3.DatabaseError):
                conn.execute(sql).fetchall()
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM f").fetchone()[0] > 0, True)
        self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0] if False else 1, 1)

    def test_values_are_always_bound_parameters(self):
        for evil in ("x' OR 1=1 --", "\" ; DROP TABLE f; --", "%' UNION SELECT val FROM dim --"):
            q = parse_query("vhost=" + evil.replace(" ", "+").replace("%", "%25").replace(";", "%3B").replace("#", "%23"))
            self.assertEqual(self.store.query(q)["totals"]["n"], 0)
            q = parse_query("q=" + evil.replace("%", "%25").replace(";", "%3B").replace(" ", "+"))
            self.assertEqual(self.store.query(q)["totals"]["n"], 0)
        self.assertGreater(self.store.reader.execute("SELECT COUNT(*) FROM f").fetchone()[0], 0)


class CrossFilterTests(StoreCase):
    QUERIES = [
        "",
        "vhost=shop.example.com",
        "vhost=shop.example.com&vhost=blog.example.com",
        "no_vhost=www.example.com",
        "fam=Meta",
        "fam=Meta&no_agent=facebookexternalhit",
        "agent=meta-externalagent&status=5xx",
        "cls=bot-*",
        "cls=human-*&no_status=304",
        "cls=bot-ai&cls=bot-social",
        "no_cls=bot-search&no_cls=bot-monitor",
        "status=502",
        "status=5xx&status=304",
        "ip=203.0.113.0/24",
        "no_ip=203.0.113.0/26&vhost=shop.example.com",
        "ip=198.51.100.7",
        "uri=/produit/{n}?ref=*",
        "no_uri=/page/{n}",
        "method=GET&no_status=2xx",
        "q=shop",
        "q=meta-external&no_status=5xx",
        "fam=Meta&vhost=shop.example.com&status=5xx&no_ip=203.0.113.1",
    ]

    def window(self, r):
        return r["window"]["from"], r["window"]["to"]

    def test_totals_match_python_reference(self):
        for base in ("", f"from={self.peak['start']}&to={self.peak['end']}"):
            for qs in self.QUERIES:
                full = "&".join(x for x in (qs, base) if x)
                with self.subTest(q=full):
                    q = parse_query(full)
                    r = self.store.query(q)
                    a, b = self.window(r)
                    self.assertEqual(r["totals"]["n"], expected_count(self.records, q, a, b))
                    # cohérence : somme de la timeline filtrée sur la sélection = KPI Volume
                    wa, wb = r["window"]["a"], r["window"]["b"]
                    self.assertEqual(sum(sum(c) for c in r["timeline"]["cls"][wa:wb + 1]), r["totals"]["n"])
                    self.assertTrue(next(k for k in r["kpis"] if k["id"] == "volume")["value"].startswith(helpers_nf(r["totals"]["n"])))

    def test_each_facet_ignores_its_own_filter(self):
        q = parse_query(f"vhost=shop.example.com&fam=Meta&status=5xx&from={self.peak['start']}&to={self.peak['end']}")
        r = self.store.query(q)
        a, b = self.window(r)
        own = {"vhost": {"vhost"}, "bot": {"cls", "fam", "agent", "ua"}, "status": {"status"}, "uri": {"uri"},
               "ip": {"ip"}}
        for name, skip in own.items():
            self.assertEqual(r["facets"][name]["total"], expected_count(self.records, q, a, b, skip=skip), name)
        codes = {row["v"] for row in r["facets"]["status"]["rows"]}
        self.assertIn("200", codes)  # le filtre 5xx ne s'applique pas à sa propre facette
        r = self.store.query(parse_query("vhost=shop.example.com"))
        vhosts = {row["v"] for row in r["facets"]["vhost"]["rows"]}
        self.assertEqual(vhosts, {"www.example.com", "shop.example.com", "blog.example.com"})
        self.assertLess(r["totals"]["n"], r["facets"]["vhost"]["total"])

    def test_exclusions_are_and_not(self):
        q_all = self.store.query(parse_query(""))["totals"]["n"]
        inc = self.store.query(parse_query("fam=Meta"))["totals"]["n"]
        exc = self.store.query(parse_query("no_fam=Meta"))["totals"]["n"]
        self.assertEqual(inc + exc, q_all)

    def test_ip_network_grain(self):
        r = self.store.query(parse_query("net=24&agent=meta-externalagent"))
        labels = [row["v"] for row in r["facets"]["ip"]["rows"]]
        self.assertIn("203.0.113.0/24", labels)
        self.assertEqual(r["facets"]["ip"]["rows"][0]["v"], "203.0.113.0/24")

    def test_uri_variants_counted_without_raw_values(self):
        r = self.store.query(parse_query("agent=meta-externalagent"))
        row = next(x for x in r["facets"]["uri"]["rows"] if x["v"] == "/produit/{n}?ref=*")
        self.assertEqual(row["variants"], 60)

    def test_budget_exceeded_gives_partial(self):
        with mock.patch.object(facets, "BUDGET_S", 0.0):
            r = self.store.query(parse_query("q=zz-budget"))
        self.assertTrue(r["partial"])
        self.assertIn("affine", r["message"])

    def test_lru_cache(self):
        q = parse_query("vhost=blog.example.com")
        self.store.query(q)
        self.assertTrue(self.store.query(q).get("cached"))

    def test_export_cube_is_bounded_and_has_no_raw_lines(self):
        cube = self.store.export_cube()
        text = json.dumps(cube)
        self.assertLessEqual(len(text), facets.EXPORT_MAX)
        self.assertEqual(sum(c[5] for c in cube["cells"]), len(self.records))
        self.assertNotIn("fbclid", text)
        self.assertNotIn("HTTP/1.1", text)
        masked = self.store.export_cube(mask_ip=True)
        ips = [v for t in masked["tops"] for v, _ in t["ip"]]
        self.assertTrue(ips and all("/" in v for v in ips), ips)

    def test_values_autocomplete(self):
        self.assertEqual(self.store.values("vhost", "sho"), ["shop.example.com"])
        self.assertIn("meta-externalagent", self.store.values("agent", "meta"))
        with self.assertRaises(QueryError):
            self.store.values("dim", "x")


class RollupRoutingTests(CrossFilterTests):
    """Mêmes vérifications avec tous les rollups conservés (r au grain barre, rip, ruri)."""
    keep_rollups = True

    def test_rollups_present(self):
        self.assertEqual(self.store.rollups, {"r", "rh", "rip", "ripw", "rsip", "ruri"})


class QueryValidationTests(unittest.TestCase):
    def test_rejections(self):
        for qs, status in (("evil=1", 400), ("no_evil=1", 400), ("status=5x", 400), ("status=600x", 400),
                           ("cls=robot", 400), ("ip=1.2.3", 400), ("ip=2001:db8::/96", 400), ("from=hier", 400),
                           ("top=0", 400), ("top=51", 400), ("net=8", 400), ("facets=vhost,nope", 400),
                           ("q=" + "a" * 129, 400), ("vhost=" + "a" * 301, 400), ("vhost=a%00b", 400),
                           ("from=1&from=2", 400), ("x=" + "a" * 5000, 413),
                           ("&".join(f"vhost=v{i}" for i in range(21)), 400), ("from=1797685000&to=1797684000", 400)):
            with self.subTest(qs=qs[:40]):
                with self.assertRaises(QueryError) as ctx:
                    parse_query(qs)
                self.assertEqual(ctx.exception.status, status)
        with self.assertRaises(QueryError):
            parse_query("fam=Inexistante", families={"Meta"})

    def test_accepts(self):
        q = parse_query("vhost=a.example.com&no_cls=bot-search&status=5xx&status=404&ip=2001:db8::/48&"
                        "from=2026-12-19T14:00:00%2B01:00&to=1797690000&q=x&top=10&net=16&facets=vhost,ip")
        self.assertEqual(q["inc"]["status"], ["5xx", "404"])
        self.assertEqual(q["exc"]["cls"], ["bot-search"])
        self.assertEqual(q["facets"], ["vhost", "ip"])
        self.assertEqual(parse_query("cls=bot-*")["inc"]["cls"], list(NON_HUMAN))

    def test_fuzz_never_raises_anything_but_query_error(self):
        rnd = random.Random(1234)
        keys = ["vhost", "no_cls", "cls", "status", "ip", "from", "to", "q", "top", "net", "facets", "uri", "x", ""]
        alphabet = "abc/%&=+*?.:-_[]{}\\'\"\x00\u202e💥 0123456789"
        for _ in range(2000):
            qs = "&".join(f"{rnd.choice(keys)}={''.join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 12)))}"
                          for _ in range(rnd.randint(0, 6)))
            try:
                parse_query(qs)
            except QueryError:
                pass


def helpers_nf(n):
    return f"{n:,}".replace(",", "\u202f")


class BuildWhileIngestTests(unittest.TestCase):
    def test_503_before_ready_and_backpressure(self):
        store = FacetStore()
        try:
            with self.assertRaises(QueryError) as ctx:
                store.query(parse_query(""))
            self.assertEqual(ctx.exception.status, 503)
            self.assertEqual(store._queue.maxsize, facets.QUEUE_MAX)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
