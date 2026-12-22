"""Agrégation en flux (mémoire bornée), pre-flight volume, nice/ionice, débit SSH, lecture série par hôte."""

import argparse
import gc
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import tracemalloc
import unittest

import helpers
from logpeek import analyzer
from logpeek.analyzer import Aggregator, Distinct, analyze
from logpeek.cli import volume_gate
from logpeek.formats import parse_combined
from logpeek.sources import (LoadOptions, RateLimitedReader, cat_command, load_all, parse_source,
                             plan_sources, preflight)

BIN = os.path.join(helpers.ROOT, "bin", "logpeek")
SOURCES = [{"node": "web1", "spec": "x", "files": [], "error": None}]
DAY = 86400


def rec(ts, ip="192.0.2.1", path="/", status=200, ua="Mozilla/5.0", vhost="—", node="web1"):
    return (ts, node, vhost, ip, "GET", path, status, ua)


class AggregatorTests(unittest.TestCase):
    T0 = 1_797_000_000 // 60 * 60

    def test_same_result_list_or_stream_in_batches(self):
        records = [parse_combined(line, "web1")[0] for line in helpers.spike_lines()]
        ref = analyze(records, sources=SOURCES, window={"last": None}, tz=3600)
        agg = Aggregator(tz=3600)
        for i in range(0, len(records), 97):
            agg.add_many(records[i:i + 97])
        streamed = analyze(agg, sources=SOURCES, window={"last": None}, tz=3600)
        for key in ("totals", "peaks", "verdict", "series", "top", "profiles"):
            self.assertEqual(streamed[key], ref[key], key)

    def test_slots_stay_bounded_with_high_cardinality(self):
        agg = Aggregator(tz=0)
        agg.add_many(rec(self.T0 + i % 600, ip=f"10.{i // 65536 % 256}.{i // 256 % 256}.{i % 256}",
                         path=f"/p/{i}", ua=f"ua-{i % 5000}") for i in range(60_000))
        for slot in agg.slots.values():
            self.assertTrue(all(len(c) <= analyzer.SLOT_CAP for c in slot.dims))
        for block in agg.blocks.values():
            self.assertTrue(all(len(c) <= analyzer.TOP_CAP for c in block.dims))
            self.assertLessEqual(len(block.ip_prof), analyzer.PROF_IP_CAP)
        self.assertEqual(sum(s.total for s in agg.slots.values()), 60_000)
        view = agg.finalize()
        self.assertEqual(sum(view["total"]), 60_000)
        self.assertAlmostEqual(view["ips"], 60_000, delta=60_000 * 0.06)  # HyperLogLog

    def test_heavy_hitter_survives_pruning(self):
        records = []
        for i in range(30_000):
            records.append(rec(self.T0 + i // 100, ip=f"198.51.100.{i % 250}" if i % 3 else "203.0.113.66",
                               path=f"/x/{i}"))
        agg = Aggregator(tz=0)
        agg.add_many(records)
        view = agg.finalize()
        ip, count = view["top"]["ip"].most_common(1)[0]
        self.assertEqual((ip, count), ("203.0.113.66", 10_000))
        self.assertEqual(view["ip_prof"]["203.0.113.66"][0], 10_000)

    def test_last_window_evicts_old_data_from_top_and_profiles(self):
        agg = Aggregator(tz=0, last=DAY)
        # 3 jours dans un seul fichier (rotation hebdomadaire) : le 1er jour est dominé par 192.0.2.99
        agg.add_many(rec(self.T0 + m * 60, ip="192.0.2.99" if m < 1440 else "198.51.100.7") for m in range(3 * 1440))
        self.assertLessEqual(len(agg.slots), 1441)
        self.assertLessEqual(len(agg.blocks), 26)
        view = agg.finalize()
        self.assertNotIn("192.0.2.99", view["top"]["ip"])
        self.assertNotIn("192.0.2.99", view["ip_prof"])
        self.assertEqual(sum(view["total"]), 1441)

    def test_long_span_coarsens_slots(self):
        agg = Aggregator(tz=3600)
        agg.add_many(rec(self.T0 + i * 300) for i in range(30 * 288))  # 30 jours, 1 req / 5 min
        self.assertLessEqual(len(agg.slots), analyzer.MAX_SLOTS)
        self.assertGreater(agg.width, 60)
        self.assertLessEqual(len(agg.blocks), analyzer.MAX_BLOCKS)
        view = agg.finalize()
        self.assertEqual(view["step"] % agg.width, 0)
        self.assertLessEqual(view["n"], analyzer.MAX_BUCKETS + 1)
        self.assertEqual(sum(view["total"]), 30 * 288)

    def test_distinct_exact_then_approx(self):
        d = Distinct()
        for i in range(1000):
            d.add(f"v{i % 300}")
        self.assertEqual(len(d), 300)
        other = Distinct()
        for i in range(20_000):
            other.add(f"w{i}")
        d.merge(other)
        self.assertAlmostEqual(len(d), 20_300, delta=20_300 * 0.06)


class StressTests(unittest.TestCase):
    LINES = 250_000

    def test_memory_stays_flat_on_250k_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "access.log.1.gz")
            lines = []
            for i in range(self.LINES):  # 7 h, IPs/URLs/UA quasi uniques : le pire cas pour la mémoire
                minute = i * 420 // self.LINES
                lines.append(helpers.clf(f"198.51.100.{i % 251}" if i % 7 else f"203.0.113.{i % 199}",
                                         minute % 60, i % 60, path=f"/shop/item/{i}?ref={i * 7919 % 100003}",
                                         ua=f"Mozilla/5.0 (build {i % 9973})", hour=10 + minute // 60,
                                         status=502 if i % 41 == 0 else 200))
            helpers.write(path, lines, gz=True)
            del lines
            gc.collect()
            tracemalloc.start()
            try:
                began = time.monotonic()
                agg = Aggregator(last=None)
                _, reports = load_all([parse_source(path)], LoadOptions(last=None), agg)
                report = analyze(agg, sources=SOURCES, window={"last": None})
                elapsed = time.monotonic() - began
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
        self.assertEqual(reports[0].files[0]["parsed"], self.LINES)
        self.assertEqual(report["totals"]["requests"], self.LINES)
        print(f"\n[stress] {self.LINES} lignes : pic RAM {peak / 2**20:.1f} Mo (tracemalloc), {elapsed:.1f} s",
              file=sys.stderr)
        self.assertLess(peak, 30 * 2**20)


def _args(**kw):
    base = {"warn_mb": 1.0, "max_bytes": 100 * 2**20, "yes": False}
    base.update(kw)
    return argparse.Namespace(**base)


class PreflightTests(unittest.TestCase):
    MB = 2**20

    def test_under_threshold_is_silent(self):
        err = io.StringIO()
        self.assertTrue(volume_gate({"files": 2, "bytes": self.MB // 2, "estimated": self.MB // 2, "gz": 0},
                                    _args(), interactive=False, err=err))
        self.assertEqual(err.getvalue(), "")

    def test_estimated_size_alone_triggers_warning(self):
        err = io.StringIO()
        pf = {"files": 3, "bytes": self.MB // 2, "estimated": 8 * self.MB, "gz": 3}
        self.assertTrue(volume_gate(pf, _args(yes=True), interactive=True, err=err, ask=self.fail))
        self.assertIn("3 fichiers", err.getvalue())
        self.assertIn("×8", err.getvalue())
        self.assertIn("--yes", err.getvalue())

    def test_interactive_answers(self):
        pf = {"files": 1, "bytes": 5 * self.MB, "estimated": 5 * self.MB, "gz": 0}
        for answer, expected in (("n\n", False), ("\n", False), ("", False), ("o\n", True), ("Oui\n", True),
                                 ("y\n", True)):
            with self.subTest(answer=answer):
                self.assertEqual(volume_gate(pf, _args(), interactive=True, err=io.StringIO(),
                                             ask=lambda prompt: answer), expected)

    def test_non_interactive_hard_cap(self):
        pf = {"files": 1, "bytes": 5 * self.MB, "estimated": 5 * self.MB, "gz": 0}
        err = io.StringIO()
        self.assertTrue(volume_gate(pf, _args(), interactive=False, err=err))
        self.assertIn("sous --max-bytes", err.getvalue())
        err = io.StringIO()
        self.assertFalse(volume_gate(pf, _args(max_bytes=self.MB), interactive=False, err=err))
        self.assertIn("arrêt sans rien lire", err.getvalue())
        self.assertTrue(volume_gate(pf, _args(max_bytes=self.MB, yes=True), interactive=False, err=io.StringIO()))

    def test_preflight_measures_local_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = helpers.write(os.path.join(tmp, "access.log"), [helpers.clf("192.0.2.1", m) for m in range(50)])
            b = helpers.write(os.path.join(tmp, "access.log.1.gz"), [helpers.clf("192.0.2.1", m) for m in range(50)],
                              gz=True)
            pf = preflight(plan_sources([parse_source(tmp)], LoadOptions()))
            size_a, size_b = os.path.getsize(a), os.path.getsize(b)
        self.assertEqual((pf["files"], pf["gz"]), (2, 1))
        self.assertEqual(pf["bytes"], size_a + size_b)
        self.assertEqual(pf["estimated"], size_a + 8 * size_b)

    def test_cli_refuses_then_accepts_with_yes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = helpers.write(os.path.join(tmp, "access.log"), helpers.spike_lines())
            run = lambda *a: subprocess.run([sys.executable, BIN, path, "--json", "--all", *a],  # noqa: E731
                                            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
            refused = run("--warn-mb", "0.01", "--max-bytes", "10k")
            self.assertEqual(refused.returncode, 4)
            self.assertEqual(refused.stdout, "")
            self.assertIn("volume important", refused.stderr)
            ok = run("--warn-mb", "0.01", "--max-bytes", "10k", "-y")
            self.assertEqual(ok.returncode, 2, ok.stderr)
            self.assertIn("--yes", ok.stderr)
            self.assertEqual(run("--warn-mb", "0.01").returncode, 2)  # sous le plafond dur : avertit et continue

    def test_max_lines_truncates(self):
        with tempfile.TemporaryDirectory() as tmp:
            helpers.write(os.path.join(tmp, "access.log"), [helpers.clf("192.0.2.1", m % 60, s) for m in range(60)
                                                            for s in range(10)])
            helpers.write(os.path.join(tmp, "access.log.1"), [helpers.clf("192.0.2.1", m, hour=13) for m in range(60)])
            _, reports = load_all([parse_source(tmp)], LoadOptions(last=None, max_lines=250))
        self.assertTrue(reports[0].truncated)
        self.assertEqual(reports[0].files[0]["lines"], 250)
        self.assertTrue(reports[0].files[1]["unread"])


class RemoteLoadTests(unittest.TestCase):
    def run_remote(self, path_env):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "a.log")
            with open(src, "w") as fh:
                fh.write("ligne 1\nligne 2\n")
            return subprocess.run(["/bin/sh", "-c", cat_command(src)], capture_output=True, text=True,
                                  env={"PATH": path_env})

    def bin_dir(self, tmp, names, fake_ionice=None):
        os.makedirs(tmp, exist_ok=True)
        for name in names:
            os.symlink(shutil.which(name), os.path.join(tmp, name))
        if fake_ionice is not None:
            with open(os.path.join(tmp, "ionice"), "w") as fh:
                fh.write(fake_ionice)
            os.chmod(os.path.join(tmp, "ionice"), 0o755)
        return tmp

    def test_cat_without_ionice_falls_back_silently(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self.run_remote(self.bin_dir(os.path.join(tmp, "b"), ["nice", "cat"]))
        self.assertEqual((out.returncode, out.stdout, out.stderr), (0, "ligne 1\nligne 2\n", ""))

    def test_cat_with_failing_ionice_falls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self.run_remote(self.bin_dir(os.path.join(tmp, "b"), ["nice", "cat"],
                                               "#!/bin/sh\necho 'ioprio_set: Operation not permitted' >&2\nexit 1\n"))
        self.assertEqual((out.returncode, out.stdout, out.stderr), (0, "ligne 1\nligne 2\n", ""))

    @unittest.skipUnless(shutil.which("ionice"), "ionice absent")
    def test_cat_with_ionice(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self.run_remote(self.bin_dir(os.path.join(tmp, "b"), ["nice", "cat", "ionice"]))
        self.assertEqual((out.returncode, out.stdout, out.stderr), (0, "ligne 1\nligne 2\n", ""))

    def test_rate_limiter_paces_reads(self):
        now = [0.0]
        slept = []

        def sleep(seconds):
            slept.append(seconds)
            now[0] += seconds

        reader = io.BufferedReader(RateLimitedReader(io.BytesIO(b"x" * (1 << 20)), 256 * 1024, clock=lambda: now[0],
                                                     sleep=sleep))
        self.assertEqual(len(reader.read()), 1 << 20)
        self.assertAlmostEqual(now[0], 4.0, places=3)  # 1 Mio à 256 Kio/s
        self.assertTrue(all(s <= 0.25 + 1e-9 for s in slept))  # par morceaux de 64 Kio, pas de rafale
        began = time.monotonic()
        fast = io.BufferedReader(RateLimitedReader(io.BytesIO(b"y" * 200_000), 1_000_000))
        self.assertEqual(len(fast.read()), 200_000)
        self.assertGreaterEqual(time.monotonic() - began, 0.15)
        unlimited = io.BufferedReader(RateLimitedReader(io.BytesIO(b"z" * 300), 0, sleep=self.fail))
        self.assertEqual(unlimited.read(), b"z" * 300)

    def test_same_host_sources_are_read_sequentially(self):
        fake = r'''#!/usr/bin/env python3
import os, subprocess, sys, time
args = sys.argv[1:]
cmd = args[args.index("--") + 2]
lock = os.environ["FAKE_SSH_LOCK"]
if "cat --" in cmd:
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL)
    except FileExistsError:
        sys.stderr.write("deux cat en parallele\n")
        sys.exit(9)
    time.sleep(0.3)
    code = subprocess.call(["sh", "-c", cmd])
    os.close(fd)
    os.unlink(lock)
    sys.exit(code)
sys.exit(subprocess.call(["sh", "-c", cmd]))
'''
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("a", "b"):
                os.makedirs(os.path.join(tmp, name))
                helpers.write(os.path.join(tmp, name, "access.log"), [helpers.clf("192.0.2.1", m) for m in range(5)])
                helpers.write(os.path.join(tmp, name, "access.log.1"),
                              [helpers.clf("192.0.2.1", m, hour=13) for m in range(5)])
            ssh = os.path.join(tmp, "ssh")
            with open(ssh, "w") as fh:
                fh.write(fake)
            os.chmod(ssh, 0o755)
            os.environ["FAKE_SSH_LOCK"] = os.path.join(tmp, "lock")
            try:
                sources = [parse_source(f"web1:{tmp}/a/"), parse_source(f"web1:{tmp}/b/")]
                options = LoadOptions(last=None, ssh_binary=ssh)
                agg = Aggregator()
                _, reports = load_all(sources, options, agg, plans=plan_sources(sources, options))
            finally:
                del os.environ["FAKE_SSH_LOCK"]
        self.assertEqual([r.error for r in reports], [None, None])
        self.assertEqual(agg.seen, 20)


if __name__ == "__main__":
    unittest.main()
