"""Intégration : vrai OpenSSH (`/usr/sbin/sshd` éphémère en user-space) sur 127.0.0.1."""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from helpers import ROOT, spike_lines, write

SSHD = "/usr/sbin/sshd"
SSH = shutil.which("ssh")
KEYGEN = shutil.which("ssh-keygen")


@unittest.skipUnless(os.access(SSHD, os.X_OK) and SSH and KEYGEN, "sshd/ssh/ssh-keygen indisponibles")
class RealSshTests(unittest.TestCase):
    sshd = None

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="logpeek-sshd-")
        d = cls.dir
        for name in ("hostkey", "clientkey"):
            subprocess.run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", os.path.join(d, name)], check=True)
        shutil.copy(os.path.join(d, "clientkey.pub"), os.path.join(d, "authorized_keys"))
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with open(os.path.join(d, "sshd_config"), "w") as fh:
            fh.write(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/hostkey\n"
                     f"AuthorizedKeysFile {d}/authorized_keys\nPidFile {d}/sshd.pid\nUsePAM no\n"
                     "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\n"
                     "StrictModes no\nLogLevel ERROR\n")
        user = subprocess.run(["id", "-un"], capture_output=True, text=True, check=True).stdout.strip()
        cls.cfg = os.path.join(d, "ssh_config")
        with open(cls.cfg, "w") as fh:
            fh.write(f"Host lpbox\n  HostName 127.0.0.1\n  Port {port}\n  User {user}\n  IdentityFile {d}/clientkey\n"
                     "  IdentitiesOnly yes\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n"
                     "  LogLevel ERROR\n")
        # faux « ssh » en tête de PATH : le vrai ssh avec notre ssh_config (le CLI n'a pas d'option -F)
        cls.bindir = os.path.join(d, "bin")
        os.mkdir(cls.bindir)
        cls.wrapper = os.path.join(cls.bindir, "ssh")
        with open(cls.wrapper, "w") as fh:
            fh.write(f'#!/bin/sh\nexec {SSH} -F {cls.cfg} "$@"\n')
        os.chmod(cls.wrapper, 0o755)
        cls.logs = os.path.join(d, "logs")
        os.mkdir(cls.logs)
        lines = spike_lines()
        half = len(lines) // 2
        write(os.path.join(cls.logs, "access.log"), lines[half:])
        write(os.path.join(cls.logs, "access.log.1"), lines[:half - 50])
        write(os.path.join(cls.logs, "access.log.2.gz"), lines[half - 50:half], gz=True)
        cls.sshd = subprocess.Popen([SSHD, "-D", "-e", "-f", os.path.join(d, "sshd_config")],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        env = dict(os.environ, PATH=cls.bindir + os.pathsep + os.environ["PATH"])
        for _ in range(100):
            if cls.sshd.poll() is not None:
                raise unittest.SkipTest("sshd n'a pas démarré : " + cls.sshd.stderr.read().decode(errors="replace"))
            if subprocess.run([cls.wrapper, "lpbox", "true"], capture_output=True, env=env).returncode == 0:
                return
            time.sleep(0.1)
        cls.tearDownClass()
        raise unittest.SkipTest("sshd injoignable")

    @classmethod
    def tearDownClass(cls):
        if cls.sshd is not None:
            cls.sshd.terminate()
            try:
                cls.sshd.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls.sshd.kill()
                cls.sshd.wait()
            cls.sshd.stderr.close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def logpeek(self, *args):
        env = dict(os.environ, PATH=self.bindir + os.pathsep + os.environ["PATH"])
        return subprocess.run([sys.executable, os.path.join(ROOT, "bin", "logpeek"), *args],
                              capture_output=True, text=True, env=env, timeout=60)

    def test_json_peak_diff_and_gz(self):
        proc = self.logpeek(f"lpbox:{self.logs}/", "--all", "--json")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["verdict"]["level"], "crit")
        self.assertEqual(len(report["peaks"]), 1)
        files = {f["name"]: f for f in report["sources"][0]["files"]}
        self.assertEqual(set(files), {"access.log", "access.log.1", "access.log.2.gz"})
        self.assertTrue(all(f["parsed"] and not f["skipped"] for f in files.values()))
        self.assertEqual(sum(f["parsed"] for f in files.values()), len(spike_lines()))
        self.assertIsNone(report["sources"][0]["error"])
        self.assertIn("203.0.113.66", json.dumps(report["peaks"][0]))

    def test_cli_output_and_ssh_url(self):
        proc = self.logpeek(f"lpbox:{self.logs}/", "--all", "--cli")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("203.0.113.66", proc.stdout)
        self.assertIn("wp-login.php", proc.stdout)
        self.assertIn("avant", proc.stdout)
        self.assertEqual(self.logpeek(f"lpbox:{self.logs}/access.log.2.gz", "--all", "--json").returncode, 0)

    def test_missing_path_exit_3(self):
        proc = self.logpeek(f"lpbox:{self.logs}/absent/", "--all", "--cli")
        self.assertEqual(proc.returncode, 3)
        self.assertIn("introuvable", proc.stdout)

    def test_preflight_sizes_over_ssh(self):
        env = dict(os.environ, PATH=self.bindir + os.pathsep + os.environ["PATH"])
        code = ("import sys, json; sys.path.insert(0, %r); from logpeek.sources import *; "
                "p = plan_sources([parse_source(sys.argv[1])], LoadOptions()); "
                "print(json.dumps([p[0].error, {f.basename: f.size for f in p[0].files}, preflight(p)]))" % ROOT)
        out = subprocess.run([sys.executable, "-c", code, f"lpbox:{self.logs}/"], capture_output=True, text=True,
                             env=env, timeout=60, check=True)
        error, sizes, pf = json.loads(out.stdout)
        self.assertIsNone(error)
        expected = {n: os.path.getsize(os.path.join(self.logs, n)) for n in os.listdir(self.logs)}
        self.assertEqual(sizes, expected)
        self.assertEqual(pf["bytes"], sum(expected.values()))
        self.assertEqual(pf["estimated"], pf["bytes"] + 7 * expected["access.log.2.gz"])

    def test_preflight_gate_and_rate_limit_over_ssh(self):
        refused = self.logpeek(f"lpbox:{self.logs}/", "--all", "--json", "--warn-mb", "0.01", "--max-bytes", "1k")
        self.assertEqual(refused.returncode, 4, refused.stderr)  # 3 fichiers listés : rien n'est lu
        self.assertEqual(refused.stdout, "")
        self.assertIn("--max-bytes", refused.stderr)
        size = sum(os.path.getsize(os.path.join(self.logs, n)) for n in os.listdir(self.logs))
        began = time.monotonic()
        proc = self.logpeek(f"lpbox:{self.logs}/", "--all", "--json", "--rate-limit", str(size * 2))
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["totals"]["requests"], len(spike_lines()))
        self.assertGreaterEqual(time.monotonic() - began, 0.3)  # ~0,5 s au débit imposé

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root ignore les permissions")
    def test_unreadable_file_reports_error(self):
        path = os.path.join(self.logs, "access.log.1")
        os.chmod(path, 0)
        try:
            report = json.loads(self.logpeek(f"lpbox:{self.logs}/", "--all", "--json").stdout)
        finally:
            os.chmod(path, 0o644)
        self.assertIn("Permission denied", report["sources"][0]["error"])


if __name__ == "__main__":
    unittest.main()
