import os
import subprocess
import tempfile
import unittest
from unittest import mock

import helpers
from logpeek import uninstall

ROOT = helpers.ROOT


class UninstallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self.env = {k: v for k, v in os.environ.items() if k != "LOGPEEK_PREFIX"}
        self.env["HOME"] = self.home
        self.addCleanup(self.tmp.cleanup)

    def sh(self, *cmd, stdin=None, env=None):
        return subprocess.run(cmd, capture_output=True, text=True, input=stdin, env=env or self.env, timeout=60)

    def test_full_cycle_home(self):
        proc = self.sh(os.path.join(ROOT, "install.sh"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        exe = os.path.join(self.home, ".local", "bin", "logpeek")
        self.assertIn("logpeek 1.0.0", self.sh(exe, "--version").stdout)
        proc = self.sh(exe, "uninstall", "--yes")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(os.listdir(self.home), [])  # zéro résidu : même ~/.local, créé par install.sh
        self.assertFalse(os.path.lexists(exe))

    def test_prefix_confirmation_and_foreign_files(self):
        prefix = os.path.join(self.home, "px")
        env = dict(self.env, LOGPEEK_PREFIX=prefix)
        self.assertEqual(self.sh(os.path.join(ROOT, "install.sh"), env=env).returncode, 0)
        other = os.path.join(prefix, "bin", "autre")
        open(other, "w").close()
        exe = os.path.join(prefix, "bin", "logpeek")
        # refus par défaut
        proc = self.sh(exe, "--uninstall", stdin="\n", env=env)
        self.assertEqual(proc.returncode, 1)
        self.assertTrue(os.path.lexists(exe))
        # confirmation « o »
        proc = self.sh(exe, "--uninstall", stdin="o\n", env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(os.path.lexists(exe))
        self.assertFalse(os.path.exists(os.path.join(prefix, "share")))
        self.assertTrue(os.path.exists(other))  # fichier étranger intact, bin/ conservé

    def test_cache_folder_removed_unless_in_use(self):
        os.makedirs(os.path.expanduser("~/.cache"), exist_ok=True)  # jamais sous /tmp : refusé par cache_root()
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~/.cache"), prefix="logpeek-test-") as base, \
                mock.patch.dict(os.environ, {"XDG_CACHE_HOME": base}):
            root = os.path.join(base, "logpeek")
            alive = os.path.join(root, f"run-{os.getppid()}-0123abcd")
            dead = os.path.join(root, "run-999999999-0123abcd")
            for path in (alive, dead):
                os.makedirs(path)
            uninstall._clean_cache()
            self.assertEqual(os.listdir(root), [os.path.basename(alive)])  # instance en cours : base intacte
            os.rmdir(alive)
            uninstall._clean_cache()
            self.assertEqual(os.listdir(base), [])

    def test_refuses_foreign_paths(self):
        prefix = os.path.join(self.home, "px")
        os.makedirs(os.path.join(prefix, "bin"))
        os.makedirs(os.path.join(prefix, "share", "logpeek"))
        precious = os.path.join(prefix, "share", "logpeek", "data.txt")
        open(precious, "w").close()
        foreign = os.path.join(prefix, "bin", "logpeek")
        open(foreign, "w").close()
        env = dict(self.env, LOGPEEK_PREFIX=prefix)
        proc = self.sh("python3", os.path.join(ROOT, "bin", "logpeek"), "uninstall", "-y", env=env)
        self.assertEqual(proc.returncode, 1)
        self.assertTrue(os.path.exists(precious) and os.path.exists(foreign))

    def test_nothing_installed(self):
        env = dict(self.env, LOGPEEK_PREFIX=os.path.join(self.home, "vide"))
        proc = self.sh("python3", os.path.join(ROOT, "bin", "logpeek"), "uninstall", "-y", env=env)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("aucune installation", proc.stdout)


if __name__ == "__main__":
    unittest.main()
