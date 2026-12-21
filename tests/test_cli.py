import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

import helpers

BIN = os.path.join(helpers.ROOT, "bin", "logpeek")


def run(*args, stdin=None):
    return subprocess.run([sys.executable, BIN, *args], capture_output=True, text=True, input=stdin, timeout=60)


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.path = helpers.write(os.path.join(cls.tmp.name, "access.log"), helpers.spike_lines(vhost=True))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_cli_output_and_exit_code(self):
        out = run(self.path, "--cli")
        self.assertEqual(out.returncode, 2, out.stderr)
        self.assertIn("Brute-force probable", out.stdout)
        self.assertIn("203.0.113.66", out.stdout)

    def test_json(self):
        out = run(self.path, "--json", "--last", "2h")
        data = json.loads(out.stdout)
        self.assertEqual(data["format"], "vhost_combined")
        self.assertEqual(data["peaks"][0]["findings"][0]["kind"] in ("ip", "conc", "req", "status"), True)

    def test_stdin(self):
        with open(self.path) as fh:
            out = run("-", "--json", "--all", stdin=fh.read())
        self.assertEqual(json.loads(out.stdout)["totals"]["requests"], 1450)

    def test_export_has_no_local_data(self):
        target = os.path.join(self.tmp.name, "rapport.html")
        out = run(self.path, "--export", target)
        self.assertEqual(out.returncode, 2, out.stderr)
        with open(target, encoding="utf-8") as fh:
            page = fh.read()
        self.assertNotIn(self.tmp.name, page)
        self.assertNotIn(os.path.expanduser("~"), page)
        self.assertNotIn(os.environ.get("USER", "nobody-here"), page)
        self.assertNotRegex(page, r"<(?!link rel=\"icon\" type=\"image/svg\+xml\" href=\"data:)(link|img|iframe)\b")
        self.assertNotRegex(page, r"(src|href)=\"https?:")

    def test_usage_errors(self):
        self.assertEqual(run("web1:/var/log; rm -rf /", "--cli").returncode, 64)
        self.assertEqual(run(self.path, "--last", "abc").returncode, 64)
        self.assertEqual(run(self.path, "--glob", "*;id").returncode, 64)
        self.assertEqual(run(self.path, "--format", "(?P<ip>").returncode, 64)

    def test_version(self):
        out = run("--version")
        self.assertEqual(out.stdout.strip(), "logpeek 1.0.0")


class InstallTests(unittest.TestCase):
    def test_install_sh_syntax(self):
        subprocess.run(["bash", "-n", os.path.join(helpers.ROOT, "install.sh")], check=True)
        subprocess.run(["sh", "-n", os.path.join(helpers.ROOT, "install.sh")], check=True)

    def test_install_into_prefix(self):
        with tempfile.TemporaryDirectory() as prefix:
            env = {**os.environ, "LOGPEEK_PREFIX": prefix}
            out = subprocess.run(["sh", os.path.join(helpers.ROOT, "install.sh")], capture_output=True, text=True,
                                 env=env, check=True)
            self.assertIn("logpeek installé", out.stdout)
            out = subprocess.run([os.path.join(prefix, "bin", "logpeek"), "--version"], capture_output=True, text=True)
            self.assertTrue(out.stdout.startswith("logpeek "))


class AuditTests(unittest.TestCase):
    """Dépôt public : aucune donnée personnelle ni chemin du poste de développement."""

    # motifs assemblés à l'exécution pour que ce fichier ne se signale pas lui-même
    FORBIDDEN = re.compile("|".join(["/ho" + "me/", "@gm" + "ail"]), re.I)

    def test_no_personal_data_in_repo(self):
        for base, dirs, files in os.walk(helpers.ROOT):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
            for name in files:
                path = os.path.join(base, name)
                if name in ("LICENSE", ".git") or name.endswith((".png", ".gz")):
                    continue
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                for match in self.FORBIDDEN.finditer(text):
                    line = text[max(0, match.start() - 40):match.end() + 40]
                    if "/home/someone" in line or '"/home/", page' in line:
                        continue  # chemins factices des tests de non-fuite
                    self.fail(f"{os.path.relpath(path, helpers.ROOT)} : {match.group(0)!r}")

    def test_only_documentation_ips_in_fixtures(self):
        import ipaddress
        docs = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
        for path in (("tests", "fixtures", "gen_demo.py"), ("tests", "helpers.py"), ("logpeek", "demo.py")):
            with open(os.path.join(helpers.ROOT, *path)) as fh:
                text = fh.read()
            for raw in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text):
                ip = ipaddress.ip_address(raw)
                self.assertTrue(any(ip in n for n in docs), raw)


if __name__ == "__main__":
    unittest.main()
