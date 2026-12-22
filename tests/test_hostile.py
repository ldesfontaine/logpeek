"""Rien de ce qui vient des logs n'atteint le terminal ou la page autrement qu'en texte, et l'UI n'écoute que sur
127.0.0.1. La vraie commande est lancée à chaque fois. Données fictives."""

import http.client
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import helpers  # chemins de tests/fixtures compris
import gen_vhost_node as gen
from logpeek import cli
from logpeek.render_cli import render as render_cli

BIN = os.path.join(helpers.ROOT, "bin", "logpeek")
# effacer l'écran, changer le titre, couleurs, C1 sur un octet, bidi, invisibles, retours ligne, HTML, shell, tableur
EVIL = ("\x1b[2J\x1b]0;pirate\x07\x1b[31m", "\x9b2J\x9d0;pirate\x9c", "\u202egnp.exe", "\u2066x\u2069", "a\u200bb", "\x08\x08\x7f", "\r",
        "\u2028", "\x85", "<img/src=x/onerror=alert(1)>", "</script><script>alert(1)</script>", "`id`$(id)")
SPACES = {"\u00a0", "\u202f"}  # les nôtres, dans les nombres


def unsafe(text):
    return sorted({hex(ord(c)) for c in text if c != "\n" and c not in SPACES and not c.isprintable()})


def hostile_logs():
    """Le même piège dans le nœud, le site, l'IP, le chemin et l'User-Agent, pour chaque format, avec de quoi déclencher les
    règles 5xx, fichier sensible, IP dominante et scan."""
    def host(x):
        return "s" + x + ".example.com"
    cases = [(x, i, s, p) for x in EVIL for i in range(70) for s, p in ((502, "/a" + x), (200, "/" + x + "/.env"), (404, "/x" + x))]
    yield "node1.log", [gen.line(node="n" + x, site=host(x), ip="203.0.113.9", ts=gen.T0 + i, status=str(s), request=f"GET {p} HTTP/1.1", ua="u" + x)
                        for x, i, s, p in cases]
    yield "access.log", [helpers.clf("203.0.113.9", i % 50, i % 60, path=p, status=s, vhost=host(x), ua="u" + x) for x, i, s, p in cases]
    yield "combined.log", [helpers.clf("h" + x if i % 2 else "203.0.113.9", i % 50, i % 60, path=p, status=s, ua="u" + x) for x, i, s, p in cases]
    yield "json.log", [json.dumps({"remote_addr": "203.0.113.9" if i % 2 else "h" + x, "time_iso8601": f"2026-12-19T14:{i % 50:02d}:11+01:00",
                                   "request": f"GET {p} HTTP/1.1", "status": s, "host": host(x), "http_user_agent": "u" + x}) for x, i, s, p in cases]


class HostileLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def run_logpeek(self, path, *options):
        out = subprocess.run([sys.executable, BIN, path, *options], capture_output=True, timeout=60)
        self.assertNotIn(b"Traceback", out.stderr)
        return out.stdout.decode(), out.stderr.decode()

    def write(self, name, lines):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write("\n".join(lines) + "\n")
        return path

    def test_terminal_never_receives_a_control_character(self):
        for name, lines in hostile_logs():
            path = self.write(name, lines)
            for options in (["--check"], ["--cli", "--all"], ["--json", "--all"]):
                out, err = self.run_logpeek(path, *options)
                self.assertGreater(len(out), 300, (name, options))
                self.assertEqual(unsafe(out + err), [], (name, options))
            out, _ = self.run_logpeek(path, "--check")
            self.assertIn("fichier sensible servi", out)
            for text in ("example.com", ".env", "203.0.113", "pirate", "<img", "script", "$(id)"):
                self.assertNotIn(text, out, name)

    def test_colours_of_the_terminal_are_only_ours(self):
        path = self.write(*next(hostile_logs()))
        report, _ = cli.run_with_facets(cli.build_parser().parse_args([path, "--all"]), gate=False, facets=False)
        plain, colored = render_cli(report, color=False), render_cli(report, color=True)
        self.assertEqual(re.sub(r"\x1b\[(?:1;)?38;2;\d+;\d+;\d+m|\x1b\[0m", "", colored), plain)
        self.assertEqual(unsafe(plain), [])

    def test_hostile_file_and_folder_names(self):
        lines = [helpers.clf("192.0.2.1", m, vhost="www.example.com") for m in range(30)]
        folder = os.path.join(self.tmp.name, "\x1b[31mdossier\u202e")
        os.mkdir(folder)
        path = self.write(os.path.join(folder, "\x1b]0;pirate\x07\x9b2J.access.log"), lines)
        for source in (path, folder):
            for options in (["--check"], ["--cli", "--all"], ["--json", "--all"], ["--check", "--max-lines", "1"]):
                out, err = self.run_logpeek(source, *options)
                self.assertEqual(unsafe(out + err), [], (source, options))
        self.assertIn("30", self.run_logpeek(path, "--check")[0])  # lu quand même

    def test_hostile_arguments_are_cleaned_too(self):
        for evil in ("".join(EVIL), "\x1b[31m\u202e\x9b2J\r"):  # tous les pièges, puis sans caractère refusé d'emblée dans un chemin
            for argv in (["/absent" + evil, "--check"], ["/absent" + evil], ["--option" + evil], ["x", "--last", "1h" + evil], ["x", "--glob", evil], ["web1:/x" + evil],
                         ["x", "--format-name", evil], ["x", "--format", "(" + evil]):
                out = subprocess.run([sys.executable, BIN, *argv, "--no-open"], capture_output=True, timeout=60)
                self.assertNotIn(b"Traceback", out.stderr)
                self.assertNotEqual(out.returncode, 0, argv)
                self.assertEqual(unsafe((out.stdout + out.stderr).decode()), [], argv)

    def test_page_and_export_only_hold_text(self):
        for name, lines in hostile_logs():
            target = os.path.join(self.tmp.name, "o.html")
            self.run_logpeek(self.write(name, lines), "--all", "--export", target)
            with open(target, encoding="utf-8") as fh:
                page = fh.read()
            self.assertEqual(unsafe(page), [], name)
            self.assertEqual((page.count("<img"), page.count("<script>"), page.count("</script>")), (0, 0, 2), name)  # données et code
            view = json.loads(re.search(r'id="lp-data">(.*?)</script>', page, re.S).group(1))["_ui"]["view"]
            self.assertEqual(view["watch"]["rows"][0]["rule"], "leak")


class ListeningTests(unittest.TestCase):
    def test_only_the_loopback_address_is_open(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as probe:
            path = helpers.write(os.path.join(tmp, "access.log"), [helpers.clf("192.0.2.1", m) for m in range(30)])
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            probe.close()
            proc = subprocess.Popen([sys.executable, BIN, path, "--all", "--no-open", "--port", str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                self.assertIn(f"http://127.0.0.1:{port}/".encode(), proc.stderr.readline())
                for _ in range(100):
                    try:
                        socket.create_connection(("127.0.0.1", port), timeout=1).close()
                        break
                    except OSError:
                        time.sleep(0.05)
                self.assertEqual([self.status(port, h) for h in (f"127.0.0.1:{port}", "pirate.example.com", f"192.0.2.1:{port}")], [200, 403, 403])
                for host in ("127.0.0.2", "::1", *self.addresses()):  # 127.0.0.2 répondrait si l'écoute était sur toutes les interfaces
                    with self.assertRaises(OSError, msg=host):
                        socket.create_connection((host, port), timeout=2).close()
                if os.path.isdir(f"/proc/{proc.pid}/fd"):
                    self.assertEqual(self.listening(proc.pid), {("0100007F", port)})
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.wait(10)
                proc.stderr.close()

    @staticmethod
    def status(port, host):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request("GET", "/", headers={"Host": host})
            return conn.getresponse().status
        finally:
            conn.close()

    @staticmethod
    def addresses():
        """Adresse de cette machine sur son réseau (aucun paquet n'est envoyé)."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            try:
                sock.connect(("192.0.2.1", 9))
                return [sock.getsockname()[0]]
            except OSError:
                return []

    @staticmethod
    def listening(pid):
        inodes = set()
        for fd in os.listdir(f"/proc/{pid}/fd"):
            try:
                inodes.update(re.findall(r"socket:\[(\d+)\]", os.readlink(f"/proc/{pid}/fd/{fd}")))
            except OSError:
                pass
        found = set()
        for table in ("tcp", "tcp6", "udp", "udp6"):
            with open(f"/proc/net/{table}", encoding="ascii") as fh:
                for row in (line.split() for line in list(fh)[1:]):
                    if row[9] in inodes and (table.startswith("udp") or row[3] == "0A"):
                        address, port = row[1].split(":")
                        found.add((address, int(port, 16)))
        return found


if __name__ == "__main__":
    unittest.main()
