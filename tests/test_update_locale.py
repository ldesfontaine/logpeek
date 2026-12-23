"""install.sh, ``logpeek update``, logpeek et ``logpeek uninstall`` dans les locales sans Unicode, C et POSIX."""

import io
import json
import os
import subprocess
import sys
import unittest

from logpeek import layout
from tests.test_layout import Scene
from tests.update_lab import OLD, archive, drive, read_tree, tool, write_tree

LOG = ('203.0.113.9 - - [19/Dec/2026:14:00:00 +0100] "GET /cœur-日本 HTTP/1.1" 200 512 "-" "Essai/1.0"\n') * 3


class LocaleTests(Scene):
    def cycle(self, env, encoding, *, install_encoding=None):
        """``encoding`` : celui que le ``python3`` du PATH donne à ses sorties (simulé, sans locale à installer)."""
        env = {k: v for k, v in os.environ.items() if not k.startswith(("LC_", "LANG", "PYTHON", "XDG_"))} | env
        prefix = os.path.join(self.tmp, "p")
        env |= {"LOGPEEK_PREFIX": prefix, "HOME": self.tmp}
        exe = os.path.join(prefix, "bin", "logpeek")

        def run(*command, codec=encoding):
            proc = subprocess.run(command, env=env, capture_output=True, stdin=subprocess.DEVNULL, timeout=600)
            out, err = proc.stdout.decode(codec), proc.stderr.decode(codec)
            self.assertNotIn("Traceback", err)
            return proc.returncode, out, err

        code, out, err = run("sh", os.path.join(tool(), "install.sh"), codec=install_encoding or encoding)
        self.assertEqual((code, err), (0, ""))
        self.assertIn(f"logpeek installé : {exe}", out)

        root = os.path.dirname(os.path.dirname(os.path.realpath(exe)))
        write_tree(root, {"logpeek/.revision": OLD.encode()})  # comme après une installation depuis un commit connu
        with open(os.path.join(root, ".files"), "a") as fh:
            fh.write("logpeek/.revision\n")
        files = read_tree(tool(), layout._source_files(tool()))
        files["logpeek/__init__.py"] = files["logpeek/__init__.py"].replace(b'"1.0.0"', b'"1.0.9"')
        updated = drive(prefix, data=archive(files), env=env, encoding=encoding)
        self.assertEqual((updated.code, updated.err), (0, ""))
        self.assertIn("logpeek 1.0.9 install?" if encoding == "ascii" else "logpeek 1.0.9 installé", updated.out)

        self.assertEqual(run(exe, "--help")[0], 0)
        self.assertEqual(run(exe, "update", "--help")[0], 0)
        write_tree(self.tmp, {"a.log": LOG.encode()})
        log = os.path.join(self.tmp, "a.log")
        code, out, err = run(exe, log, "--all", "--cli")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("203.0.113.9", out)
        code, out, _err = run(exe, log, "--all", "--json")
        self.assertIn("/cœur-日本", json.dumps(json.loads(out), ensure_ascii=False))  # rien n'est remplacé par « ? »
        code, out, err = run(exe, "uninstall", "--yes")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.splitlines()[-1], "logpeek d?sinstall?." if encoding == "ascii" else "logpeek désinstallé.")
        self.assertFalse(os.path.exists(os.path.join(prefix, "share", "logpeek")))

    def simulated(self, encoding):
        folder = os.path.join(self.tmp, "bin-simule")
        write_tree(folder, {"python3": f"#!/bin/sh\nPYTHONIOENCODING={encoding} exec '{sys.executable}' \"$@\"\n".encode()})
        os.chmod(os.path.join(folder, "python3"), 0o755)
        # install.sh isole son Python (-I), qui ignore la simulation : sa propre sortie reste en UTF-8.
        self.cycle({"PATH": folder + os.pathsep + os.environ["PATH"], "PYTHONIOENCODING": encoding, "LC_ALL": "C"},
                   encoding, install_encoding="utf-8")

    def test_c(self):
        self.cycle({"LC_ALL": "C"}, "utf-8")

    def test_posix(self):
        self.cycle({"LC_ALL": "POSIX"}, "utf-8")

    def test_ascii(self):
        self.simulated("ascii")

    def test_iso_8859_1(self):
        self.simulated("iso-8859-1")

    def test_iso_8859_15(self):
        self.simulated("iso-8859-15")


class PlainOutputTests(unittest.TestCase):
    def test_symbols_have_a_readable_equivalent(self):
        for encoding, expected in (("ISO-8859-1", "OK é · a -> b * ! ? oe × ##\n"),
                                   ("ascii", "OK ? - a -> b * ! ? oe x ##\n"), ("utf-8", "✓ é · a → b ● ▲ 漢 œ × ▅█\n")):
            raw = io.BytesIO()
            stream = io.TextIOWrapper(raw, encoding=encoding, newline="\n")
            layout.say("✓ é · a → b ● ▲ 漢 œ × ▅█", stream)
            text = raw.getvalue().decode(encoding)
            self.assertEqual(text, expected)

    def test_json_is_never_altered(self):
        data = {"é": "✓ 漢 \U0001f600 \\u00e9 \ud800"}
        for encoding in ("ISO-8859-1", "ascii", "utf-8"):
            raw = io.BytesIO()
            stream = io.TextIOWrapper(raw, encoding=encoding)
            layout.lossless_json(stream)
            print(json.dumps(data, ensure_ascii=False), file=stream, flush=True)
            self.assertEqual(json.loads(raw.getvalue().decode("utf-8")), data)

    def test_shell_messages_are_ascii(self):
        """Le shell écrit ses octets tels quels : hors commentaires, install.sh ne contient que de l'ASCII."""
        with open(os.path.join(tool(), "install.sh"), encoding="utf-8") as fh:
            lines = [line for line in fh if not line.lstrip().startswith("#")]
        self.assertEqual([line for line in lines if not line.isascii()], [])


if __name__ == "__main__":
    unittest.main()
