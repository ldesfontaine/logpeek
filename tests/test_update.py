"""``logpeek update`` : HTTPS vérifié, archive bornée et confinée, jamais de retour en arrière silencieux."""

import contextlib
import gzip
import http.server
import io
import os
import shlex
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock

from logpeek import cli, layout, update
from tests.update_lab import (NEW, NEWER, OLD, ROOT, SAYS_V1, SAYS_V2, V2, FakeGitHub, archive, drive, entry,
                              flat_install, leftovers, read_tree, refs, snapshot, tool, version_of, wait_until, write_tree)

TOP = f"logpeek-{NEW}"


class ReferencesTests(unittest.TestCase):
    def test_parse_branch_sha(self):
        self.assertEqual(update.parse_branch_sha(refs(NEW)), NEW)
        for payload, message in ((refs(NEW, "other"), "introuvable"), (refs(NEW, "main2"), "introuvable"),
                                 (b"zzzz", "illisibles"), (b"0040" + b"a" * 10, "tronquées"),
                                 (refs("B" * 40), "identifiant"), (refs("b" * 39), "identifiant")):
            with self.subTest(message), self.assertRaisesRegex(update.UpdateError, message):
                update.parse_branch_sha(payload)


class TransportTests(unittest.TestCase):
    """Vrai chemin réseau : proxy CONNECT, TLS, certificat signé par une autorité de labo."""

    def fetch(self, hub, url=None, **options):
        with mock.patch.dict(os.environ, hub.env):
            return update.fetch_bytes(url or update.archive_url(NEW), **options)

    def test_verified_download(self):
        with FakeGitHub(b"contenu") as hub:
            self.assertEqual(self.fetch(hub), b"contenu")
            self.assertEqual(hub.hits, [f"codeload.github.com:443 GET /ldesfontaine/logpeek/tar.gz/{NEW} HTTP/1.1"])

    def test_untrusted_authority_refused(self):
        with FakeGitHub(b"contenu") as hub:
            hub.env["SSL_CERT_FILE"] = os.devnull
            with self.assertRaisesRegex(update.UpdateError, "certificat TLS refusé"):
                self.fetch(hub)
            self.assertEqual(hub.hits, [])

    def test_certificate_of_another_host_refused(self):
        with FakeGitHub(b"contenu", cert="other") as hub:
            with self.assertRaisesRegex(update.UpdateError, "certificat TLS refusé"):
                self.fetch(hub)
            self.assertEqual(hub.hits, [])

    def test_plain_http_never_contacted(self):
        asked = []

        class Plain(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"en clair")

            def log_message(self, *_args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Plain)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        plain = f"http://127.0.0.1:{server.server_port}/logpeek.tgz"
        with FakeGitHub() as hub:
            hub.mode = f"redirect:{plain}"
            with self.assertRaisesRegex(update.UpdateError, "hors HTTPS"):
                self.fetch(hub)
            with self.assertRaisesRegex(update.UpdateError, "hors HTTPS"):
                self.fetch(hub, plain)
            for target in ("https://autre.test/x", "https://github.com.autre.test/x", "https://xgithub.com/x"):
                hub.mode, hub.hits = f"redirect:{target}", []
                with self.subTest(target), self.assertRaisesRegex(update.UpdateError, "hors de github.com"):
                    self.fetch(hub)
                self.assertEqual(len(hub.hits), 1)
        self.assertEqual(asked, [])

    def test_bounded_and_complete(self):
        with FakeGitHub(b"x" * 100_000) as hub:
            for mode, limit, message in (("", 99_999, "volumineuse"), ("endless", 1 << 20, "volumineuse"),
                                         ("truncated", 1 << 20, "interrompu avant la fin")):
                hub.mode = mode
                with self.subTest(mode or "limite"), self.assertRaisesRegex(update.UpdateError, message):
                    self.fetch(hub, limit=limit)
            hub.mode = ""
            self.assertEqual(len(self.fetch(hub, limit=100_000)), 100_000)

    def test_network_down(self):
        with FakeGitHub() as hub:
            pass
        with self.assertRaisesRegex(update.UpdateError, "réseau indisponible"):
            self.fetch(hub)

    def test_global_deadline(self):
        """Un octet à la fois, dans les en-têtes ou le corps : le délai par lecture ne suffit jamais."""
        for mode in ("header-drip", "body-drip", "hang"):
            with self.subTest(mode), FakeGitHub() as hub:
                hub.mode, start = mode, time.monotonic()
                with self.assertRaisesRegex(update.UpdateError, "délai global dépassé"), \
                        mock.patch.dict(os.environ, hub.env):
                    update._fetch(layout.Guard(1.0), update.archive_url(NEW), 1 << 20)
                self.assertLess(time.monotonic() - start, 3)

    def test_deadline_covers_name_resolution(self):
        start = time.monotonic()
        with mock.patch("socket.getaddrinfo", side_effect=lambda *_a, **_k: time.sleep(5)), \
                mock.patch.dict(os.environ, {"HTTPS_PROXY": "", "https_proxy": ""}), \
                self.assertRaisesRegex(update.UpdateError, "délai global dépassé"):
            update._fetch(layout.Guard(0.5), update.refs_url(), 1 << 20)
        self.assertLess(time.monotonic() - start, 3)


class ArchiveTests(unittest.TestCase):
    def extract(self, data: bytes):
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "a", "stage")
            os.makedirs(dest)
            try:
                update.extract_archive(data, NEW, dest, layout.Guard(30))
            finally:
                self.assertEqual(os.listdir(tmp), ["a"], "écriture hors du dossier prévu")
                self.assertEqual(os.listdir(os.path.join(tmp, "a")), ["stage"], "écriture hors du dossier prévu")
            return snapshot(dest)

    def test_only_the_program_is_extracted(self):
        extra = (entry(f"{TOP}/logpeek/.revision", b"x"), entry(f"{TOP}/logpeek/.revision/x", b"x"),
                 entry(f"{TOP}/logpeek/__pycache__/cli.pyc", b"x"), entry(f"{TOP}/logpeek/vieux.pyc", b"x"),
                 entry(f"{TOP}/bin/autre", b"x"), entry(f"{TOP}/tests/x.py", b"x"),
                 entry(f"{TOP}/logpeek/setuid.py", b"x", mode=0o6777),
                 entry(f"{TOP}/logpeek/{'long' * 40}.py", b"y"))  # nom porté par un en-tête PAX
        found = self.extract(archive(V2, *extra))
        self.assertEqual(sorted(found), sorted([*V2, "logpeek/setuid.py", f"logpeek/{'long' * 40}.py"]))
        self.assertEqual(found.pop("bin/logpeek")[0], oct(0o100755))
        self.assertEqual({mode for mode, _data in found.values()}, {oct(0o100644)})
        self.assertEqual(found["logpeek/cli.py"][1], V2["logpeek/cli.py"])

    def test_hostile_entries_refused(self):
        link = {"linkname": "/etc/passwd"}
        cases = {
            "remontée": entry(f"{TOP}/logpeek/../../evasion", b"x"),
            "remontée hors programme": entry(f"{TOP}/docs/../../../evasion", b"x"),
            "chemin absolu": entry("/tmp/evasion", b"x"),
            "autre racine": entry("autre/logpeek/x.py", b"x"),
            "lien symbolique": entry(f"{TOP}/logpeek/l", kind=tarfile.SYMTYPE, **link),
            "lien physique": entry(f"{TOP}/logpeek/l", kind=tarfile.LNKTYPE, **link),
            "tube": entry(f"{TOP}/logpeek/l", kind=tarfile.FIFOTYPE),
            "périphérique": entry(f"{TOP}/logpeek/l", kind=tarfile.CHRTYPE, devmajor=1, devminor=3),
            "bloc": entry(f"{TOP}/logpeek/l", kind=tarfile.BLKTYPE, devmajor=1, devminor=3),
            "creux": entry(f"{TOP}/logpeek/l", kind=tarfile.GNUTYPE_SPARSE),
            "échappement": entry(f"{TOP}/logpeek/\x1b]0;pwn\x07.py", b"x"),
            "barre inverse": entry(f"{TOP}/logpeek/a\\b", b"x"),
        }
        for label, item in cases.items():
            with self.subTest(label), self.assertRaisesRegex(update.UpdateError, "entrée d'archive refusée") as caught:
                self.extract(archive(V2, item))
            self.assertTrue(str(caught.exception).isprintable())
        for label, item in {"doublon": entry(f"{TOP}/logpeek/cli.py", b"x"),
                            "fichier pris pour un dossier": entry(f"{TOP}/logpeek/cli.py/x", b"x")}.items():
            with self.subTest(label), self.assertRaisesRegex(update.UpdateError, "en double"):
                self.extract(archive(V2, item))

    def test_damaged_archives_refused(self):
        good = archive(V2)
        flipped = bytearray(good)
        flipped[-6] ^= 1  # somme de contrôle finale de gzip
        with gzip.open(io.BytesIO(good)) as fh:
            headless = gzip.compress(fh.read(1024))
        for label, data in {"tronquée": good[:len(good) // 2], "vide": b"", "page HTML": b"<html>non</html>",
                            "somme fausse": bytes(flipped), "sans fin de tar": headless}.items():
            with self.subTest(label), self.assertRaisesRegex(update.UpdateError, "incomplète ou corrompue"):
                self.extract(data)

    def test_limits(self):
        blob = bytes(3 << 20)
        with self.assertRaisesRegex(update.UpdateError, "trop d'entrées"):
            self.extract(archive(V2, *(entry(f"{TOP}/docs/{i}") for i in range(1000))))
        with self.assertRaisesRegex(update.UpdateError, "taille décompressée"):
            self.extract(archive(V2, *(entry(f"{TOP}/docs/{i}", blob) for i in range(17))))
        with self.assertRaisesRegex(update.UpdateError, "fichier trop volumineux"):
            self.extract(archive(V2, entry(f"{TOP}/docs/gros", bytes((10 << 20) + 1))))

    def test_archive_of_another_commit_refused(self):
        with self.assertRaisesRegex(update.UpdateError, "ne correspond pas au commit"):
            self.extract(archive(V2, comment=NEWER))
        with self.assertRaisesRegex(update.UpdateError, "entrée d'archive refusée"):
            self.extract(archive(V2, sha=NEWER, comment=NEW))

    def test_extended_headers(self):
        for headers, message in (({"size": "5"}, "non pris en charge"), ({"GNU.sparse.name": "x"}, "non pris en charge"),
                                 ({"comment": "A" * 70_000}, "trop volumineux")):
            with self.subTest(message), self.assertRaisesRegex(update.UpdateError, message):
                self.extract(archive(V2, entry(f"{TOP}/logpeek/p.py", b"x", pax_headers=headers)))
        for raw in (b"0 a=b\n", b"999 a=b\n", b"x a=b\n", b"6 a=bc", b"99999999999 a=b\n"):
            with self.subTest(raw), self.assertRaisesRegex(update.UpdateError, "invalide"):
                update._pax(raw)

    def test_memory_stays_bounded(self):
        """150 Mo d'en-tête PAX tiennent dans moins de 1 Mo compressé : refusés avant d'être lus."""
        bomb = archive(V2, entry(f"{TOP}/logpeek/p.py", b"x", pax_headers={"comment": "A" * (150 << 20)}))
        self.assertLess(len(bomb), 1 << 20)
        with tempfile.TemporaryDirectory() as tmp:
            prefix = flat_install(tmp)
            usual = drive(prefix, "--check").rss_mb
            run = drive(prefix, data=bomb)
            self.assertEqual(run.code, 1)
            self.assertIn("en-tête étendu trop volumineux", run.err)
            self.assertLess(run.rss_mb - usual, 40)
            self.assertEqual(version_of(prefix), SAYS_V1)


class RelationTests(unittest.TestCase):
    """Rien n'est installé tant que main n'est pas prouvée plus récente que la version en service."""

    def update(self, relation, *args, revision=OLD):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = flat_install(tmp, revision=revision)
            before = snapshot(prefix)
            run = drive(prefix, *args, relation=relation)
            if "--force" not in args and (relation != "ahead" or revision != OLD):
                self.assertEqual({k: v for k, v in snapshot(prefix).items() if k != "share/logpeek/versions"}, before)
            return run, version_of(prefix)

    def test_older_than_main(self):
        run, version = self.update("ahead")
        self.assertEqual((run.code, version), (0, SAYS_V2))

    def test_newer_than_main_is_kept(self):
        run, version = self.update("behind")
        self.assertEqual((run.code, version), (0, SAYS_V1))
        self.assertIn("plus récente que main", run.out)

    def test_diverged_or_unknown_needs_force(self):
        for relation, revision, words in (("diverged", OLD, "absents de main"), ("ahead", None, "commit d'origine inconnu")):
            with self.subTest(relation):
                run, version = self.update(relation, revision=revision)
                self.assertEqual((run.code, version), (1, SAYS_V1))
                self.assertIn(words, run.out)
                self.assertIn("logpeek update --force", run.err)
                run, version = self.update(relation, "--force", revision=revision)
                self.assertEqual((run.code, version), (0, SAYS_V2), run.err)

    def test_unreadable_answers(self):
        guard = layout.Guard(5)
        for answer in (b"", b"[]", b"{}", b'{"status": "autre"}', b'{"status": []}', b"[" * 100_000):
            with self.subTest(answer[:20]), mock.patch.object(update, "fetch_bytes", return_value=answer), \
                    self.assertRaisesRegex(update.UpdateError, "comparaison avec main impossible"):
                update.relation(OLD, NEW, guard)

    def test_real_answers_from_the_api(self):
        with FakeGitHub() as hub, mock.patch.dict(os.environ, hub.env):
            for relation, expected in (("ahead", "available"), ("behind", "newer"), ("diverged", "diverged"),
                                       ("identical", "uptodate"), ("404", "unpublished")):
                hub.relation = relation
                self.assertEqual(update.relation(OLD, NEW, layout.Guard(10)), expected)
            self.assertIn(f"/compare/{OLD}...{NEW}?", hub.hits[0])
            hub.relation = "403"
            with self.assertRaisesRegex(update.UpdateError, "limite de requêtes"):
                update.relation(OLD, NEW, layout.Guard(10))


class CloneTests(unittest.TestCase):
    """Un clone de développement n'est jamais touché, même sans git installé."""

    def test_clone_and_worktree_refused(self):
        for kind in ("clone", "worktree"):
            for args in ([], ["--check"], ["--force"]):
                with self.subTest(kind=kind, args=args), tempfile.TemporaryDirectory(prefix="logpeek d'essai ") as tmp:
                    clone = os.path.realpath(os.path.join(tmp, "clone"))
                    write_tree(clone, {".git/HEAD" if kind == "clone" else ".git": b"ref: refs/heads/main\n"})
                    for name in ("logpeek", "bin"):
                        subprocess.run(["cp", "-R", os.path.join(tool(), name), clone], check=True)
                    prefix = flat_install(tmp)
                    before = snapshot(tmp)
                    env = {**os.environ, "LOGPEEK_PREFIX": prefix, "HOME": tmp, "PATH": "/nonexistent",
                           "PYTHONDONTWRITEBYTECODE": "1"}
                    proc = subprocess.run([sys.executable, os.path.join(clone, "bin", "logpeek"), "update", *args],
                                          env=env, capture_output=True, text=True, timeout=30)
                    self.assertEqual(proc.returncode, 1)
                    command = proc.stderr.strip().split(" : ")[-1]
                    self.assertEqual(shlex.split(command), ["git", "-C", clone, "pull", "--ff-only"])
                    self.assertEqual(snapshot(tmp), before)

    def test_copy_not_installed_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {k: v for k, v in os.environ.items() if k != "LOGPEEK_PREFIX"} | {"HOME": tmp}
            proc = subprocess.run([sys.executable, "-B", os.path.join(tool(), "bin", "logpeek"), "update"], env=env,
                                  capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("n'a pas été posé par install.sh", proc.stderr)
            self.assertEqual(os.listdir(tmp), [])


class CommandTests(unittest.TestCase):
    def test_help_and_unknown_option(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["update", "--help"]), 0)
            self.assertEqual(cli.main(["--update", "--inconnue\x1b[31m"]), update.EXIT_USAGE)
        self.assertIn("logpeek update [--check] [--force]", out.getvalue())
        self.assertEqual(err.getvalue(), "logpeek update : option inconnue : --inconnue?[31m\n")

    def test_check_writes_nothing(self):
        for relation in ("ahead", "behind", "diverged"):
            with self.subTest(relation), tempfile.TemporaryDirectory() as tmp:
                prefix = flat_install(tmp)
                before = snapshot(prefix)
                run = drive(prefix, "--check", relation=relation)
                self.assertEqual((run.code, run.err, run.events), (0, "", 0))
                self.assertEqual(snapshot(prefix), before)
                self.assertFalse(os.path.exists(os.path.join(prefix, "share", "logpeek", ".lock")))

    def test_missing_installation(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = drive(os.path.join(tmp, "rien"))
            self.assertEqual(run.code, 1)
            self.assertIn("relance install.sh", run.err)
            self.assertFalse(os.path.exists(os.path.join(tmp, "rien")))

    def test_failures_leave_everything_in_place(self):
        cases = {
            "module cassé": (archive(V2 | {"logpeek/extra.py": b"def (\n"}), "SyntaxError|invalid syntax"),
            "module absent": (archive(V2 | {"logpeek/cli.py": V2["logpeek/cli.py"] + b"from . import absent\n"}), "absent"),
            "module non chargé au démarrage": (archive(V2 | {"logpeek/extra.py": b"from . import absent\n"}), "absent"),
            "entrée hostile": (archive(V2, entry(f"{TOP}/logpeek/../../\x1b]0;pwn\x07x", b"x")), "refusée"),
            "tronquée": (archive(V2)[:300], "incomplète ou corrompue"),
            "programme absent": (archive({"docs/x": b""}), "version incomplète"),
        }
        for label, (data, words) in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                prefix = flat_install(tmp)
                before = snapshot(prefix)
                run = drive(prefix, data=data)
                self.assertEqual(run.code, 1)
                self.assertRegex(run.err, words)
                self.assertNotIn("Traceback", run.err)
                self.assertTrue(run.err.isprintable(), run.err)  # une seule ligne, aucun caractère de contrôle
                self.assertNotIn("✓", run.out)
                after = snapshot(prefix)
                self.assertEqual(after, before)
                self.assertEqual(version_of(prefix), SAYS_V1)


class RealProcessTests(unittest.TestCase):
    """install.sh puis ``logpeek update`` tels que l'utilisateur les lance, à travers TLS."""

    def install(self, tmp, **changes):
        source, home = os.path.join(tmp, "source"), os.path.join(tmp, "home")
        subprocess.run(["cp", "-R", tool(), source], check=True)
        os.makedirs(home)
        if changes:
            write_tree(source, changes)
        self.env = {k: v for k, v in os.environ.items() if k != "LOGPEEK_PREFIX"} | {"HOME": home}
        proc = subprocess.run(["sh", os.path.join(source, "install.sh")], env=self.env, capture_output=True, text=True,
                              timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        subprocess.run(["rm", "-rf", source], check=True)  # l'installation ne dépend plus du clone d'origine
        prefix = os.path.join(home, ".local")
        root = os.path.dirname(os.path.dirname(os.path.realpath(os.path.join(prefix, "bin", "logpeek"))))
        with open(os.path.join(root, "logpeek", ".revision"), "w") as fh:
            fh.write(OLD + "\n")
        return prefix

    def start(self, prefix, hub, *args):
        return subprocess.Popen([os.path.join(prefix, "bin", "logpeek"), "update", *args], env=self.env | hub.env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                # un shell non interactif fait ignorer Ctrl-C à ses tâches de fond
                                preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))

    def test_full_cycle(self):
        with open(os.path.join(ROOT, "logpeek", "__init__.py"), "rb") as fh:
            init = fh.read().replace(b'"1.0.0"', b'"1.0.9"')
        with tempfile.TemporaryDirectory() as tmp:
            prefix = self.install(tmp)
            files = read_tree(tool(), layout._source_files(tool()))
            with FakeGitHub(archive(files | {"logpeek/__init__.py": init})) as hub:
                proc = self.start(prefix, hub)
                out, err = proc.communicate(timeout=180)
                self.assertEqual((proc.returncode, err), (0, ""))
                self.assertIn("✓ logpeek 1.0.9 installé (bbbbbbb)", out)
                self.assertEqual(version_of(prefix), "logpeek 1.0.9")
                self.assertEqual([hit.split(":")[0] for hit in hub.hits],
                                 ["github.com", "api.github.com", "codeload.github.com"])
                proc = self.start(prefix, hub)  # la version installée sait à son tour se mettre à jour
                self.assertIn("1.0.9 (bbbbbbb) · à jour", proc.communicate(timeout=180)[0])

    def test_signals_during_download(self):
        with tempfile.TemporaryDirectory() as tmp, FakeGitHub(archive(V2)) as hub:
            prefix = self.install(tmp)
            before = version_of(prefix)
            for sig, code in ((signal.SIGINT, 130), (signal.SIGTERM, 143), (signal.SIGHUP, 129), (signal.SIGKILL, -9)):
                with self.subTest(sig.name):
                    hub.mode, hub.hits = "hang", []
                    proc = self.start(prefix, hub)
                    wait_until(lambda: any("codeload" in hit for hit in hub.hits))
                    sent = time.monotonic()
                    proc.send_signal(sig)
                    _out, err = proc.communicate(timeout=90)
                    self.assertLess(time.monotonic() - sent, 3)
                    self.assertEqual(proc.returncode, code)
                    if sig != signal.SIGKILL:
                        self.assertIn("interrompu ; rien n'a changé, en place : logpeek 1.0.0 (aaaaaaa)", err)
                    self.assertNotIn("Traceback", err)
                    self.assertEqual((version_of(prefix), leftovers(prefix)), (before, []))
            hub.mode = ""
            proc = self.start(prefix, hub)
            self.assertEqual(proc.wait(timeout=180), 0, proc.communicate())
            self.assertEqual(version_of(prefix), SAYS_V2)


if __name__ == "__main__":
    unittest.main()
