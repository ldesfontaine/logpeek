"""Ce que logpeek n'a pas le droit de toucher, et ce qu'une nouvelle version doit prouver avant d'être mise en service."""

import contextlib
import errno
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from unittest import mock

from logpeek import layout, uninstall, update
from tests.test_layout import Scene, put, versions
from tests.update_lab import (NEW, OLD, ROOT, SAYS_V1, SAYS_V2, V1, V2, Driver, archive, drive, flat_install, leftovers,
                              mini, read_tree, refs, snapshot, tool, version_of, wait_until, write_tree)

FONT = "logpeek/fonts/dm-sans-latin-wght-normal.woff2"
WITH_FONTS = {FONT: b"police", "logpeek/__pycache__/cli.cpython-313.pyc": b"bytecode"}
COMMANDS = ("install", "update", "uninstall")


def everything(root: str) -> dict:
    """Comme ``snapshot``, ``__pycache__`` compris."""
    found = {}
    for folder, dirs, files in os.walk(root):
        for name in dirs + files:
            path = os.path.join(folder, name)
            state = os.lstat(path)
            content = os.readlink(path) if os.path.islink(path) else None
            if os.path.isfile(path) and content is None:
                with open(path, "rb") as fh:
                    content = fh.read()
            found[os.path.relpath(path, root)] = (state.st_mode, content)
    return found


class Links(Scene):
    def setUp(self):
        super().setUp()
        self.mine = os.path.join(self.tmp, "a moi")
        os.mkdir(self.mine)
        self.source = os.path.join(self.tmp, "source")
        write_tree(self.source, V2)

    def age(self, prefix):
        folder = os.path.join(prefix, "share", "logpeek", "versions")
        for name in layout.listdir(folder):
            marker = os.path.join(folder, name, ".previous")
            if os.path.isfile(marker):
                os.utime(marker, (1, 1))

    def scene(self, kind):
        """Une installation dont ``root`` est l'ancienne disposition ou une version déjà remplacée."""
        prefix = flat_install(tempfile.mkdtemp(dir=self.tmp), files=V1)
        share = root = os.path.join(prefix, "share", "logpeek")
        if kind == "versions":
            root = os.path.join(share, "versions", put(prefix, V1 | {FONT: b"police"}, OLD))
            put(prefix, V2, OLD)
        write_tree(root, WITH_FONTS)
        return prefix, share, root

    def give_away(self, path):
        """L'utilisateur déplace ``path`` chez lui et laisse un lien à la place."""
        target = os.path.join(tempfile.mkdtemp(dir=self.mine), os.path.basename(path))
        shutil.move(path, target)
        os.symlink(target, path)
        return target

    def clean(self, prefix, command):
        for _round in range(1 if command == "uninstall" else 3):
            self.age(prefix)
            run = drive(prefix, *(["--force"] if command == "update" else []),
                        call=self.source if command == "install" else command)
            self.assertNotIn("Traceback", run.err)
        return run


class LinkTests(Links):
    def check(self, kind, rel):
        for command in COMMANDS:
            with self.subTest(disposition=kind, lien=rel, commande=command):
                prefix, _share, root = self.scene(kind)
                path = os.path.join(root, rel) if rel else root
                target = self.give_away(path)
                before = everything(self.mine)
                run = self.clean(prefix, command)
                self.assertEqual(everything(self.mine), before)
                self.assertEqual(os.readlink(path), target, "le lien aussi est à l'utilisateur")
                self.assertEqual(run.code, 0, run.err)
                if command != "uninstall":
                    self.assertEqual(version_of(prefix), SAYS_V2)
                if rel not in ("", "bin", "logpeek"):  # le nettoyage a bien eu lieu autour du lien
                    self.assertFalse(os.path.exists(os.path.join(root, "logpeek", "__main__.py")))

    def test_link_to_a_folder(self):
        for kind in ("flat", "versions"):
            self.check(kind, "logpeek/fonts")

    def test_link_at_an_intermediate_level(self):
        for kind in ("flat", "versions"):
            self.check(kind, "logpeek")

    def test_link_to_a_file(self):
        for kind in ("flat", "versions"):
            self.check(kind, "logpeek/cli.py")

    def test_link_to_bytecode_folder(self):
        for kind in ("flat", "versions"):
            self.check(kind, "logpeek/__pycache__")

    def test_link_to_bin_folder(self):
        for kind in ("flat", "versions"):
            self.check(kind, "bin")

    def test_link_in_place_of_a_whole_version(self):
        self.check("versions", "")

    def test_broken_link(self):
        for kind in ("flat", "versions"):
            for command in COMMANDS:
                with self.subTest(disposition=kind, commande=command):
                    prefix, _share, root = self.scene(kind)
                    for rel in ("logpeek/fonts", "logpeek/verdict.py"):
                        path = os.path.join(root, rel)
                        shutil.rmtree(path) if os.path.isdir(path) else os.unlink(path)
                        os.symlink(os.path.join(self.mine, "absent"), path)
                    run = self.clean(prefix, command)
                    self.assertEqual((run.code, os.listdir(self.mine)), (0, []), run.err)
                    for rel in ("logpeek/fonts", "logpeek/verdict.py"):
                        self.assertTrue(os.path.islink(os.path.join(root, rel)), rel)

    def test_versions_folder_is_a_link(self):
        for command in COMMANDS:
            with self.subTest(command):
                prefix, share, _root = self.scene("versions")
                self.give_away(os.path.join(share, "versions"))
                before = everything(self.mine)
                run = self.clean(prefix, command)
                self.assertEqual(everything(self.mine), before)
                if command != "uninstall":
                    self.assertEqual(run.code, 1)
                    self.assertIn("versions est un lien", run.err)

    def test_share_is_a_link_to_sources(self):
        """``share/logpeek`` mène aux sources de l'utilisateur : rien ne prouve que ces fichiers viennent d'install.sh."""
        for command in COMMANDS:
            with self.subTest(command):
                prefix, share, _root = self.scene("flat")
                target = self.give_away(share)
                before = everything(self.mine)
                run = self.clean(prefix, command)
                self.assertEqual(run.code, 0, run.err)
                after = everything(self.mine)
                self.assertEqual({rel: after.get(rel) for rel in before}, before)
                self.assertEqual(os.readlink(share), target)

    def test_user_files_with_any_name_survive(self):
        mine = {rel: b"a moi\n" for rel in ("logpeek/mon.py", "logpeek/perso/a.py", "logpeek/fonts/mien.woff2", "bin/outil",
                                          "logpeek/__pycache__/NOTE.txt", "logpeek/__pycache__/mon.cpython-313.pyc")}
        for kind in ("flat", "versions"):
            for command in COMMANDS:
                with self.subTest(disposition=kind, commande=command):
                    prefix, _share, root = self.scene(kind)
                    write_tree(root, mine)
                    self.clean(prefix, command)
                    self.assertEqual(read_tree(root, list(mine)), mine)
                    left = {rel for rel in snapshot(root) if not rel.startswith("versions")}
                    self.assertEqual({rel for rel in left if rel in V1 or rel == FONT}, set())
                    self.assertFalse(os.path.exists(os.path.join(root, "logpeek/__pycache__/cli.cpython-313.pyc")))


class SwapTests(Links):
    """Un dossier est remplacé par un lien vers un leurre juste avant chacune des opérations disque."""

    active = None

    @classmethod
    def setUpClass(cls):
        events = {"os.rename", "os.mkdir", "os.remove", "os.rmdir", "os.symlink", "os.chmod", "os.listdir", "open"}
        sys.addaudithook(lambda event, args: cls.active(event, args) if cls.active and event in events else None)

    def swept(self, operation, path, *, at):
        """Rend le nombre d'opérations vues ; échange ``path`` avant la ``at``-ième et vérifie le leurre."""
        with mock.patch.object(layout, "verify", return_value="1"):  # l'essai de démarrage n'est pas le sujet ici
            prefix, share, root = self.scene("versions")
        self.age(prefix)
        write_tree(share, {"versions/.new-0123abcd/logpeek/x.py": b"reste d'une mise a jour tuee"})
        place = layout.Place(prefix)
        count, decoy, before = 0, os.path.join(tempfile.mkdtemp(dir=self.mine), "leurre"), None

        def hook(_event, _args):
            nonlocal count, before
            count += 1
            if count != at:
                return
            type(self).active = None
            victim = path(share, root, prefix)
            if victim and os.path.isdir(victim) and not os.path.islink(victim):
                shutil.copytree(victim, decoy, symlinks=True)
                for folder, _dirs, _files in os.walk(decoy):
                    os.chmod(folder, 0o711)  # un changement de droits se verrait aussi
                before = everything(decoy)
                os.rename(victim, victim + "-deplace")
                os.symlink(decoy, victim)
            type(self).active = staticmethod(hook)

        with mock.patch.object(layout, "verify", return_value="1.0.1"):
            try:
                with place.lock():
                    type(self).active = staticmethod(hook)
                    try:
                        operation(place)
                    finally:
                        type(self).active = None
            except (OSError, layout.UpdateError):
                pass  # refuser est permis, toucher au leurre non
        if before is not None:
            self.assertEqual(everything(decoy), before, f"opération {at}")
        shutil.rmtree(os.path.dirname(prefix))
        return count, before is not None

    def sweep(self, operation, minimum):
        def stage(share, _root, _prefix):
            folder = os.path.join(share, "versions")
            names = [n for n in layout.listdir(folder) if n.startswith(".new-")]
            return os.path.join(folder, names[0]) if names else None

        paths = {"share/logpeek": lambda share, _root, _prefix: share, "bin": lambda _s, _r, prefix: f"{prefix}/bin",
                 "versions": lambda share, _root, _prefix: f"{share}/versions", "à plat": lambda s, _r, _p: f"{s}/logpeek",
                 "version": lambda _share, root, _prefix: root, "version/logpeek": lambda _s, root, _p: f"{root}/logpeek",
                 "version/logpeek/fonts": lambda _s, root, _p: f"{root}/logpeek/fonts", "préparation": stage}
        for label, path in paths.items():
            with self.subTest(label):
                total, _ = self.swept(operation, path, at=0)
                self.assertGreater(total, minimum)
                swapped = [self.swept(operation, path, at=at)[1] for at in range(1, total + 1)]
                self.assertTrue(any(swapped))

    def test_foreign_command_appearing_just_before_the_switch(self):
        prefix, _share, _root = self.scene("versions")
        link = os.path.join(prefix, "bin", "logpeek")

        def hook(event, _args):
            if event == "os.symlink":
                type(self).active = None
                os.unlink(link)
                write_tree(prefix, {"bin/logpeek": b"tiers"})

        type(self).active = staticmethod(hook)
        with self.assertRaisesRegex(layout.UpdateError, "remplacé pendant l'opération"):
            put(prefix, V2)
        self.assertEqual(read_tree(prefix, ["bin/logpeek"]), {"bin/logpeek": b"tiers"})

    def test_new_version_is_never_written_through_a_link(self):
        """``versions`` devient un lien juste après la création de la préparation : rien n'arrive dans la cible."""
        real = layout.Place.stage
        data = archive(V2)
        answers = {update.refs_url(): refs(NEW), update.archive_url(NEW): data}
        for label in ("update", "install"):
            with self.subTest(label):
                prefix, share, _root = self.scene("versions")
                decoy = os.path.join(self.mine, label)

                def stage(place):
                    path = real(place)
                    os.makedirs(os.path.join(decoy, os.path.basename(path)))
                    os.rename(place.versions, place.versions + "-deplace")
                    os.symlink(decoy, place.versions)
                    return path

                with mock.patch.object(layout.Place, "stage", stage), mock.patch.object(layout, "say"), \
                        mock.patch.object(update, "say"), \
                        mock.patch.object(update, "fetch_bytes", lambda url, **_options: answers[url]):
                    code = update.update_place(layout.Place(prefix), layout.Guard(60), force=True) if label == "update" \
                        else layout.install(self.source, prefix)
                self.assertEqual(code, 1)
                self.assertEqual([files for _folder, _dirs, files in os.walk(decoy) if files], [])
                self.assertTrue(os.path.isdir(share + "/versions-deplace"))

    def test_another_folder_in_place_of_share_is_not_removed(self):
        """Même vide, un dossier que l'utilisateur vient de mettre à la place de ``share/logpeek`` est à lui."""
        prefix = flat_install(self.tmp)
        share = os.path.join(prefix, "share", "logpeek")
        place = layout.Place(prefix)
        with place.lock():
            os.rename(share, share + "-deplace")
            os.mkdir(share)
            place.remove_all()
        self.assertEqual(os.listdir(share), [])

    def test_uninstall(self):
        self.sweep(layout.Place.remove_all, 40)

    def test_install_and_update(self):
        def operation(place):
            place.sweep()
            stage = place.stage()
            try:
                for rel, data in V2.items():
                    place.write(stage, rel, data)
                place.activate(stage, OLD, layout.Guard(60))
            finally:
                place.sweep()

        self.sweep(operation, 60)


class UninstallTests(Links):
    def test_foreign_command_is_left_alone(self):
        for kind in ("fichier", "lien", "lien cassé", "dossier"):
            with self.subTest(kind):
                prefix, share, _root = self.scene("versions")
                link = os.path.join(prefix, "bin", "logpeek")
                os.unlink(link)
                if kind == "fichier":
                    write_tree(prefix, {"bin/logpeek": b"#!/bin/sh\necho tiers\n"})
                elif kind == "dossier":
                    os.mkdir(link)
                else:
                    os.symlink(os.path.join(prefix, "bin", "autre" if kind == "lien" else "absent"), link)
                before = everything(os.path.join(prefix, "bin"))
                run = drive(prefix, call="uninstall")
                self.assertEqual(run.code, 0, run.err)
                self.assertEqual(everything(os.path.join(prefix, "bin")), before)
                self.assertNotIn(link + "\n", run.out)
                self.assertEqual(versions(prefix), [])
                self.assertFalse(os.path.exists(os.path.join(share, "versions")))

    def test_inventory_cannot_reach_outside(self):
        for command in COMMANDS:
            with self.subTest(command):
                prefix, _share, root = self.scene("versions")
                write_tree(self.mine, {"precieux": b"a moi\n"})
                mine = os.path.join(self.mine, "precieux")
                up = os.path.relpath(mine, root)
                with open(os.path.join(root, ".files"), "a") as fh:
                    fh.write(f"{up}\nlogpeek/../{up}\n{mine}\n/{mine}\n./../{os.path.basename(root)}/../../rapport.html\n")
                self.clean(prefix, command)
                self.assertTrue(os.path.exists(mine))
                self.assert_user_files(prefix)

    def test_inventory_replaced_by_a_link(self):
        prefix, _share, root = self.scene("versions")
        self.give_away(os.path.join(root, ".files"))
        before = everything(self.mine)
        self.clean(prefix, "uninstall")
        self.assertEqual(everything(self.mine), before)

    def test_what_cannot_be_removed_is_reported_then_resumed(self):
        if os.geteuid() == 0:
            self.skipTest("les droits ne s'appliquent pas à root")
        prefix, _share, root = self.scene("versions")
        folder = os.path.join(root, "logpeek")
        os.chmod(folder, 0o555)
        env = os.environ | {"LOGPEEK_PREFIX": prefix, "HOME": self.tmp}
        command = [sys.executable, "-B", os.path.join(tool(), "bin", "logpeek"), "uninstall", "--yes"]
        first = subprocess.run(command, env=env, capture_output=True, text=True, timeout=90)
        os.chmod(folder, 0o755)
        self.assertEqual(first.returncode, 1)
        self.assertIn(f"impossible d'effacer {root}", first.stderr)
        self.assertNotIn("désinstallé.", first.stdout)
        self.assertEqual(subprocess.run(command, env=env, capture_output=True, timeout=90).returncode, 0)
        self.assertEqual(versions(prefix), [])

    def test_abandoned_preparation_is_removed(self):
        prefix, share, _root = self.scene("versions")
        write_tree(share, {"versions/.new-0123abcd/logpeek/x.py": b""})
        os.symlink(self.mine, os.path.join(share, "versions", ".new-0123abcd", "lien"))
        write_tree(self.mine, {"precieux": b"a moi\n"})
        self.assertEqual(drive(prefix, call="uninstall").code, 0)
        self.assertFalse(os.path.exists(os.path.join(share, "versions")))
        self.assertEqual(os.listdir(self.mine), ["precieux"])

    def test_link_named_like_a_preparation_is_left_alone(self):
        for command in COMMANDS:
            with self.subTest(command):
                prefix, share, _root = self.scene("versions")
                link = os.path.join(share, "versions", ".new-0123abcd")
                os.symlink(self.mine, link)
                self.assertEqual(self.clean(prefix, command).code, 0)
                self.assertEqual(os.readlink(link), self.mine)

    def test_message_when_share_is_a_link(self):
        prefix, share, _root = self.scene("flat")
        self.give_away(share)
        out = drive(prefix, call="uninstall").out
        self.assertIn("est un lien, logpeek ne peut pas prouver que logpeek/ et bin/ y sont à lui", out)
        self.assertNotIn("ne viennent pas de logpeek", out)

    def test_uninstalls_the_program_that_was_launched(self):
        env = {k: v for k, v in os.environ.items() if k != "LOGPEEK_PREFIX"} | {"HOME": self.tmp}
        for prefix in (os.path.join(self.tmp, ".local"), os.path.join(self.tmp, "opt")):
            self.assertEqual(drive(prefix, call=tool()).code, 0)
        proc = subprocess.run([os.path.join(self.tmp, "opt", "bin", "logpeek"), "uninstall", "--yes"], env=env,
                              capture_output=True, text=True, timeout=90)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(os.path.lexists(os.path.join(self.tmp, "opt", "bin", "logpeek")))
        self.assertEqual(version_of(os.path.join(self.tmp, ".local")), "logpeek 1.0.0")


class CurrentVersionTests(Links):
    def test_nothing_is_cleaned_when_the_current_version_is_unknown(self):
        """``bin/logpeek`` mène à une version disparue : les autres sont peut-être le seul logpeek qui reste."""
        prefix, share, root = self.scene("versions")
        link = os.path.join(prefix, "bin", "logpeek")
        os.unlink(link)
        os.symlink(os.path.join(share, "versions", "logpeek-disparue", "bin", "logpeek"), link)
        before = everything(root)
        place = layout.Place(prefix)
        with place.lock():
            place.sweep()
        self.assertEqual(everything(root), before)

    def test_running_server_survives_the_removal_of_its_version(self):
        prefix = os.path.join(self.tmp, "p")
        self.assertEqual(drive(prefix, call=tool()).code, 0)
        proc = subprocess.Popen([os.path.join(prefix, "bin", "logpeek"), "--no-open"], stderr=subprocess.PIPE, text=True)
        self.addCleanup(proc.communicate)
        self.addCleanup(proc.kill)
        url = proc.stderr.readline().split(" : ")[1].split()[0]
        shutil.rmtree(os.path.join(prefix, "share", "logpeek"))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=30) as answer:
            self.assertIn(b"font/woff2;base64,d09GM", answer.read())


class SelfTestTests(Scene):
    """Essai avec le vrai logpeek : une version qui ne saurait plus se réparer n'est pas mise en service."""

    def refused(self, words, **changes):
        root = os.path.join(tempfile.mkdtemp(dir=self.tmp), "v")
        shutil.copytree(tool(), root)
        for rel, change in changes.items():
            path = os.path.join(root, "logpeek", rel)
            if change is None:
                shutil.rmtree(path) if os.path.isdir(path) else os.unlink(path)
                continue
            with open(path, "rb") as fh:
                data = fh.read()
            self.assertIn(change[0], data)
            with open(path, "wb") as fh:
                fh.write(data.replace(*change))
        if not words:
            return self.assertEqual(layout.verify(root, layout.Guard(90)), "1.0.0"), root
        with self.assertRaisesRegex(layout.UpdateError, words):
            layout.verify(root, layout.Guard(90))
        self.assertFalse(os.path.exists(os.path.join(root, layout.TRIAL)))
        return None, root

    def test_current_version_passes_and_leaves_nothing(self):
        _none, root = self.refused("")
        self.assertEqual(everything(root), everything(tool()))

    def test_existing_folder_is_refused_untouched(self):
        write_tree(self.tmp, {"essai/bin/x": b"a moi"})
        proc = subprocess.run([sys.executable, "-B", os.path.join(tool(), "bin", "logpeek"), "update", "--self-test",
                               os.path.join(self.tmp, "essai")], capture_output=True, text=True, timeout=90)
        self.assertEqual((proc.returncode, proc.stdout), (1, ""))
        self.assertRegex(proc.stderr, r"\Alogpeek : \S+essai existe déjà.*\n\Z")
        self.assertEqual(snapshot(os.path.join(self.tmp, "essai")), {"bin/x": (oct(0o100644), b"a moi")})

    def test_impossible_folder_is_refused_in_one_sentence(self):
        write_tree(self.tmp, {"fichier": b"a moi"})
        os.symlink(os.path.join(self.tmp, "absent"), os.path.join(self.tmp, "lien"))
        before = snapshot(self.tmp)
        for folder in ("", "fichier", "fichier/essai", "absent/essai", "lien", ".", "/", "x" * 300):
            with self.subTest(folder[:20]):
                proc = subprocess.run([sys.executable, "-B", os.path.join(tool(), "bin", "logpeek"), "update", "--self-test", folder],
                                      cwd=self.tmp, capture_output=True, text=True, timeout=90)
                self.assertEqual((proc.returncode, proc.stdout), (1, ""))
                self.assertRegex(proc.stderr, r"\Alogpeek : .*(existe déjà|impossible à créer).*\n\Z")
                self.assertEqual(snapshot(self.tmp), before)

    def test_missing_or_empty_fonts(self):
        cannot = "ne saurait pas afficher sa page ou se mettre à jour"
        self.refused(cannot, **{"fonts": None})
        self.refused(cannot, **{"fonts/jetbrains-mono-latin-600-normal.woff2": None})
        self.refused(cannot, **{"fonts/dm-sans-latin-wght-normal.woff2": (b"wOF2", b"\0\0\0\0")})

    def test_broken_update_command(self):
        for label, rel, change in (
                ("commande absente", "update.py", (b"def run(args", b"def runX(args")),
                ("module absent", "update.py", None),
                ("références", "update.py", (b"def parse_branch_sha(payload", b"def parse_branch_sha(payload, autre")),
                ("TLS", "update.py", (b"ctx.verify_mode = ssl.CERT_REQUIRED", b"ctx.verify_mode = ssl.CERT_ABSENT")),
                ("extraction", "update.py", (b"tarfile.TarInfo.frombuf", b"tarfile.TarInfo.absent")),
                ("bascule", "layout.py", (b"os.replace(tmp,", b"os.absent(tmp,")),
                ("bascule sans effet", "layout.py", (b"os.replace(tmp,", b"str(tmp) or dict(a=")),
                ("commande débranchée", "cli.py", (b'(["update"], ["--update"])', b"()"))):
            with self.subTest(label):
                self.refused("nouvelle version ne", **{rel: change})

    def test_startup_error_and_missing_module(self):
        for label, rel, change in (
                ("erreur au démarrage", "cli.py", (b"DEFAULT_PORT = 7464", b"DEFAULT_PORT = 7464 / 0")),
                ("syntaxe", "watch.py", (b"import", b"imporr")),
                ("module absent", "parser.py", None),
                ("sous-module absent", "formats/combined.py", None),
                ("données absentes", "data", None)):
            with self.subTest(label):
                self.refused("nouvelle version", **{rel: change})

    def test_broken_reading_and_outputs(self):
        """Une version qui démarre et se met à jour, mais n'analyse ou n'affiche plus rien, est refusée aussi."""
        for label, rel, change in (
                ("terminal", "render_cli.py", (b"def render(", b"def render(*_a, **_k):\n    return ''\ndef _ancien(")),
                ("JSON invalide", "render_cli.py", (b'indent=2) + "\\n"', b'indent=2) + "}\\n"')),
                ("page vide", "server.py", (b"        self._finish(body, \"text/html; charset=utf-8\", with_body, csp(nonce, forms=True, connect=True, live=origin))",
                                            b"        self._finish(b'', \"text/html; charset=utf-8\", with_body, csp(nonce, forms=True, connect=True, live=origin))")),
                ("page en erreur", "server.py", (b"def _page(self", b"def _page_absente(self")),
                ("filtres", "facets.py", (b"    def _build(self)", b"    def _build_absent(self)")),
                ("lecture", "analyzer.py", (b"def analyze(", b"def analyze_absent("))):
            with self.subTest(label):
                self.refused("nouvelle version", **{rel: change})

    def test_interface_that_no_longer_opens_or_runs(self):
        for label, rel, change in (
                ("_serve plante", "cli.py", (b"def _serve(server: ReportServer, args) -> None:\n", b"def _serve(server: ReportServer, args) -> None:\n    raise RuntimeError\n")),
                ("_serve ne sert plus", "cli.py", (b"        server.serve_forever()\n", b"        pass\n")),
                ("accueil plante", "server.py", (b"def _home(self", b"def _home_absente(self")),
                ("script de page absent", "render_html.py", (b"{_JS}</script>", b"</script>")),
                ("script d'accueil absent", "render_html.py", (b"{_HOME_JS}</script>", b"</script>")),
                ("nonce faux", "render_html.py", (b'<script nonce="{_e(nonce)}">{_JS}', b'<script nonce="faux">{_JS}'))):
            with self.subTest(label):
                self.refused("nouvelle version", **{rel: change})

    def test_reading_or_command_that_lies_or_crashes(self):
        for label, rel, change in (
                ("5xx perdus", "formats/combined.py", (b"int(status)", b"200")),
                ("police tronquée", "render_html.py", (b"base64.b64encode(fh.read())", b"base64.b64encode(fh.read()[:999])")),
                (".gz", "sources.py", (b"gzip.", b"gzipp.")),
                ("--check", "check.py", (b"def render(report", b"def render_absent(report")),
                ("--demo", "demo.py", (b"def generate(", b"def generate_absent(")),
                ("uninstall", "uninstall.py", (b"def plan(", b"def plan_absent("))):
            with self.subTest(label):
                self.refused("nouvelle version", **{rel: change})

    def test_crash_without_all_or_page_data_that_cannot_be_read(self):
        for label, rel, change in (
                ("sans --all", "cli.py", (b"last=None if (args.all or args.since) else args.last", b"last=None if (args.all or args.since) else args.absent")),
                ("JSON de la page invalide", "render_html.py", (b"{json_for_html(data)}</script>", b"{json_for_html(data)}}}</script>")),
                ("séries absentes", "render_html.py", (b"    data = dict(report)\n", b"    data = {k: v for k, v in report.items() if k != 'series'}\n"))):
            with self.subTest(label):
                self.refused("nouvelle version", **{rel: change})

    def test_no_browser_even_if_no_open_is_ignored(self):
        mark, browser = os.path.join(self.tmp, "ouvert"), os.path.join(self.tmp, "navigateur")
        with open(browser, "w", encoding="ascii") as fh:
            fh.write(f"#!/bin/sh\ntouch '{mark}'\n")
        os.chmod(browser, 0o755)
        root = os.path.join(self.tmp, "v")
        shutil.copytree(tool(), root)
        path = os.path.join(root, "logpeek", "cli.py")
        with open(path, "rb") as fh:
            data = fh.read()
        self.assertIn(b"if not args.no_open:", data)
        with open(path, "wb") as fh:
            fh.write(data.replace(b"if not args.no_open:", b"if True:"))
        proc = subprocess.run([sys.executable, "-B", os.path.join(root, "bin", "logpeek"), "update", "--self-test", os.path.join(self.tmp, "essai")],
                              env=os.environ | {"BROWSER": browser}, capture_output=True, text=True, timeout=90)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(os.path.exists(mark))

    def test_future_version_with_other_texts_and_layout_passes(self):
        """Textes, mise en page et attributs changés : ce n'est pas une panne."""
        self.refused("", **{"render_cli.py": (b"Top IPs", b"Adresses les plus vues"),
                            "render_html.py": (b'<div class="page">', b'<main class="page autre"><div>'),
                            "check.py": (b'"lignes"', b'"lignes du fichier"')})

    def test_self_test_stays_on_this_machine_and_in_its_folder(self):
        """Contrôle du système, pas du code : ports ouverts, connexions, résolutions de nom et fichiers écrits."""
        trace = """
import json, os, socket, sys
seen = []
def hook(event, args):
    if event in ("socket.connect", "socket.bind"):
        seen.append(["reseau", str(args[1][0])])
    elif event in ("socket.sendto", "socket.sendmsg"):
        seen.append(["reseau", str(args[-1][0])])
    elif event in ("socket.gethostbyaddr", "socket.gethostbyname"):
        seen.append(["reseau", "nom " + str(args[0])])
    elif event == "socket.getaddrinfo":
        seen.append(["reseau", str(args[0])])
    elif event == "open" and isinstance(args[2], int) and args[2] & (os.O_ACCMODE | os.O_CREAT) or event in ("os.mkdir", "os.rename", "os.symlink"):
        seen.append(["fichier", str(args[1] if event in ("os.rename", "os.symlink") else args[0])])
sys.addaudithook(hook)
sys.path.insert(0, sys.argv[1])
sys.argv = ["logpeek", "update", "--self-test", sys.argv[2]]
from logpeek.cli import main
code = main()
print(json.dumps(seen), file=sys.stderr)
sys.exit(code)
"""
        for name in ("maison", "tmp", "ici"):
            os.mkdir(os.path.join(self.tmp, name))
        folder = os.path.join(self.tmp, "essai")
        env = os.environ | {"HOME": os.path.join(self.tmp, "maison"), "TMPDIR": os.path.join(self.tmp, "tmp"), "http_proxy": "http://192.0.2.1:3128",
                            "XDG_CACHE_HOME": os.path.join(self.tmp, "maison", "cache"), "https_proxy": "http://192.0.2.1:3128", "LC_ALL": "C"}
        proc = subprocess.run([sys.executable, "-B", "-c", trace, tool(), folder], env=env, cwd=os.path.join(self.tmp, "ici"), capture_output=True,
                              text=True, timeout=90)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        seen = json.loads(proc.stderr.splitlines()[-1])
        self.assertEqual({what for kind, what in seen if kind == "reseau"}, {"127.0.0.1"})
        written = [what for kind, what in seen if kind == "fichier" and os.path.isabs(what)]
        self.assertTrue(any(what.endswith("rapport.html") for what in written))
        self.assertEqual([what for what in written if what != os.devnull and what != folder and not what.startswith(folder + os.sep)], [])
        self.assertEqual({name: os.listdir(os.path.join(self.tmp, name)) for name in ("maison", "tmp", "ici")}, {"maison": [], "tmp": [], "ici": []})
        self.assertEqual(sorted(os.listdir(self.tmp)), ["essai", "ici", "maison", "tmp"])

    def test_self_test_leaves_the_cache_alone(self):
        cache = os.path.join(self.tmp, "cache")
        env = os.environ | {"XDG_CACHE_HOME": cache, "HOME": self.tmp}
        proc = subprocess.run([sys.executable, "-B", os.path.join(tool(), "bin", "logpeek"), "update", "--self-test",
                               os.path.join(self.tmp, "essai")], env=env, capture_output=True, text=True, timeout=90)
        self.assertEqual((proc.returncode, os.listdir(self.tmp)), (0, ["essai"]), proc.stderr)

    def test_version_without_self_test_is_refused(self):
        root = os.path.join(self.tmp, "v")
        write_tree(root, V2 | {"logpeek/cli.py": V2["logpeek/cli.py"].replace(b"--self-test", b"--autre")})
        with self.assertRaisesRegex(layout.UpdateError, "se mettre à jour"):
            layout.verify(root, layout.Guard(60))

    def test_version_older_than_the_command_says_how_to_go_back(self):
        """main, tant que la commande n'y est pas : ``update`` y est une URL et ``--self-test`` une option inconnue."""
        prefix = flat_install(self.tmp)
        old = V2["logpeek/cli.py"].replace(b"        print(f\"self-test ok: logpeek {__version__}\")",
                                       b"        sys.exit(print('logpeek : erreur : unrecognized arguments: --self-test x', file=sys.stderr) or 64)")
        self.assertNotEqual(old, V2["logpeek/cli.py"])
        run = drive(prefix, data=archive(V2 | {"logpeek/cli.py": old}))
        self.assertEqual((run.code, version_of(prefix)), (1, SAYS_V1))
        self.assertIn("elle n'a pas la commande logpeek update", run.err)
        self.assertIn("logpeek uninstall, puis son install.sh", run.err)

    def test_answer_is_a_contract_between_versions(self):
        self.assertEqual(layout.self_test_passed("9.9"), "self-test ok: logpeek 9.9")

    def test_installed_version_stays_when_refused(self):
        prefix = flat_install(self.tmp)
        files = read_tree(tool(), [rel for rel in snapshot(tool()) if rel.startswith(("bin/", "logpeek/"))
                                   and os.path.isfile(os.path.join(tool(), rel)) and "fonts" not in rel])
        run = drive(prefix, data=archive(files))
        self.assertEqual((run.code, version_of(prefix), leftovers(prefix)), (1, SAYS_V1, []))
        self.assertIn("ne saurait pas afficher sa page", run.err)


class HeldVersionTests(Scene):
    """Un logpeek ouvert verrouille sa version : ``sweep`` ne l'efface qu'une fois celui-ci fermé."""

    def test_open_version_survives_later_updates_then_goes(self):
        prefix = os.path.join(self.tmp, "p")
        first = put(prefix, V1 | {"logpeek/layout.py": b""}, OLD)
        place = layout.Place(prefix)
        root = place.root(first)
        with mock.patch.object(layout, "own_root", return_value=root), mock.patch.object(layout, "_HELD", []) as held:
            layout.hold()
            self.assertEqual(len(held), 1)
            for _ in range(3):
                put(prefix, V2, NEW)
            folder = os.path.join(place.versions)
            for name in layout.listdir(folder):
                marker = os.path.join(folder, name, ".previous")
                if os.path.isfile(marker):
                    os.utime(marker, (1, 1))
            with place.lock():
                place.sweep()
            self.assertTrue(os.path.isdir(root))
            os.close(held[0])
            with place.lock():
                place.sweep()
            self.assertFalse(os.path.exists(root))

    def test_hold_does_nothing_outside_an_installed_version(self):
        with mock.patch.object(layout, "own_root", return_value=self.tmp), mock.patch.object(layout, "_HELD", []) as held:
            layout.hold()
            self.assertEqual(held, [])


class UninstallOrderTests(Links):
    def test_file_put_in_place_of_the_link_during_the_question_is_kept(self):
        prefix = os.path.join(self.tmp, "p")
        os.makedirs(os.path.join(prefix, "bin"))
        link = os.path.join(prefix, "bin", "logpeek")
        os.symlink(os.path.join(prefix, "share", "logpeek", "bin", "logpeek"), link)

        class Answer:
            def readline(self):
                os.unlink(link)
                write_tree(prefix, {"bin/logpeek": b"a moi"})
                return "o\n"

        with mock.patch.dict(os.environ, {"LOGPEEK_PREFIX": prefix, "HOME": self.tmp, "XDG_CACHE_HOME": ""}):
            uninstall.uninstall(False, Answer(), io.StringIO(), io.StringIO())
        self.assertEqual(read_tree(prefix, ["bin/logpeek"]), {"bin/logpeek": b"a moi"})

    def test_cache_is_cleaned_before_the_installation(self):
        """Coupé entre les deux, ``uninstall`` se relance : la base de filtres ne reste pas orpheline."""
        prefix, _share, _root = self.scene("versions")
        seen = []
        with mock.patch.dict(os.environ, {"LOGPEEK_PREFIX": prefix, "HOME": self.tmp}), \
                mock.patch.object(uninstall, "_clean_cache", lambda: seen.append(os.path.lexists(os.path.join(prefix, "bin", "logpeek")))):
            self.assertEqual(uninstall.uninstall(True, out=io.StringIO(), err=io.StringIO()), 0)
        self.assertEqual(seen, [True])


class TrialIsolationTests(Scene):
    def verify(self, **changes):
        root = os.path.join(tempfile.mkdtemp(dir=self.tmp), "v")
        write_tree(root, V2 | {rel.replace("__slash__", "/"): data for rel, data in changes.items()})
        return layout.verify(root, layout.Guard(60))

    def test_command_itself_is_launched(self):
        with self.assertRaisesRegex(layout.UpdateError, "ne démarre pas"):
            self.verify(**{"bin/logpeek": b"#!/usr/bin/env python3\nimport sys\n'--version' in sys.argv and sys.exit(4)\n"
                                      + V2["bin/logpeek"]})

    @unittest.skipUnless(hasattr(os, "waitid"), "os.waitid absent (macOS avant Python 3.13)")
    def test_answer_given_while_the_parent_is_held_up(self):
        """L'enfant répond et finit juste après une attente vide, avant le contrôle suivant : sa réponse n'est pas perdue."""
        wait, held = layout.select.select, []

        def held_up(read, write, error, timeout):
            if not held:
                held.append(True)
                self.assertTrue(wait(read, [], [], 60)[0])  # l'enfant a écrit…
                with contextlib.suppress(ChildProcessError):
                    os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOWAIT)  # … et fini
                return [], [], []
            return wait(read, write, error, timeout)
        for size in (1, 5000):
            held.clear()
            with mock.patch.object(layout.select, "select", held_up):
                code, out = layout._run_child([sys.executable, "-S", "-c", f"print('oui ' * {size})"], layout.Guard(60))
            self.assertEqual((code, out.split()), (0, ["oui"] * size))

    def test_exit_code_counts(self):
        with self.assertRaisesRegex(layout.UpdateError, "ne démarre pas"):
            self.verify(**{"bin/logpeek": V2["bin/logpeek"].replace(b"sys.exit(main())", b"main()\nsys.exit(3)")})

    def test_modules_must_come_from_the_new_version(self):
        write_tree(self.tmp, {"ailleurs/extra.py": b""})
        init = V2["logpeek/__init__.py"] + f"__path__.insert(0, {os.path.join(self.tmp, 'ailleurs')!r})\n".encode()
        with self.assertRaisesRegex(layout.UpdateError, "hors de la nouvelle version"):
            self.verify(**{"logpeek/__init__.py": init, "logpeek/extra.py": b""})

    def test_children_of_the_trial_do_not_survive(self):
        note = os.path.join(self.tmp, "pid")
        code = (f"import subprocess\nchild = subprocess.Popen(['sleep', '300'])\nopen({note!r}, 'a')"
                ".write(f'{child.pid}\\n')\nMARKER = 'deux'\n").encode()
        self.assertEqual(self.verify(**{"logpeek/verdict.py": code}), "1.0.1")
        with open(note) as fh:
            pids = [int(line) for line in fh]
        self.assertEqual(len(pids), 3)

        def gone(pid):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            with contextlib.suppress(OSError), open(f"/proc/{pid}/stat") as fh:
                return fh.read().rsplit(")", 1)[1].split()[0] == "Z"  # mort, pas encore récolté (conteneur sans init)
            return False

        wait_until(lambda: all(gone(pid) for pid in pids), 10)

    def test_standard_input_is_not_shared(self):
        root = os.path.join(self.tmp, "v")
        write_tree(root, V2 | {"logpeek/verdict.py": b"import sys\nassert sys.stdin.read() == ''\nMARKER = 'deux'\n"})
        code = "import sys; from logpeek import layout; print(layout.verify(sys.argv[1], layout.Guard(60)), input())"
        proc = subprocess.run([sys.executable, "-B", "-c", code, root], cwd=ROOT, input="intacte\n", text=True,
                              capture_output=True, timeout=90)
        self.assertEqual(proc.stdout, "1.0.1 intacte\n", proc.stderr)


class SignalDetailTests(Scene):
    def test_further_signals_do_not_stop_the_cleaning(self):
        prefix = flat_install(self.tmp)
        run = drive(prefix, at=20, sig="SIGINT", env={"LAB_REPEAT": "1"})
        self.assertEqual((run.code, version_of(prefix), leftovers(prefix)), (130, SAYS_V1, []))
        self.assertNotIn("Traceback", run.err)

    def test_signal_ignored_by_the_caller_stays_ignored(self):
        prefix = flat_install(self.tmp)
        run = drive(prefix, at=20, sig="SIGINT", env={"LAB_IGNORED": "1"})
        self.assertEqual((run.code, version_of(prefix)), (0, SAYS_V2), run.err)

    def test_interruption_while_modules_are_loading(self):
        ready = os.path.join(self.tmp, "pret")
        write_tree(self.tmp, read_tree(ROOT, ["bin/logpeek"]) | {
            "logpeek/__init__.py": b"", "logpeek/cli.py": f"import time\nopen({ready!r}, 'w').close()\ntime.sleep(60)\n".encode()})
        proc = subprocess.Popen([sys.executable, "-B", os.path.join(self.tmp, "bin", "logpeek")], stderr=subprocess.PIPE,
                                preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        self.addCleanup(proc.kill)
        wait_until(lambda: os.path.exists(ready))
        proc.send_signal(signal.SIGINT)
        self.assertEqual((proc.communicate(timeout=60)[1], proc.returncode), (b"", 130))

    def test_check_with_force_only_reports(self):
        for args in (["--check", "--force"], ["--force", "--check"]):
            prefix = flat_install(tempfile.mkdtemp(dir=self.tmp))
            before = snapshot(prefix)
            run = drive(prefix, *args, relation="behind")
            self.assertEqual((run.code, run.events, snapshot(prefix)), (0, 0, before))
            self.assertIn("plus récente que main", run.out)


class WriteTests(Scene):
    def test_partial_writes_are_completed(self):
        real = os.write
        data = bytes(range(256)) * 4
        with mock.patch("logpeek.layout.os.write", lambda fd, left: real(fd, left[:100])):
            layout.write_file(self.tmp, "a/b", data)
        self.assertEqual(read_tree(self.tmp, ["a/b"]), {"a/b": data})


class LockFileTests(Scene):
    def test_lock_replaced_by_a_link(self):
        for target in ("precieux", "absent"):
            with self.subTest(target):
                prefix = flat_install(tempfile.mkdtemp(dir=self.tmp))
                write_tree(self.tmp, {"precieux": b"a moi\n"})
                os.symlink(os.path.join(self.tmp, target), os.path.join(prefix, "share", "logpeek", ".lock"))
                for call in ("update", "uninstall"):
                    run = drive(prefix, call=call)
                    self.assertEqual((run.code, version_of(prefix)), (1, SAYS_V1))
                    self.assertIn("est un lien", run.err)
                self.assertEqual(read_tree(self.tmp, ["precieux"]), {"precieux": b"a moi\n"})
                self.assertFalse(os.path.exists(os.path.join(self.tmp, "absent")))

    def test_file_system_without_locks(self):
        for code in (errno.ENOLCK, errno.EOPNOTSUPP, errno.ENOSYS):
            prefix = flat_install(tempfile.mkdtemp(dir=self.tmp))
            with mock.patch("fcntl.flock", side_effect=OSError(code, os.strerror(code))):
                with self.assertRaisesRegex(layout.UpdateError, "ne gère pas les verrous.*LOGPEEK_NO_LOCK=1"):
                    put(prefix, V2)
                self.assertEqual(version_of(prefix), SAYS_V1)
                with mock.patch.dict(os.environ, {"LOGPEEK_NO_LOCK": "1"}):
                    put(prefix, V2)
            self.assertEqual(version_of(prefix), SAYS_V2)


class InstallScriptPathTests(Scene):
    def test_path_advice_only_when_needed(self):
        source, prefix = os.path.join(self.tmp, "source"), os.path.join(self.tmp, "p")
        write_tree(source, V1)
        for path, wanted in ((os.environ["PATH"], True), (f"{prefix}/bin:{os.environ['PATH']}", False), (f"{prefix}/binaire:{os.environ['PATH']}", True)):
            with mock.patch.dict(os.environ, {"PATH": path}), mock.patch.object(layout, "say") as said:
                self.assertEqual(layout.install(source, prefix), 0)
            self.assertEqual(any("n'est pas dans ton PATH" in call.args[0] for call in said.call_args_list), wanted, path[-40:])

    def test_relative_path_with_cdpath(self):
        good, wrong = os.path.join(self.tmp, "ici"), os.path.join(self.tmp, "ailleurs")
        files = read_tree(tool(), ["logpeek/layout.py", "logpeek/thresholds.py", "install.sh"])
        write_tree(good, {f"depot/{rel}": data for rel, data in (V1 | files).items()})
        write_tree(wrong, {f"depot/{rel}": data for rel, data in (mini("6.6.6", "autre") | files).items()})
        prefix = os.path.join(self.tmp, "p")
        proc = subprocess.run(["sh", "depot/install.sh"], cwd=good, capture_output=True, text=True, timeout=90,
                              env=os.environ | {"CDPATH": wrong, "LOGPEEK_PREFIX": prefix, "HOME": self.tmp})
        self.assertEqual((proc.returncode, version_of(prefix)), (0, SAYS_V1), proc.stderr)


if __name__ == "__main__":
    unittest.main()
