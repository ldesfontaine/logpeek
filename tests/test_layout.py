"""Versions côte à côte : bascule atomique, signaux réels à chaque étape, mises à jour simultanées, nettoyage."""

import concurrent.futures
import glob
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from logpeek import layout
from tests.update_lab import (NEW, OLD, SAYS_V1, SAYS_V2, USER_FILES, V1, V2, Driver, archive, drive, flat_install,
                              leftovers, mini, read_tree, snapshot, tool, version_of, wait_until, write_tree)

V3 = mini("1.0.2", "trois")
SAYS_V3 = "logpeek 1.0.2 (trois)"


def put(prefix: str, files: dict, revision: "str | None" = None) -> str:
    """Pose une version avec le code partagé par install.sh et ``logpeek update`` ; rend son nom."""
    place = layout.Place(prefix)
    with place.lock():
        stage = place.stage()
        write_tree(stage, files)
        place.activate(stage, revision, layout.Guard(60))
        place.sweep()
    return place.current_name()


def versions(prefix: str) -> list:
    return layout.listdir(os.path.join(prefix, "share", "logpeek", "versions"))


class Scene(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)

    def assert_user_files(self, prefix):
        for rel in USER_FILES:
            self.assertTrue(os.path.isfile(os.path.join(prefix, rel)), rel)


class SignalTests(Scene):
    """SIGINT et SIGKILL juste avant chaque opération disque, chaque verrou et chaque processus d'essai."""

    def sweep(self, start, call="update"):
        base = os.path.join(self.tmp, "modele")
        prefix = flat_install(base)
        if start == "versions":
            put(prefix, V1, OLD)
        if call != "update":
            call = os.path.join(self.tmp, "source")
            write_tree(call, V2)
        total = drive(self.clone(base, "compte"), call=call).events
        self.assertGreater(total, 30)
        jobs = [(at, sig) for at in range(1, total + 1) for sig in ("SIGINT", "SIGKILL")]
        seen = self.parallel(lambda job: self.one(base, call, *job), jobs)
        # Les deux issues doivent avoir été vues, sinon le balayage ne couvre pas la bascule.
        self.assertEqual({(sig, version) for sig, version in seen},
                         {(sig, v) for sig in ("SIGINT", "SIGKILL") for v in (SAYS_V1, SAYS_V2)})

    @staticmethod
    def parallel(function, jobs):
        with concurrent.futures.ThreadPoolExecutor(min(8, os.cpu_count() or 2)) as pool:
            return list(pool.map(function, jobs))

    def clone(self, base, name):
        prefix = os.path.join(self.tmp, name, "local")
        shutil.copytree(os.path.join(base, "local"), prefix, symlinks=True)
        link = os.path.join(prefix, "bin", "logpeek")
        target = os.readlink(link).replace(os.path.join(base, "local"), prefix)
        os.unlink(link)
        os.symlink(target, link)
        return prefix

    def one(self, base, call, at, sig):
        prefix = self.clone(base, f"{sig}-{at}")
        run = drive(prefix, at=at, sig=sig, call=call)
        where = f"{sig} avant l'opération {at} ({run.at})"
        version = version_of(prefix)
        self.assertIn(version, (SAYS_V1, SAYS_V2), where)
        self.assert_user_files(prefix)
        if sig == "SIGINT":
            self.assertEqual(run.code, 130, where + run.err)
            self.assertNotIn("Traceback", run.err, where)
            self.assertEqual(leftovers(prefix), [], where)
            self.assertIn("en place : logpeek " + version.split()[1], run.err, where)
            self.assertEqual("la bascule était faite" in run.err, version == SAYS_V2, where)
        else:
            self.assertEqual(run.code, -signal.SIGKILL, where)
            again = drive(prefix, call=call)  # verrou libéré, restes nettoyés, mise à jour possible
            self.assertEqual((again.code, again.err, version_of(prefix)), (0, "", SAYS_V2), where)
            self.assertEqual(leftovers(prefix), [], where)
        self.assert_user_files(prefix)
        shutil.rmtree(os.path.dirname(prefix))
        return sig, version

    def test_first_migration_from_flat_layout(self):
        self.sweep("flat")

    def test_between_two_versions(self):
        self.sweep("versions")

    def test_install_script_path(self):
        self.sweep("flat", call="install")

    def test_first_installation_ever(self):
        source = os.path.join(self.tmp, "source")
        write_tree(source, V2)
        total = drive(os.path.join(self.tmp, "compte", "local"), call=source).events
        seen = set()

        def one(job):
            at, sig = job
            prefix = os.path.join(self.tmp, f"{sig}-{at}", "local")
            run = drive(prefix, at=at, sig=sig, call=source)
            installed = os.path.lexists(os.path.join(prefix, "bin", "logpeek"))
            seen.add((sig, installed))
            self.assertIsNotNone(run.at)
            if installed:
                self.assertEqual(version_of(prefix), SAYS_V2, run.at)
            if sig == "SIGINT":
                self.assertEqual((run.code, len(versions(prefix))), (130, int(installed)), run.at)
            self.assertEqual(drive(prefix, call=source).code, 0, run.at)
            self.assertEqual((version_of(prefix), leftovers(prefix)), (SAYS_V2, []), run.at)
            self.assertEqual(len(versions(prefix)), 1 + installed, run.at)

        self.parallel(one, [(at, sig) for at in range(1, total + 1) for sig in ("SIGINT", "SIGKILL")])
        self.assertEqual(len(seen), 4)  # avant et après la bascule, pour chaque signal

    def test_uninstall_killed_then_resumed(self):
        self.uninstall_sweep("versions", SAYS_V2)

    def test_uninstall_of_flat_layout_killed_then_resumed(self):
        self.uninstall_sweep("flat", SAYS_V1)

    def uninstall_sweep(self, start, says):
        base = os.path.join(self.tmp, "modele")
        prefix = flat_install(base)
        if start == "versions":
            put(prefix, V2, NEW)
        total = drive(self.clone(base, "compte"), call="uninstall").events

        def one(at):
            prefix = self.clone(base, f"kill-{at}")
            run = drive(prefix, at=at, sig="SIGKILL", call="uninstall")
            if os.path.lexists(os.path.join(prefix, "bin", "logpeek")):
                self.assertEqual(version_of(prefix), says, run.at)  # entière, ou absente : jamais à moitié
            self.assertEqual(drive(prefix, call="uninstall").code, 0, run.at)
            self.assertEqual(sorted(snapshot(prefix)), sorted(USER_FILES), run.at)

        self.parallel(one, range(1, total + 1))


class TrialRunTests(Scene):
    """La nouvelle version démarre pour de bon avant la bascule, dans un processus isolé et borné."""

    def test_signal_while_new_version_is_starting(self):
        marker = os.path.join(self.tmp, "demarre")
        slow = V2 | {"logpeek/verdict.py": f"import time\nopen({marker!r}, 'w').close()\ntime.sleep(60)\n".encode()}
        for sig, code in (("SIGINT", 130), ("SIGKILL", -9)):
            with self.subTest(sig):
                prefix = flat_install(os.path.join(self.tmp, sig))
                run = Driver(prefix, data=archive(slow))
                wait_until(lambda: os.path.exists(marker))
                run.proc.send_signal(getattr(signal, sig))
                run.finish()
                os.unlink(marker)
                self.assertEqual((run.code, version_of(prefix)), (code, SAYS_V1))
                self.assertNotIn("Traceback", run.err)
                self.assertEqual(drive(prefix, data=archive(V2)).code, 0)
                self.assertEqual((version_of(prefix), leftovers(prefix)), (SAYS_V2, []))

    def test_new_version_that_never_answers(self):
        root = os.path.join(self.tmp, "v")
        for label, code, words in (("bloquée", b"while True: pass\n", "ne répond pas"),
                                   ("bavarde", b"while True: print('x' * 999)\n", "écrit sans fin"),
                                   ("sort trop tôt", b"import os\nos._exit(0)\n", "ne démarre pas"),
                                   ("autre version", b"print('logpeek 9.9')\nraise SystemExit\n", "ne démarre pas")):
            with self.subTest(label), mock.patch.object(layout, "CHECK_SECONDS", 1):
                shutil.rmtree(root, ignore_errors=True)
                write_tree(root, V2 | {"logpeek/verdict.py": code})
                start = time.monotonic()
                with self.assertRaisesRegex(layout.UpdateError, words):
                    layout.verify(root, layout.Guard(30))
                self.assertLess(time.monotonic() - start, 5)

    def test_every_module_is_imported(self):
        for rel in ("logpeek/extra.py", "logpeek/sous/__init__.py", "logpeek/__main__.py"):
            with self.subTest(rel):
                root = tempfile.mkdtemp(dir=self.tmp)
                write_tree(root, V2 | {rel: b"import absent_partout\n"})
                with self.assertRaisesRegex(layout.UpdateError, "absent_partout"):
                    layout.verify(root, layout.Guard(30))

    def test_trial_ignores_caller_environment(self):
        root, trap = os.path.join(self.tmp, "v"), os.path.join(self.tmp, "piege")
        write_tree(root, V2 | {"logpeek/verdict.py": b"import json\nMARKER = 'deux'\n"})
        write_tree(trap, {"json.py": b"raise SystemExit('piege')\n", "logpeek/__init__.py": b"raise SystemExit(3)\n"})
        with mock.patch.dict(os.environ, {"PYTHONPATH": trap, "PYTHONSTARTUP": trap, "PYTHONHOME": ""}):
            self.assertEqual(layout.verify(root, layout.Guard(30)), "1.0.1")
        self.assertEqual(glob.glob(os.path.join(root, "**", "__pycache__"), recursive=True), [])

    def test_trial_dies_with_its_own_alarm(self):
        """logpeek tué par SIGKILL ne peut plus arrêter l'essai : le délai est aussi dans l'enfant."""
        write_tree(self.tmp, {"lent": b"#!/bin/sh\nexec sleep 30\n"})
        script = os.path.join(self.tmp, "lent")
        os.chmod(script, 0o755)
        proc = subprocess.run([sys.executable, "-I", "-c", layout._LAUNCH, "1", script], timeout=10)
        self.assertEqual(proc.returncode, -signal.SIGALRM)

    def test_global_deadline_during_trial(self):
        prefix = flat_install(self.tmp)
        start = time.monotonic()
        run = drive(prefix, data=archive(V2 | {"logpeek/verdict.py": b"import time\ntime.sleep(60)\n"}), total=1.5)
        self.assertLess(time.monotonic() - start, 6)
        self.assertEqual((run.code, version_of(prefix), leftovers(prefix)), (1, SAYS_V1, []))
        self.assertIn("délai global dépassé", run.err)


class ConcurrencyTests(Scene):
    def test_lock_is_exclusive_and_freed_by_the_kernel(self):
        prefix = flat_install(self.tmp)
        first = Driver(prefix, at=20, sig="PAUSE")
        self.addCleanup(first.proc.kill)
        first.wait_pause()
        for call in ("update", os.path.join(tool()), "uninstall"):
            second = drive(prefix, call=call)
            self.assertEqual(second.code, 1, call)
            self.assertIn("est en cours", second.err)
        self.assertEqual(version_of(prefix), SAYS_V1)
        first.proc.kill()
        first.finish()
        self.assertEqual(drive(prefix).code, 0)
        self.assertEqual((version_of(prefix), leftovers(prefix)), (SAYS_V2, []))

    def test_lock_file_removed_by_uninstall_is_not_trusted(self):
        place = layout.Place(flat_install(self.tmp))
        real, done = os.open, []

        def open_then_removed(path, *args, **kwargs):
            fd = real(path, *args, **kwargs)
            if path == layout.LOCK and not done:
                done.append(os.unlink(os.path.join(place.share, path)))
            return fd

        with mock.patch("logpeek.layout.os.open", open_then_removed), place.lock():
            self.assertTrue(done)
            with self.assertRaisesRegex(layout.UpdateError, "est en cours"), layout.Place(place.prefix).lock():
                pass

    def test_real_simultaneous_updates_never_break_logpeek(self):
        """Mises à jour et réinstallations en rafale pendant que ``logpeek`` est relancé en continu."""
        prefix = flat_install(self.tmp)
        source = os.path.join(self.tmp, "source")
        write_tree(source, V3)
        stop, answers = threading.Event(), []

        def watch():
            while not stop.is_set():
                answers.append(version_of(prefix))

        watchers = [threading.Thread(target=watch) for _ in range(3)]
        for thread in watchers:
            thread.start()
        runs = []
        try:
            for _round in range(6):
                burst = [Driver(prefix, "--force") for _ in range(3)] + [Driver(prefix, call=source)]
                runs += [run.finish() for run in burst]
        finally:
            stop.set()
            for thread in watchers:
                thread.join()
        self.assertLessEqual({run.code for run in runs}, {0, 1})
        for run in runs:
            if run.code:
                self.assertIn("est en cours", run.err)
        self.assertGreaterEqual(sum(run.code == 0 for run in runs), 6)
        self.assertGreater(len(answers), 20)
        self.assertLessEqual(set(answers), {SAYS_V1, SAYS_V2, SAYS_V3})
        self.assertEqual(leftovers(prefix), [])
        self.assert_user_files(prefix)

    def test_program_started_before_the_switch_keeps_its_files(self):
        """Le script est déjà lu, les modules pas encore : la bascule ne doit rien lui retirer."""
        prefix = flat_install(self.tmp)
        for files, before in ((V2, SAYS_V1), (V3, SAYS_V2)):
            root = os.path.dirname(os.path.dirname(os.path.realpath(os.path.join(prefix, "bin", "logpeek"))))
            proc = subprocess.Popen([sys.executable, "-B", "-c", "import sys; sys.stdin.readline(); "
                                     "sys.path.insert(0, sys.argv.pop(1)); from logpeek.cli import main; main()", root],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            self.addCleanup(proc.communicate)
            self.addCleanup(proc.kill)
            put(prefix, files)
            self.assertEqual(proc.communicate("\n", timeout=30)[0].strip(), before)


class SwitchTests(Scene):
    def test_everything_is_on_disk_before_the_switch(self):
        prefix = flat_install(self.tmp)
        log, real_fsync, real_replace = [], os.fsync, os.replace

        def fsync(fd):
            log.append(os.fstat(fd).st_ino)
            real_fsync(fd)

        def replace(src, dst, **folders):
            log.append(os.path.join(os.readlink(f"/dev/fd/{folders['dst_dir_fd']}"), dst)
                       if sys.platform == "linux" else link)
            real_replace(src, dst, **folders)

        link = os.path.join(prefix, "bin", "logpeek")
        with mock.patch("logpeek.layout.os.fsync", fsync), mock.patch("logpeek.layout.os.replace", replace):
            put(prefix, V2)
        self.assertEqual([item for item in log if isinstance(item, str)], [link])
        before = set(log[:log.index(link)])
        root = os.path.dirname(os.path.dirname(os.path.realpath(link)))
        needed = [root, os.path.dirname(root)] + [os.path.join(folder, name) for folder, dirs, files in os.walk(root)
                                                  for name in dirs + files if "__pycache__" not in folder + name]
        self.assertGreater(len(needed), 9)
        self.assertEqual([path for path in needed if os.stat(path).st_ino not in before], [])
        self.assertIn(os.stat(os.path.dirname(link)).st_ino, log[log.index(link):])

    def test_failure_before_the_switch_changes_nothing(self):
        for name in ("rename", "symlink", "replace", "fsync"):
            with self.subTest(name):
                prefix = flat_install(os.path.join(self.tmp, name))
                place = layout.Place(prefix)

                def action():
                    stage = place.stage()
                    write_tree(stage, V2)
                    with mock.patch(f"logpeek.layout.os.{name}", side_effect=OSError(28, "No space left on device")):
                        place.activate(stage, None, layout.Guard(30))

                with mock.patch("logpeek.layout.say") as said:
                    self.assertEqual(layout.supervised(place, layout.Guard(30), action), 1)
                self.assertIn("disque plein", said.call_args[0][0])
                self.assertEqual((version_of(prefix), leftovers(prefix)), (SAYS_V1, []))

    def test_permissions_do_not_depend_on_umask(self):
        previous = os.umask(0o002)
        self.addCleanup(os.umask, previous)
        for umask in (0o002, 0o077):
            os.umask(umask)
            with self.subTest(oct(umask)):
                prefix = flat_install(tempfile.mkdtemp(dir=self.tmp))
                name = put(prefix, V2)
                root = os.path.join(prefix, "share", "logpeek", "versions", name)
                modes = {os.path.relpath(p, root): os.stat(p).st_mode & 0o7777
                         for p in [root, *glob.glob(os.path.join(root, "*")), os.path.join(root, "bin", "logpeek")]}
                self.assertEqual(set(modes.values()), {0o755}, modes)

    def test_foreign_command_is_never_replaced(self):
        for kind in ("fichier", "lien", "dossier"):
            with self.subTest(kind):
                base = tempfile.mkdtemp(dir=self.tmp)
                prefix = flat_install(base)
                link = os.path.join(prefix, "bin", "logpeek")
                os.unlink(link)
                if kind == "fichier":
                    write_tree(prefix, {"bin/logpeek": b"#!/bin/sh\necho tiers\n"})
                elif kind == "lien":
                    os.symlink(os.path.join(prefix, "bin", "autre"), link)
                else:
                    os.mkdir(link)
                before = snapshot(prefix)
                for call in ("update", tool()):
                    run = drive(prefix, call=call)
                    self.assertEqual(run.code, 1)
                    self.assertIn("ne vient pas de cette installation", run.err)
                    self.assertEqual(snapshot(prefix), before)

    def test_share_as_symbolic_link(self):
        """Le lien de l'utilisateur vers un autre disque reste un lien, avec ou sans LOGPEEK_PREFIX."""
        prefix = flat_install(self.tmp, files={rel: data for rel, data in V1.items()})
        share, elsewhere = os.path.join(prefix, "share", "logpeek"), os.path.join(self.tmp, "ailleurs")
        os.rename(share, elsewhere)
        os.symlink(elsewhere, share)
        self.assertEqual(drive(prefix).code, 0)
        self.assertEqual((os.readlink(share), version_of(prefix)), (elsewhere, SAYS_V2))
        real = os.path.join(self.tmp, "vrai")
        write_tree(real, {"rien": b""})
        self.assertEqual(drive(prefix, call=tool()).code, 0)  # vrai logpeek : il doit retrouver seul son préfixe
        env = {k: v for k, v in os.environ.items() if k != "LOGPEEK_PREFIX"}
        env |= {"HOME": self.tmp, "HTTPS_PROXY": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9"}
        proc = subprocess.run([os.path.join(prefix, "bin", "logpeek"), "update"], env=env, capture_output=True, text=True,
                              timeout=30)
        self.assertIn("réseau indisponible", proc.stderr)

    def test_clone_inside_share_belongs_to_the_user(self):
        prefix = flat_install(self.tmp)
        write_tree(prefix, {"share/logpeek/.git/HEAD": b"ref: refs/heads/main\n"})
        before = snapshot(prefix)
        for call in ("update", tool(), "uninstall"):
            run = drive(prefix, call=call)
            self.assertEqual({k: v for k, v in snapshot(prefix).items() if k != "share/logpeek/versions"}, before, call)
        self.assertIn("aucune installation trouvée", run.out)

    def test_read_only_folders(self):
        if os.geteuid() == 0:
            self.skipTest("les droits ne s'appliquent pas à root")
        for rel in ("share/logpeek", "bin"):
            with self.subTest(rel):
                prefix = flat_install(tempfile.mkdtemp(dir=self.tmp))
                folder = os.path.join(prefix, rel)
                os.chmod(folder, 0o555)
                try:
                    run = drive(prefix)
                    self.assertEqual((run.code, version_of(prefix)), (1, SAYS_V1))
                    self.assertIn(f"dossier non inscriptible : {folder}", run.err)
                finally:
                    os.chmod(folder, 0o755)


class CleaningTests(Scene):
    def age(self, prefix):
        """Vieillit toutes les bascules au-delà du délai de grâce."""
        for marker in glob.glob(os.path.join(prefix, "share", "logpeek", "versions", "logpeek-*", ".previous")):
            os.utime(marker, (1, 1))

    def test_previous_version_kept_older_ones_removed(self):
        prefix = flat_install(self.tmp)
        first = put(prefix, V1)
        second = put(prefix, V2)
        self.assertTrue(os.path.exists(os.path.join(prefix, "share", "logpeek", "bin", "logpeek")), "remplacée à l'instant")
        self.age(prefix)
        third = put(prefix, V3)
        self.assertEqual(versions(prefix), sorted([second, third]))
        self.assertNotIn(first, versions(prefix))
        self.assertFalse(os.path.exists(os.path.join(prefix, "share", "logpeek", "bin")))
        self.assertEqual(os.listdir(os.path.join(prefix, "share", "logpeek", "logpeek")), ["notes.txt"])
        self.assert_user_files(prefix)
        self.assertEqual(version_of(prefix), SAYS_V3)

    def test_user_files_inside_a_version_survive(self):
        prefix = flat_install(self.tmp)
        first = put(prefix, V1)
        mine = os.path.join(prefix, "share", "logpeek", "versions", first, "logpeek", "notes.txt")
        write_tree(os.path.dirname(mine), {"notes.txt": b"a moi\n"})
        for files in (V2, V3, V1, V2):
            put(prefix, files)
            self.age(prefix)
        self.assertEqual(os.listdir(os.path.dirname(mine)), ["notes.txt"])

    def test_only_our_leftovers_are_removed(self):
        prefix = flat_install(self.tmp)
        put(prefix, V2, OLD)
        mine = {"share/logpeek/versions/.new-abcdefg/x": b"", "share/logpeek/versions/perso/x": b"",
                "share/logpeek/versions/logpeek-abcdefgh/x": b"", "bin/.logpeek-link-0123456789abcdef": b""}
        write_tree(prefix, mine)
        write_tree(prefix, {"share/logpeek/versions/.new-abcdefgh/logpeek/x.py": b""})
        os.symlink("/nonexistent", os.path.join(prefix, "bin", ".logpeek-link-" + "0" * 16))
        self.assertEqual(drive(prefix).code, 0)
        self.assertNotIn(".new-abcdefgh", versions(prefix))
        self.assertFalse(os.path.lexists(os.path.join(prefix, "bin", ".logpeek-link-" + "0" * 16)))
        for rel in mine:
            self.assertTrue(os.path.exists(os.path.join(prefix, rel)), rel)


class MessageTests(Scene):
    def test_terminal_controls_are_neutralised(self):
        text = layout.clean("a\x1b[31m\x07\r\nb\x9b\u202e\u2028\udcff é ✓ ·")
        self.assertEqual(text, "a?[31m????b????? é ✓ ·".replace("????b?????", "???" + "b" + "????"))

    def test_messages_never_stop_the_operation(self):
        prefix = flat_install(self.tmp)
        self.assertEqual(drive(prefix, env={"PYTHONIOENCODING": "ascii"}).code, 0)
        self.assertEqual(version_of(prefix), SAYS_V2)
        closed = open(os.devnull, "w")
        closed.close()
        layout.say("perdu", closed)
        broken = mock.Mock(encoding="utf-8", write=mock.Mock(side_effect=BrokenPipeError(32, "Broken pipe")))
        layout.say("perdu", broken)
        broken.write.assert_called()


class InstallScriptTests(Scene):
    """install.sh : même mécanique, ``.revision`` prouvée, aucun relais Xcode lancé sur macOS."""

    def source(self):
        """Le vrai install.sh et le vrai layout.py, autour d'un logpeek minuscule."""
        source = os.path.join(self.tmp, "source")
        write_tree(source, V1 | read_tree(tool(), ["logpeek/layout.py", "logpeek/thresholds.py", "install.sh"]))
        return source

    def run_script(self, source, **env):
        prefix = os.path.join(self.tmp, "p")
        proc = subprocess.run(["sh", os.path.join(source, "install.sh")], capture_output=True, text=True, timeout=60,
                              env={**os.environ, "LOGPEEK_PREFIX": prefix, "HOME": self.tmp, **env})
        return prefix, proc

    def revision(self, source, **env):
        prefix, proc = self.run_script(source, **env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return layout.read_revision(layout.Place(prefix).root(layout.Place(prefix).current_name()))

    def git(self, cwd, *args):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")} | {"HOME": self.tmp}
        return subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@example.com", *args], cwd=cwd,
                              env=env, check=True, capture_output=True, text=True).stdout.strip()

    @unittest.skipUnless(shutil.which("git"), "git absent")
    def test_revision_only_when_copied_content_matches(self):
        source = self.source()
        write_tree(source, {".gitignore": b"__pycache__/\n*.pyc\n"})
        self.git(source, "init", "-q")
        self.git(source, "add", "-A")
        self.git(source, "commit", "-qm", "un")
        head = self.git(source, "rev-parse", "HEAD")
        write_tree(source, {"logpeek/__pycache__/x.pyc": b"x", "hors-programme.txt": b"x"})
        self.assertEqual(self.revision(source), head)
        self.assertEqual(self.revision(source, GIT_DIR="/nonexistent", GIT_WORK_TREE="/nonexistent"), head)

        extra = os.path.join(source, "logpeek", "local.py")
        write_tree(source, {"logpeek/local.py": b"x = 1\n"})
        self.assertIsNone(self.revision(source), "fichier non suivi")
        write_tree(source, {".git/info/exclude": b"local.py\n"})
        self.assertIsNone(self.revision(source), "fichier ignoré")
        os.unlink(extra)

        util = os.path.join(source, "logpeek", "thresholds.py")
        self.git(source, "update-index", "--assume-unchanged", "logpeek/thresholds.py")
        with open(util, "a") as fh:
            fh.write("# modification cachée à git status\n")
        self.assertEqual(self.git(source, "status", "--porcelain", "--untracked-files=no"), "")
        self.assertIsNone(self.revision(source), "modification masquée")

    @unittest.skipUnless(shutil.which("git"), "git absent")
    def test_revision_of_a_parent_repository_is_ignored(self):
        source = self.source()
        self.git(self.tmp, "init", "-q")
        self.git(self.tmp, "add", "source")
        self.git(self.tmp, "commit", "-qm", "un")
        self.assertIsNone(self.revision(source))

    def test_no_xcode_window_on_macos(self):
        """Faux macOS sans outils Xcode : ni git ni python3 de /usr/bin ne doivent être lancés."""
        source, stubs = self.source(), os.path.join(self.tmp, "usr")
        called = os.path.join(self.tmp, "relais-lance")
        shim = f"#!/bin/sh\necho x >> '{called}'\nexit 1\n".encode()
        write_tree(stubs, {"git": shim, "python3": shim})
        fake = os.path.join(self.tmp, "faux")
        write_tree(fake, {"uname": b"#!/bin/sh\necho Darwin\n", "xcode-select": b"#!/bin/sh\nexit 2\n"})
        script = os.path.join(source, "install.sh")
        with open(script) as fh:
            text = fh.read()
        self.assertIn('"/usr/bin/$1"', text)
        with open(script, "w") as fh:
            fh.write(text.replace('"/usr/bin/$1"', f'"{stubs}/$1"'))
        for folder in (stubs, fake):
            for name in os.listdir(folder):
                os.chmod(os.path.join(folder, name), 0o755)
        path = os.pathsep.join([fake, stubs, os.environ["PATH"]])
        _prefix, proc = self.run_script(source, PATH=path)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("python3 introuvable", proc.stderr)
        os.symlink(sys.executable, os.path.join(fake, "python3"))  # Python installé ailleurs que par Apple
        self.assertIsNone(self.revision(source, PATH=path))
        self.assertFalse(os.path.exists(called), "un relais Xcode a été lancé")
        tools = os.path.join(self.tmp, "outils", "usr", "bin")
        write_tree(tools, {"git": b""})
        os.chmod(os.path.join(tools, "git"), 0o755)
        write_tree(fake, {"xcode-select": f"#!/bin/sh\necho '{self.tmp}/outils'\n".encode()})
        os.chmod(os.path.join(fake, "xcode-select"), 0o755)
        self.assertIsNone(self.revision(source, PATH=path))
        self.assertTrue(os.path.exists(called), "outils présents : git est utilisé")

    def test_broken_source_is_not_installed(self):
        source = self.source()
        prefix, proc = self.run_script(source)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        write_tree(source, {"logpeek/extra.py": b"def (\n"})
        _prefix, proc = self.run_script(source)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ne démarre pas", proc.stderr)
        self.assertNotIn("logpeek installé", proc.stdout)
        self.assertEqual((version_of(prefix), leftovers(prefix)), (SAYS_V1, []))


if __name__ == "__main__":
    unittest.main()
