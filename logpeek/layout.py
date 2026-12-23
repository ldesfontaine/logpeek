"""Disposition de logpeek sur le disque, partagée par install.sh, ``logpeek update`` et ``logpeek uninstall``.

    PREFIX/bin/logpeek                          lien unique, remplacé en une seule opération
    PREFIX/share/logpeek/versions/logpeek-XXXXXXXX  une version complète, jamais modifiée une fois en service
    PREFIX/share/logpeek/versions/.new-XXXXXXXX version en préparation, effacée au lancement suivant
    PREFIX/share/logpeek/{logpeek,bin}              ancienne disposition « à plat », encore reconnue

Une version n'est mise en service qu'écrite, démarrée pour de bon et synchronisée sur le disque.
La précédente reste en place : un logpeek lancé juste avant la bascule finit avec ses propres fichiers.

logpeek ne pose aucun lien dans ``share/logpeek`` : tout lien y est à l'utilisateur. Rien n'est donc effacé, renommé
ou changé de droits par un chemin : chaque dossier est ouvert niveau par niveau sans suivre de lien (``below``)
et l'opération se fait dans ce dossier ouvert, même si son nom désigne autre chose entre-temps.
"""

from __future__ import annotations

import codecs
import contextlib
import errno
import hashlib
import json
import locale
import os
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
import threading
import time

TOTAL_SECONDS = 180.0  # de bout en bout : réseau, extraction et vérification ; large pour une machine lente
CHECK_SECONDS = 90     # chaque processus d'essai de la nouvelle version
GRACE_SECONDS = 600   # une version remplacée depuis moins longtemps n'est pas effacée
MAX_CHILD_OUTPUT = 64 * 1024

REVISION, PREVIOUS, FILES, LOCK = "logpeek/.revision", ".previous", ".files", ".lock"
FLAT = "."  # nom de l'ancienne disposition dans PREVIOUS
# Tout ce que l'install.sh « à plat » a pu copier, d'après l'historique de main. Liste close.
_FLAT_FILES = (
    "bin/logpeek", "logpeek/.revision",
    *(f"logpeek/{name}.py" for name in (
        "__init__ __main__ actions analyzer check classify cli complete demo facets latency parser probes render_cli "
        "render_html server sources thresholds uninstall verdict watch whois").split()),
    *(f"logpeek/formats/{name}.py" for name in (
        "__init__ base combined json_log reasons secours vhost_combined vhost_node").split()),
    "logpeek/data/ua-taxonomy.json", "logpeek/fonts/OFL.txt",
    *(f"logpeek/fonts/{name}-normal.woff2" for name in (
        "bricolage-grotesque-latin-wght", "dm-sans-latin-wght", "jetbrains-mono-latin-400", "jetbrains-mono-latin-600")),
)
TRIAL = ".essai"  # dossier de travail de « logpeek update --self-test », dans la version essayée

VERSION_DIR = re.compile(r"logpeek-[A-Za-z0-9_]{8}")
STAGE_DIR = re.compile(r"\.new-[A-Za-z0-9_]{8}")
_BYTECODE = re.compile(r"\w+\.[\w-]+(?:\.opt-\w+)?\.pyc(?:\.\d+)?")
_LINK_TMP = re.compile(r"\.logpeek-link-[0-9a-f]{16}")
_OUR_SCRIPT = re.compile(r"(?:versions/(logpeek-[A-Za-z0-9_]{8})/)?bin/logpeek")
SHA = re.compile(r"[0-9a-f]{40}")
_VERSION = re.compile(r"""^__version__\s*=\s*["']([^"'\n]+)["']""", re.M)

_ERRNO = {
    errno.ENOSPC: "disque plein", errno.EDQUOT: "quota disque atteint",
    errno.EROFS: "système de fichiers en lecture seule",
    errno.EACCES: "non inscriptible", errno.EPERM: "non inscriptible",
}


class UpdateError(RuntimeError):
    """Échec contrôlé : une phrase pour l'utilisateur, jamais de trace."""


class Interrupted(KeyboardInterrupt):
    """Ctrl-C, SIGTERM ou SIGHUP reçu pendant une opération."""


# --- messages ---------------------------------------------------------------------------------

def clean(text: object) -> str:
    """Neutralise tout ce qui peut piloter un terminal (échappements, sens d'écriture, sauts de ligne)."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def explain(exc: BaseException) -> str:
    if isinstance(exc, OSError) and exc.errno in _ERRNO:
        return _ERRNO[exc.errno] + (f" : {exc.filename}" if exc.filename else "")
    return clean(str(exc) or type(exc).__name__)[:240]


# Locale sans Unicode (ISO-8859-1, -15) : un équivalent lisible plutôt qu'un plantage ou un « ? ».
_PLAIN = {"●": "*", "◆": "i", "▲": "!", "✕": "x", "○": "o", "✓": "OK", "→": "->", "↔": "<->", "─": "-", "╌": "-",
          "│": "|", "…": "...", "’": "'", "—": "-", "–": "-", "≠": "!=", "≥": ">=", "≤": "<=", "“": '"', "”": '"',
          "œ": "oe", "×": "x", "·": "-", "▁": "_", "▂": "_", "▃": ".", "▄": ":", "▅": "#", "▆": "#", "▇": "#", "█": "#", "≈": "~", "Œ": "OE", "€": "EUR", "⏱": ">", "←": "<-", "↺": "@", "\ufffd": "?"}


def _plain(exc: UnicodeError):
    if not isinstance(exc, UnicodeEncodeError):
        raise exc
    return "".join(_PLAIN.get(c, "?") for c in exc.object[exc.start:exc.end]), exc.end


PLAIN = "logpeek-plain"
codecs.register_error(PLAIN, _plain)


def _json_escape(exc: UnicodeError):
    if not isinstance(exc, UnicodeEncodeError):
        raise exc
    return json.dumps(exc.object[exc.start:exc.end])[1:-1], exc.end


codecs.register_error("logpeek-json", _json_escape)


def lossless_json(stream) -> None:
    """Un caractère que la sortie ne sait pas écrire devient ``\\uXXXX`` : même JSON pour qui le relit, rien n'est remplacé."""
    if hasattr(stream, "reconfigure"):
        unicode_output = (stream.encoding or "").lower().startswith("utf")
        stream.reconfigure(encoding=stream.encoding if unicode_output else "ascii", errors="logpeek-json")


def say(text: str, stream=None) -> None:
    """Un message perdu (tube fermé, encodage limité) ne doit jamais interrompre l'opération."""
    out = stream or sys.stdout
    line = clean(text)
    try:
        encoding = getattr(out, "encoding", None) or "utf-8"
        print(line.encode(encoding, PLAIN).decode(encoding), file=out, flush=True)
    except (OSError, ValueError):
        pass


# --- signaux et délai global ------------------------------------------------------------------

class Guard:
    """Délai global et premier signal reçu ; les suivants n'interrompent pas le nettoyage."""

    def __init__(self, seconds: float | None = None):
        self.seconds = TOTAL_SECONDS if seconds is None else seconds
        self.end = time.monotonic() + self.seconds
        self.signum: int | None = None
        self._saved: dict = {}

    def __enter__(self) -> "Guard":
        if threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                if signal.getsignal(signum) != signal.SIG_IGN:  # nohup, tâche de fond : à respecter
                    self._saved[signum] = signal.signal(signum, self._on_signal)
        return self

    def __exit__(self, *_exc) -> None:
        for signum, handler in self._saved.items():
            signal.signal(signum, handler)

    def _on_signal(self, signum, _frame) -> None:
        if self.signum is None:
            self.signum = signum
            raise Interrupted

    def remaining(self) -> float:
        return self.end - time.monotonic()

    def check_signal(self) -> None:
        if self.signum is not None:  # exception avalée par du code tiers : on la relève ici
            raise Interrupted

    def check(self) -> None:
        self.check_signal()
        if self.remaining() <= 0:
            raise UpdateError(f"délai global dépassé ({self.seconds:.0f} s)")

    def call(self, fn):
        """Exécute ``fn`` sans jamais dépasser le délai, même bloquée dans le DNS ou un en-tête sans fin."""
        box: dict = {}

        def work() -> None:
            try:
                box["value"] = fn()
            except BaseException as exc:  # relevée dans le fil principal
                box["error"] = exc

        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        while thread.is_alive():
            self.check()
            thread.join(min(0.2, max(0.01, self.remaining())))
        if "error" in box:
            raise box["error"]
        return box["value"]


# --- fichiers ---------------------------------------------------------------------------------

def _read(path: str, limit: int = 1 << 20) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return None


def _exists(name: str, dir_fd: int) -> bool:
    try:
        os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return False
    return True


def listdir(path: str) -> list[str]:
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


@contextlib.contextmanager
def below(top: int | str, rel: str = "", *, create: bool = False):
    """Descripteur du dossier ``rel`` sous ``top``, ouvert niveau par niveau ; échoue au premier lien."""
    fd = os.dup(top) if isinstance(top, int) else os.open(top, _DIR)
    try:
        for part in rel.split("/") if rel else ():
            if part in ("", ".", ".."):
                raise OSError(errno.EINVAL, "chemin refusé", rel)
            if create:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, 0o755, dir_fd=fd)
            fd, done = os.open(part, _DIR, dir_fd=fd), fd  # dans cet ordre : un signal ne ferme jamais deux fois
            os.close(done)
        yield fd
    finally:
        os.close(fd)


def write_file(top: int | str, rel: str, data: bytes) -> None:
    folder, _slash, name = rel.rpartition("/")
    with below(top, folder, create=True) as parent:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=parent)
        try:
            left = memoryview(data)
            while left:
                left = left[os.write(fd, left):]
            os.fchmod(fd, 0o755 if rel == "bin/logpeek" else 0o644)
        finally:
            os.close(fd)


def _fsync(fd: int) -> None:
    import fcntl
    if hasattr(fcntl, "F_FULLFSYNC"):  # macOS : fsync seul s'arrête au cache du disque
        with contextlib.suppress(OSError):
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
    try:
        os.fsync(fd)
    except OSError as exc:
        # Certains systèmes de fichiers refusent fsync sur un dossier : rien de mieux à y faire.
        if not (stat.S_ISDIR(os.fstat(fd).st_mode) and exc.errno in (errno.EINVAL, errno.ENOTSUP)):
            raise


def _seal(parent: int, name: str) -> None:
    """Droits indépendants de l'umask, puis écriture effective sur le disque. ``fwalk`` ne suit aucun lien."""
    for _folder, _dirs, files, folder in os.fwalk(name, topdown=False, dir_fd=parent):
        for file in files:
            fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder)
            try:
                _fsync(fd)
            finally:
                os.close(fd)
        os.fchmod(folder, 0o755)
        _fsync(folder)


def wipe(parent: int, name: str) -> None:
    """Efface ``name`` et son contenu ; un lien est retiré, jamais suivi. Un échec laisse le reste en place."""
    with contextlib.suppress(OSError):
        try:
            fd = os.open(name, _DIR, dir_fd=parent)
        except OSError:
            os.unlink(name, dir_fd=parent)
            return
        try:
            for child in os.listdir(fd):
                wipe(fd, child)
        finally:
            os.close(fd)
        os.rmdir(name, dir_fd=parent)


def _remove_file(top: int, rel: str) -> bool:
    """Efface un fichier ordinaire ; faux s'il est bien là mais ne peut pas être effacé."""
    folder, _slash, name = rel.rpartition("/")
    try:
        with below(top, folder) as parent:
            if stat.S_ISREG(os.lstat(name, dir_fd=parent).st_mode):
                os.unlink(name, dir_fd=parent)
    except OSError as exc:
        return exc.errno not in _ERRNO
    return True


def _remove_empty(top: int, rel: str) -> None:
    folder, _slash, name = rel.rpartition("/")
    with contextlib.suppress(OSError), below(top, folder) as parent:
        os.rmdir(name, dir_fd=parent)


def remove_files(top: int, files: list[str]) -> bool:
    """Efface ces fichiers, leur bytecode et les dossiers devenus vides ; le reste est à l'utilisateur.
    Rend faux si l'un d'eux n'a pas pu l'être.

    Le chemin est rouvert pour chaque fichier : un dossier déplacé ou remplacé entre-temps n'est plus touché.
    """
    folders: set[str] = set()
    modules: dict[str, set[str]] = {}
    done = True
    for rel in files:
        done &= _remove_file(top, rel)
        folder, _slash, name = rel.rpartition("/")
        if name.endswith(".py"):
            modules.setdefault(f"{folder}/__pycache__".lstrip("/"), set()).add(name[:-3])
        while folder:
            folders.add(folder)
            folder = folder.rpartition("/")[0]
    for cache, names in modules.items():
        with contextlib.suppress(OSError):
            with below(top, cache) as fd:
                found = os.listdir(fd)
            for name in found:
                if _BYTECODE.fullmatch(name) and name.split(".")[0] in names:
                    _remove_file(top, f"{cache}/{name}")
            folders.add(cache)
    for folder in sorted(folders, key=len, reverse=True):
        _remove_empty(top, folder)
    return done


def tree_files(root: str) -> list[str]:
    return sorted(os.path.relpath(os.path.join(folder, name), root)
                  for folder, _dirs, files in os.walk(root) for name in files)


def read_version(root: str) -> str | None:
    match = _VERSION.search(_read(os.path.join(root, "logpeek", "__init__.py"), 8192) or "")
    return match.group(1) if match else None


def read_revision(root: str) -> str | None:
    value = (_read(os.path.join(root, REVISION), 128) or "").strip()
    return value if SHA.fullmatch(value) else None


# --- version en cours d'exécution -------------------------------------------------------------

_HELD: list[int] = []


def hold() -> None:
    """Un logpeek ouvert signale sa version : les mises à jour suivantes ne l'effacent pas sous ses pieds.

    Verrou partagé sur son inventaire, rendu par le noyau à la fin du processus. Sans effet depuis un clone,
    une ancienne installation ou un système de fichiers sans verrous.
    """
    try:
        import fcntl
        fd = os.open(os.path.join(own_root(), FILES), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except (ImportError, OSError):
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return
    _HELD.append(fd)


def _in_use(versions: int, name: str) -> bool:
    import fcntl
    try:
        with below(versions, name) as folder:
            fd = os.open(FILES, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except OSError:
        return False
    finally:
        os.close(fd)
    return False


# --- démarrage d'essai ------------------------------------------------------------------------

# Le délai est aussi posé dans l'enfant (alarm survit à exec) : logpeek tué, l'essai ne reste pas orphelin.
_LAUNCH = "import os, signal, sys; signal.alarm(int(sys.argv[1])); os.execv(sys.argv[2], sys.argv[2:])"
_IMPORT_ALL = """
import importlib, os, runpy, signal, sys
signal.alarm(int(sys.argv[1]))
root, token, names = sys.argv[2], sys.argv[3], sys.argv[4:]
sys.path.insert(0, root)
for name in names:
    origin = importlib.import_module(name).__file__
    if not os.path.realpath(origin).startswith(os.path.realpath(root) + os.sep):
        sys.exit(name + " : module importé hors de la nouvelle version")
sys.argv = ["logpeek", "--version"]
try:
    runpy.run_module("logpeek", run_name="__main__")
except SystemExit as end:
    if end.code:
        raise
print(token)
"""


def _run_child(cmd: list[str], guard: Guard) -> tuple[int, str]:
    """Processus isolé : sans terminal, sans variables PYTHON*, sortie bornée."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            cwd="/", env=env, start_new_session=True)
    out = bytearray()
    try:
        while True:
            guard.check()
            if select.select([proc.stdout], [], [], 0.2)[0]:
                chunk = os.read(proc.stdout.fileno(), 65536)
                out += chunk
                if len(out) > MAX_CHILD_OUTPUT:
                    raise UpdateError("la nouvelle version écrit sans fin")
                if chunk:
                    continue
                while proc.poll() is None:
                    guard.check()
                    time.sleep(0.01)
            if proc.poll() is not None:
                # Il a pu répondre et finir entre l'attente vide et ce contrôle : sa réponse est encore dans le tube.
                while len(out) <= MAX_CHILD_OUTPUT and select.select([proc.stdout], [], [], 0)[0]:
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    out += chunk
                return proc.returncode, out.decode(locale.getpreferredencoding(False), "replace")
    finally:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.stdout.close()
        proc.wait()


def verify(root: str, guard: Guard) -> str:
    """Démarre réellement la version contenue dans ``root`` : version, tous ses modules, puis son propre essai.

    ``logpeek update --self-test`` est jugé par la nouvelle version elle-même : elle seule sait ce dont elle a besoin
    pour afficher sa page et se remettre à jour. Une version sans cette commande est refusée.
    """
    version = read_version(root)
    if version is None or not os.path.isfile(os.path.join(root, "bin", "logpeek")):
        raise UpdateError("version incomplète : bin/logpeek ou numéro de version absent")
    script = os.path.join(root, "bin", "logpeek")
    names = []
    for rel in tree_files(root):
        parts = rel[:-3].split(os.sep)
        if rel.endswith(".py") and all(p.isidentifier() for p in parts) and parts[-1] != "__main__":
            names.append(".".join(parts[:-1] if parts[-1] == "__init__" else parts))
    token = secrets.token_hex(16)
    limit = str(CHECK_SECONDS)
    launch = [sys.executable, "-I", "-c", _LAUNCH, limit, script]
    try:
        for cmd, expected, problem in (
            ([*launch, "--version"], f"logpeek {version}", "ne démarre pas"),
            ([sys.executable, "-I", "-B", "-c", _IMPORT_ALL, limit, root, token, *names], token, "ne démarre pas"),
            ([*launch, "update", "--self-test", os.path.join(root, TRIAL)], self_test_passed(version),
             "ne saurait pas afficher sa page ou se mettre à jour"),
        ):
            code, out = _run_child(cmd, guard)
            if code == -signal.SIGALRM:
                raise UpdateError(f"la nouvelle version ne répond pas (essai de {limit} s)")
            lines = [line.strip() for line in out.splitlines() if line.strip()]
            if code == 64 and any("--self-test" in line and ("option inconnue" in line or "unrecognized arguments" in line)
                                  for line in lines):
                raise UpdateError("la nouvelle version ne saurait pas se mettre à jour : elle n'a pas la commande logpeek update. "
                                  "Pour l'installer quand même : logpeek uninstall, puis son install.sh")
            if code != 0 or not any(line == expected or line.startswith(expected + " ") for line in lines):
                detail = clean(lines[-1])[:200] if lines else f"code {code}"
                raise UpdateError(f"la nouvelle version {problem} ({detail})")
    finally:
        with below(root) as fd:
            wipe(fd, TRIAL)
    return version


def self_test_passed(version: str) -> str:
    """Réponse attendue de ``logpeek update --self-test``. Contrat entre versions : ne pas la changer.

    En ASCII : elle est écrite et relue par deux processus qui peuvent ne pas avoir le même encodage.
    """
    return f"self-test ok: logpeek {version}"


# --- installation -----------------------------------------------------------------------------

class Place:
    """Une installation de logpeek sous ``prefix``."""

    def __init__(self, prefix: str):
        self.prefix = os.path.abspath(prefix)
        self.share = os.path.join(self.prefix, "share", "logpeek")
        self.versions = os.path.join(self.share, "versions")
        self.bin_dir = os.path.join(self.prefix, "bin")
        self.link = os.path.join(self.bin_dir, "logpeek")
        # share/logpeek et bin, ouverts tant que le verrou est tenu : les remplacer entre-temps ne dévie rien.
        self.fd = self.bin_fd = -1

    def flat_files(self) -> list[str]:
        """Fichiers de l'ancien install.sh encore là, hors de tout lien, même s'il n'en reste qu'une partie.

        Si ``share/logpeek`` est lui-même un lien, rien ne dit que ces fichiers ne sont pas des sources à l'utilisateur.
        """
        if self.is_clone() or os.path.islink(self.share):
            return []
        return [rel for rel in _FLAT_FILES if self._is_plain_file(rel)]

    def _is_plain_file(self, rel: str) -> bool:
        path = os.path.join(self.share, rel)
        folder = os.path.dirname(path)
        return (os.path.isfile(path) and not os.path.islink(path)
                and os.path.realpath(folder) == os.path.join(os.path.realpath(self.share), os.path.dirname(rel)))

    def link_name(self, bin_fd: int | None = None) -> str | None:
        """Version désignée par ``bin/logpeek``, ou ``None`` si ce lien n'est pas à logpeek."""
        try:
            link = os.readlink(self.link) if bin_fd is None else os.readlink("logpeek", dir_fd=bin_fd)
        except OSError:  # absent, ou pas un lien
            return None
        target = os.path.join(self.bin_dir, link)
        direct = os.path.join(os.path.realpath(os.path.dirname(target)), os.path.basename(target))
        real = os.path.realpath(self.share)
        # Le texte du lien suffit : logpeek écrit ce chemin-là, même si un dossier y est devenu un lien depuis.
        for path, share in ((os.path.realpath(target), real), (direct, real), (os.path.normpath(target), self.share)):
            match = _OUR_SCRIPT.fullmatch(os.path.relpath(path, share))
            if match and (match.group(1) or not self.is_clone()):
                return match.group(1) or FLAT
        return None

    def has_flat(self) -> bool:
        return not self.is_clone() and all(os.path.isfile(os.path.join(self.share, *rel.split("/")))
                                           for rel in ("bin/logpeek", "logpeek/__init__.py"))

    def is_clone(self) -> bool:
        """Un clone git placé dans ``share/logpeek`` appartient à l'utilisateur, pas à install.sh."""
        return os.path.lexists(os.path.join(self.share, ".git"))

    def current_name(self) -> str | None:
        """Version en service ; refuse un ``bin/logpeek`` qui n'appartient pas à logpeek."""
        name = self.link_name()
        if name is None:
            if os.path.lexists(self.link):
                raise UpdateError(f"{self.link} ne vient pas de cette installation de logpeek : "
                                  "déplace-le ou supprime-le d'abord")
            return FLAT if self.has_flat() else None
        return name if os.path.isfile(os.path.join(self.root(name), "bin", "logpeek")) else None

    def root(self, name: str) -> str:
        return self.share if name == FLAT else os.path.join(self.versions, name)

    def describe(self) -> str:
        try:
            name = self.current_name()
        except UpdateError:
            name = None
        if name is None:
            return "aucune version"
        revision = read_revision(self.root(name))
        return f"logpeek {read_version(self.root(name)) or '?'}" + (f" ({revision[:7]})" if revision else "")

    def check_writable(self) -> None:
        for path in (self.share, self.versions, self.bin_dir):
            while not os.path.lexists(path):
                path = os.path.dirname(path)
            if not (os.path.isdir(path) and os.access(path, os.W_OK | os.X_OK)):
                raise UpdateError(f"dossier non inscriptible : {path}")

    @contextlib.contextmanager
    def lock(self):
        """Verrou exclusif tenu par le noyau : libéré quoi qu'il arrive au processus."""
        import fcntl
        lock = share = -1
        flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW
        try:
            for _attempt in range(20):
                try:
                    os.makedirs(self.share, mode=0o755, exist_ok=True)
                    share = os.open(self.share, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                    lock = os.open(LOCK, flags, 0o644, dir_fd=share)
                    if not os.environ.get("LOGPEEK_NO_LOCK"):
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    # Une désinstallation a pu effacer ce fichier entre-temps : le verrou ne vaudrait plus rien.
                    if os.path.samestat(os.fstat(lock), os.stat(os.path.join(self.share, LOCK))):
                        break
                except FileNotFoundError:
                    pass
                except BlockingIOError:
                    raise UpdateError("une autre installation ou mise à jour de logpeek est en cours") from None
                except OSError as exc:
                    if exc.errno in (errno.ENOLCK, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS):
                        raise UpdateError(f"le système de fichiers de {self.share} ne gère pas les verrous. Relance avec "
                                          "LOGPEEK_NO_LOCK=1, une seule commande logpeek à la fois") from exc
                    if exc.errno in (errno.ELOOP, errno.EMLINK):
                        raise UpdateError(f"{os.path.join(self.share, LOCK)} est un lien : supprime-le") from exc
                    raise
                failed, lock, share = (lock, share), -1, -1
                for fd in failed:
                    if fd >= 0:
                        os.close(fd)
            else:
                raise UpdateError("verrou impossible à prendre, réessaie")
            self.fd = share
            if os.path.isdir(self.bin_dir):
                self._open_bin()
            yield
        finally:
            opened, self.fd, self.bin_fd = self.bin_fd, -1, -1
            for fd in (lock, share, opened):
                if fd >= 0:
                    os.close(fd)

    def _kept(self) -> list[str]:
        """Version en service, la précédente, et celles remplacées il y a moins de GRACE_SECONDS."""
        kept: list[str] = []
        name = self.current_name()
        while name and name not in kept:
            kept.append(name)
            marker = os.path.join(self.root(name), PREVIOUS)
            if name == FLAT or not os.path.isfile(marker):
                break
            if len(kept) > 1 and time.time() - os.stat(marker).st_mtime > GRACE_SECONDS:
                break
            name = (_read(marker, 64) or "").strip()
            if name != FLAT and not VERSION_DIR.fullmatch(name):
                break
        return kept

    def sweep(self) -> None:
        """Efface les restes d'une opération tuée et les versions périmées. Verrou requis."""
        kept = self._kept()
        # Sans version en service, on n'efface que si bin/logpeek est absent : aucune n'a alors pu servir.
        known = bool(kept) or not os.path.lexists(self.link)
        with contextlib.suppress(OSError), below(self.fd, "versions") as versions:
            for name in sorted(os.listdir(versions)):
                if STAGE_DIR.fullmatch(name) and stat.S_ISDIR(os.lstat(name, dir_fd=versions).st_mode):
                    wipe(versions, name)
                elif known and name not in kept and VERSION_DIR.fullmatch(name) and not _in_use(versions, name):
                    self.remove_version(name)
        if kept and FLAT not in kept:
            remove_files(self.fd, self.flat_files())
        self._remove_link_leftovers()

    def _remove_link_leftovers(self) -> None:
        for name in os.listdir(self.bin_fd) if self.bin_fd >= 0 else ():
            with contextlib.suppress(OSError):
                if _LINK_TMP.fullmatch(name) and stat.S_ISLNK(os.lstat(name, dir_fd=self.bin_fd).st_mode):
                    os.unlink(name, dir_fd=self.bin_fd)

    def _open_bin(self) -> None:
        """``bin`` peut être un lien choisi par l'utilisateur : suivi une fois, à l'ouverture."""
        self.bin_fd = os.open(self.bin_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)

    def remove_version(self, name: str) -> None:
        try:
            with below(self.fd, f"versions/{name}") as fd:
                listing = os.open(FILES, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            with open(listing, encoding="utf-8", errors="replace") as fh:
                files = fh.read(1 << 20).splitlines()
        except OSError:  # un lien, ou l'inventaire est déjà effacé : ce qui reste n'est pas à logpeek
            return
        if not remove_files(self.fd, [f"versions/{name}/{rel}" for rel in files if rel]):
            return  # l'inventaire reste : le prochain passage reprendra
        _remove_file(self.fd, f"versions/{name}/{FILES}")
        _remove_empty(self.fd, f"versions/{name}")

    def remove_all(self) -> None:
        """Désinstalle : d'abord la commande, qui disparaît d'un coup, puis ce que logpeek a posé et rien d'autre."""
        if self.bin_fd >= 0 and self.link_name(self.bin_fd):
            os.unlink("logpeek", dir_fd=self.bin_fd)
        self._remove_link_leftovers()
        remove_files(self.fd, self.flat_files())
        with contextlib.suppress(OSError), below(self.fd, "versions") as versions:
            for name in os.listdir(versions):
                if VERSION_DIR.fullmatch(name):
                    self.remove_version(name)
                elif STAGE_DIR.fullmatch(name) and stat.S_ISDIR(os.lstat(name, dir_fd=versions).st_mode):
                    wipe(versions, name)
        _remove_empty(self.fd, "versions")
        _remove_file(self.fd, LOCK)
        with contextlib.suppress(OSError), below(os.path.realpath(os.path.dirname(self.share))) as parent:
            if os.path.samestat(os.fstat(self.fd), os.lstat("logpeek", dir_fd=parent)):
                os.rmdir("logpeek", dir_fd=parent)

    def write(self, stage: str, rel: str, data: bytes) -> None:
        """Écrit dans la préparation à partir du dossier ouvert avec le verrou, pas de son chemin."""
        with below(self.fd, f"versions/{os.path.basename(stage)}") as fd:
            write_file(fd, rel, data)

    def stage(self) -> str:
        if os.path.islink(self.versions):
            raise UpdateError(f"{self.versions} est un lien : logpeek n'écrit pas à travers, remplace-le par un dossier")
        with below(self.fd, "versions", create=True) as versions:
            while True:
                name = f".new-{secrets.token_hex(4)}"
                with contextlib.suppress(FileExistsError):
                    os.mkdir(name, 0o755, dir_fd=versions)
                    return os.path.join(self.versions, name)

    def activate(self, stage: str, revision: str | None, guard: Guard) -> str:
        """Vérifie ``stage``, le rend durable puis bascule ``bin/logpeek`` dessus en une seule opération."""
        version = verify(stage, guard)
        new, name = os.path.basename(stage), "logpeek-" + os.path.basename(stage)[-8:]
        previous = self.current_name()
        with below(self.fd, "versions") as versions:
            with below(versions, new) as fd:
                if revision:
                    write_file(fd, REVISION, f"{revision}\n".encode())
                if previous:
                    write_file(fd, PREVIOUS, f"{previous}\n".encode())
                write_file(fd, FILES, "".join(f"{rel}\n" for rel in tree_files(stage)).encode("utf-8", "replace"))
            _seal(versions, new)
            guard.check()
            os.rename(new, name, src_dir_fd=versions, dst_dir_fd=versions)
            _fsync(versions)
        if self.bin_fd < 0:
            os.makedirs(self.bin_dir, exist_ok=True)
            self._open_bin()
        tmp = f".logpeek-link-{secrets.token_hex(8)}"
        os.symlink(os.path.join(self.root(name), "bin", "logpeek"), tmp, dir_fd=self.bin_fd)
        if self.link_name(self.bin_fd) is None and _exists("logpeek", self.bin_fd):
            raise UpdateError(f"{self.link} a été remplacé pendant l'opération : rien n'a changé")
        os.replace(tmp, "logpeek", src_dir_fd=self.bin_fd, dst_dir_fd=self.bin_fd)
        with contextlib.suppress(OSError):  # l'ancien lien et le nouveau mènent tous deux à une version complète
            _fsync(self.bin_fd)
        return version


def own_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.realpath(__file__)))


def running_place() -> Place | None:
    """Installation dont fait partie le logpeek lancé, ou ``None`` (clone, copie jamais installée)."""
    own = own_root()
    parent = os.path.dirname(own)
    share = os.path.dirname(parent) if os.path.basename(parent) == "versions" else own
    # share/logpeek peut être un lien symbolique : le préfixe se déduit alors du lien bin/logpeek utilisé.
    prefixes = (os.path.dirname(os.path.dirname(os.path.abspath(sys.argv[0]))),
                os.path.dirname(os.path.dirname(share)), os.path.join(os.path.expanduser("~"), ".local"))
    places = [p for p in map(Place, prefixes) if os.path.realpath(p.share) == share]
    return next((p for p in places if p.link_name()), places[0] if places else None)


def supervised(place: Place, guard: Guard, action, *, existing: bool = False, read_only: bool = False) -> int:
    """Exécute ``action`` sous verrou ; quoi qu'il arrive, nettoie et dit quelle version est en place."""
    try:
        with guard:
            before = None
            try:
                before = place.current_name()
                if existing and before is None:
                    raise UpdateError(f"installation introuvable ou incomplète dans {place.prefix} : relance install.sh")
                if read_only:
                    return action()
                place.check_writable()
                with place.lock():
                    try:
                        place.sweep()
                        before = place.current_name()
                        try:
                            code = action()
                        finally:
                            place.sweep()
                        guard.check_signal()
                        return code
                    except KeyboardInterrupt:
                        place.sweep()  # les signaux suivants sont ignorés : ce nettoyage va au bout
                        raise
            except KeyboardInterrupt:
                after = place.link_name()
                state = "la bascule était faite, en place" if after and after != before else "rien n'a changé, en place"
                say(f"logpeek : interrompu ; {state} : {place.describe()}", sys.stderr)
                return 128 + (guard.signum or signal.SIGINT)
    except UpdateError as exc:
        say(f"logpeek : {exc}", sys.stderr)
    except OSError as exc:
        say(f"logpeek : {explain(exc)}", sys.stderr)
    return 1


# --- install.sh -------------------------------------------------------------------------------

def _source_files(src: str) -> list[str]:
    files = ["bin/logpeek"]
    for folder, dirs, names in os.walk(os.path.join(src, "logpeek")):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in sorted(names):
            rel = os.path.relpath(os.path.join(folder, name), src)
            if not name.endswith(".pyc") and name != ".DS_Store" and rel != REVISION:
                files.append(rel)
    return files


def _git(git: str, src: str, *args: str) -> str | None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    try:
        proc = subprocess.run([git, "--no-replace-objects", "-C", src, *args], env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout.decode("utf-8", "surrogateescape") if proc.returncode == 0 else None


def source_revision(git: str, src: str, copy: str) -> str | None:
    """Commit de ``src``, seulement si chaque fichier copié est exactement celui de ce commit."""
    if not git or _git(git, src, "rev-parse", "--show-prefix") != "\n":  # absent, ou dépôt d'un dossier parent
        return None
    head = (_git(git, src, "rev-parse", "--verify", "HEAD^{commit}") or "").strip()
    listing = _git(git, src, "ls-tree", "-r", "-z", head, "--", "logpeek", "bin/logpeek") if SHA.fullmatch(head) else None
    if not listing:
        return None
    committed = {}
    for entry in listing.rstrip("\0").split("\0"):
        meta, _tab, path = entry.partition("\t")
        committed[path] = meta.split()[-1]
    copied = {}
    for rel in tree_files(copy):
        with open(os.path.join(copy, rel), "rb") as fh:
            data = fh.read()
        copied[rel] = hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()
    return head if copied == committed else None


def install(src: str, prefix: str, git: str = "") -> int:
    """Point d'entrée d'install.sh."""
    place, guard = Place(prefix), Guard()

    def action() -> int:
        stage = place.stage()
        for rel in _source_files(src):
            guard.check()
            with open(os.path.join(src, rel), "rb") as fh:
                place.write(stage, rel, fh.read())
        version = place.activate(stage, source_revision(git, src, stage), guard)
        say(f"logpeek installé : {place.link} (logpeek {version})")
        if place.bin_dir not in os.environ.get("PATH", "").split(os.pathsep):
            say(f"Attention : {place.bin_dir} n'est pas dans ton PATH. "
                "Ajoute cette ligne à ~/.zshrc (macOS) ou ~/.bashrc (Linux) :")
            say(f'    export PATH="{place.bin_dir}:$PATH"')
        return 0

    return supervised(place, guard, action)
