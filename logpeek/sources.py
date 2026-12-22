"""Lecture seule des logs : fichiers locaux, répertoires, ``.gz``, stdin et SSH système.

SSH : on appelle le binaire ``ssh`` local, qui hérite de ``~/.ssh/config`` (alias, agent,
ProxyJump, port). Rien n'est installé ni écrit sur le serveur : seules ``find`` + ``wc -c``
(lister, mesurer) et ``cat`` (lire) sont exécutées à distance ; la décompression ``.gz`` se fait
localement.

Protection du serveur distant :
- ``cat`` tourne sous ``nice -n 19`` et ``ionice -c 3`` (repli sans ``ionice`` s'il manque) ;
- débit de lecture plafonné côté client (``ssh_rate``, 5 Mo/s par défaut) : la contre-pression
  TCP/SSH ralentit ``cat`` sans rien installer sur le serveur ;
- les fichiers d'un même hôte sont lus l'un après l'autre (jamais deux ``cat`` simultanés).

Mémoire : les lignes sont parsées puis transmises par lots à un collecteur (``Aggregator``, ou ``Tee`` vers
``Aggregator`` + ``FacetStore``) ; aucun enregistrement n'est conservé ici.

Anti-injection :
- hôte, utilisateur, port, chemin et motif validés par listes blanches strictes ;
- l'hôte ne peut pas commencer par ``-`` et ``--`` sépare toujours les options de la destination ;
- chaque argument de la commande distante passe par ``shlex.quote`` ;
- les noms de fichiers renvoyés par le serveur sont revalidés avant d'être relus.
"""

from __future__ import annotations

import gzip
import io
import ipaddress
import os
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from . import formats
from .parser import NO_VHOST, clean, unsized, vhost_from_filename

DEFAULT_GLOB = "*access*.log*"
WIDE_GLOB = "*.log*"  # si le motif par défaut ne trouve rien (node1.log…) ; les journaux d'erreurs sont écartés
MAX_LINE = 65536
MAX_FILES = 64
MAX_NODES = 64  # nœuds distincts retenus par fichier
BATCH = 4096  # lignes parsées transmises au collecteur par lot
GZ_RATIO = 8  # estimation taille décompressée / taille .gz (access logs)
SSH_RATE = 5 * 1024 * 1024  # débit SSH par défaut (octets/s), 0 = illimité
SSH_OPTIONS = ("-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10")
_HOST = re.compile(r"^(?!-)[A-Za-z0-9_.-]{1,253}$")
_USER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$")
_PATH = re.compile(r"^/[A-Za-z0-9._/@+,=-]{0,1023}$")
_GLOB = re.compile(r"^[A-Za-z0-9._*?-]{1,64}$")
_REMOTE = re.compile(r"^(?:(?P<user>[^@/:\s]+)@)?(?P<host>\[[0-9A-Fa-f:.]+\]|[^@/:\s\[\]]+):(?P<path>/.*)$")
_SSH_URL = re.compile(r"^ssh://(?:(?P<user>[^@/:\s]+)@)?(?P<host>\[[0-9A-Fa-f:.]+\]|[^@/:\s\[\]]+)"
                      r"(?::(?P<port>\d{1,5}))?(?P<path>/.*)$")


class SourceError(ValueError):
    """Source refusée ou illisible (message affichable)."""


class NothingRead(SourceError):
    """Aucune ligne reconnue ; ``line`` : la première refusée, à montrer sur l'écran local seulement."""

    def __init__(self, tried: str, line: str):
        super().__init__(f"aucune ligne d'access log reconnue. Formats essayés : {tried}")
        self.line = line


@dataclass
class Source:
    kind: str  # local | stdin | ssh
    spec: str
    node: str
    path: str = ""
    host: str = ""
    user: str | None = None
    port: int | None = None

    @property
    def public_spec(self) -> str:
        """Libellé sans donnée du poste : pas de chemin local, pas d'utilisateur SSH."""
        if self.kind == "ssh":
            return f"{self.host}:{self.path}"
        if self.kind == "stdin":
            return "stdin"
        return clean(os.path.basename(self.path.rstrip("/"))) or "fichier"


@dataclass
class LogFile:
    source: Source
    name: str  # chemin complet (distant) ou local
    explicit: bool = False
    size: int | None = None  # octets sur disque (None : inconnu, ex. stdin)

    @property
    def basename(self) -> str:
        return self.name.rstrip("/").rsplit("/", 1)[-1]


@dataclass
class LoadOptions:
    glob: str = DEFAULT_GLOB
    fmt: str | None = None  # nom de format forcé
    custom: object = None  # fonction de parsing (--format)
    last: int | None = 86400
    since: int | None = None
    ssh_binary: str = "ssh"
    ssh_rate: int = SSH_RATE  # octets/s par lecture SSH, 0 = illimité
    max_lines: int | None = None  # garde-fou dur : lignes lues au total, toutes sources
    budget: "LineBudget | None" = None


@dataclass
class SourceReport:
    node: str
    spec: str
    files: list = field(default_factory=list)
    error: str | None = None
    tz: int | None = None
    truncated: bool = False
    refused: str | None = None  # 1re ligne refusée : pour l'écran local seulement, retirée du rapport (``cli.py``)


# --------------------------------------------------------------------------- validation

def validate_host(host: str) -> str:
    if host.startswith("[") and host.endswith("]"):
        try:
            return str(ipaddress.IPv6Address(host[1:-1]))
        except ValueError:
            raise SourceError(f"hôte refusé : {host!r}") from None
    if not _HOST.match(host) or ".." in host:
        raise SourceError(f"hôte refusé : {host!r}")
    return host


def validate_remote_path(path: str) -> str:
    if not _PATH.match(path) or any(part == ".." for part in path.split("/")):
        raise SourceError(f"chemin distant refusé : {path!r} (caractères autorisés : A-Z a-z 0-9 . _ / @ + , = -)")
    return path


def validate_glob(pattern: str) -> str:
    if not _GLOB.match(pattern):
        raise SourceError(f"motif refusé : {pattern!r}")
    return pattern


def parse_source(arg: str) -> Source:
    """``-`` | chemin local | ``[user@]hôte:/chemin`` | ``ssh://[user@]hôte[:port]/chemin``."""
    if arg == "-":
        return Source("stdin", "-", "stdin")
    match = _SSH_URL.match(arg)
    if match is None and not os.path.exists(arg):
        match = _REMOTE.match(arg)
    if match is None:
        if any(ch in arg for ch in ";|&$`\n") and not os.path.exists(arg):
            raise SourceError(f"source refusée : {arg!r}")
        if not os.path.exists(arg):
            raise SourceError(f"introuvable : {clean(arg)}")
        path = os.path.abspath(arg)
        node = os.path.basename(path.rstrip("/")) if os.path.isdir(path) else os.path.basename(os.path.dirname(path))
        return Source("local", arg, clean(node) or "local", path=path)  # un nom de dossier ou de fichier peut être piégé
    user = match.group("user")
    if user is not None and not _USER.match(user):
        raise SourceError(f"utilisateur refusé : {user!r}")
    host = validate_host(match.group("host"))
    port = None
    if match.groupdict().get("port"):
        port = int(match.group("port"))
        if not 1 <= port <= 65535:
            raise SourceError(f"port refusé : {port}")
    path = validate_remote_path(match.group("path"))
    return Source("ssh", arg, host, path=path, host=host, user=user, port=port)


# --------------------------------------------------------------------------- SSH

def ssh_argv(source: Source, remote_command: str, ssh_binary: str = "ssh") -> list[str]:
    """argv complet ; la commande distante est une chaîne déjà échappée par ``shlex.quote``."""
    validate_host(source.host if not source.host.count(":") else f"[{source.host}]")
    argv = [ssh_binary, *SSH_OPTIONS]
    if source.port:
        argv += ["-p", str(int(source.port))]
    destination = f"{source.user}@{source.host}" if source.user else source.host
    return argv + ["--", destination, remote_command]


def list_command(path: str, pattern: str) -> str:
    """Commande distante en lecture seule : liste les logs d'un répertoire (ou le fichier lui-même)."""
    p, g = shlex.quote(validate_remote_path(path).rstrip("/") or "/"), shlex.quote(validate_glob(pattern))
    return (f"if [ -d {p} ]; then nice -n 19 find -H {p} -maxdepth 1 -type f -name {g} -exec wc -c {{}} +; "
            f"elif [ -f {p} ]; then wc -c -- {p}; else exit 3; fi")


def cat_command(path: str) -> str:
    """Lecture brute à priorité CPU et I/O minimales ; sans ``ionice`` (macOS, BSD…) : ``nice`` seul."""
    p = shlex.quote(validate_remote_path(path))
    return (f"if ionice -c 3 true 2>/dev/null; then exec nice -n 19 ionice -c 3 cat -- {p}; "
            f"else exec nice -n 19 cat -- {p}; fi")


def _run_ssh(source: Source, command: str, ssh_binary: str) -> str:
    try:
        proc = subprocess.run(ssh_argv(source, command, ssh_binary), stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=60, check=False)
    except FileNotFoundError:
        raise SourceError("binaire ssh introuvable") from None
    except subprocess.TimeoutExpired:
        raise SourceError("SSH : délai dépassé") from None
    if proc.returncode == 3:
        raise SourceError("chemin distant introuvable")
    if proc.returncode != 0:
        raise SourceError("SSH : " + _first_line(proc.stderr) if proc.stderr else f"SSH : code {proc.returncode}")
    return proc.stdout.decode("utf-8", "replace")


def _first_line(raw: bytes) -> str:
    text = raw.decode("utf-8", "replace").strip().splitlines()
    return "".join(ch for ch in (text[-1] if text else "erreur") if ch.isprintable())[:160]


# --------------------------------------------------------------------------- listing & ordre

def rotation_key(name: str) -> tuple:
    """Ordre « plus récent d'abord » : access.log, .1, .2.gz… ; suffixes datés décroissants."""
    base = name.rsplit("/", 1)[-1]
    stem = base[:-3] if base.endswith(".gz") else base
    match = re.search(r"\.(\d{1,4})$", stem)
    if match:
        return (1, int(match.group(1)), "", stem[:match.start()])
    match = re.search(r"[-_.](\d{8,10})$", stem)
    if match:
        return (2, -int(match.group(1)), "", stem[:match.start()])
    return (0, 0, "", stem)


def list_files(source: Source, options: LoadOptions) -> list[LogFile]:
    """Fichiers à lire (plus récent d'abord) avec leur taille sur disque, sans rien lire.

    Un dossier sans ``*access*.log*`` (``node1.log`` à ``node4.log``) est relu avec un motif plus large ; un motif
    choisi avec ``--glob`` est respecté tel quel.
    """
    found = _list(source, options, options.glob)
    if not found and options.glob == DEFAULT_GLOB:
        found = [f for f in _list(source, options, WIDE_GLOB) if "error" not in f.basename.lower()]
    if not found:
        raise SourceError(f"aucun fichier « {options.glob} »")
    return found[:MAX_FILES]


def _list(source: Source, options: LoadOptions, pattern: str) -> list[LogFile]:
    if source.kind == "stdin":
        return [LogFile(source, "-", explicit=True)]
    sizes: dict[str, int | None] = {}
    if source.kind == "local":
        if os.path.isfile(source.path):
            return [LogFile(source, source.path, explicit=True, size=_local_size(source.path))]
        import fnmatch
        names = [os.path.join(source.path, n) for n in sorted(os.listdir(source.path))
                 if fnmatch.fnmatch(n, pattern) and os.path.isfile(os.path.join(source.path, n))]
        sizes = {n: _local_size(n) for n in names}
    else:
        output = _run_ssh(source, list_command(source.path, pattern), options.ssh_binary)
        names = []
        for line in output.splitlines():
            size, _, name = line.strip().partition(" ")
            name = name.strip().replace("//", "/")
            try:
                names.append(validate_remote_path(name))
            except SourceError:
                continue  # ligne « total » ou nom de fichier inattendu côté serveur : ignoré
            sizes[name] = int(size) if size.isdigit() else None
        if len(names) == 1 and names[0] == source.path:
            return [LogFile(source, names[0], explicit=True, size=sizes[names[0]])]
    names.sort(key=rotation_key)
    return [LogFile(source, n, size=sizes.get(n)) for n in names]


def _local_size(path: str) -> int | None:
    try:
        return os.stat(path).st_size
    except OSError:
        return None


# --------------------------------------------------------------------------- pre-flight

@dataclass
class Plan:
    """Fichiers retenus pour une source (listés une seule fois, avant toute lecture)."""
    source: Source
    files: list = field(default_factory=list)
    error: str | None = None


def plan_sources(sources: list[Source], options: LoadOptions) -> list[Plan]:
    """Liste les fichiers de chaque source (en parallèle entre hôtes distincts)."""
    def one(source: Source) -> Plan:
        try:
            return Plan(source, list_files(source, options))
        except (SourceError, OSError) as exc:
            return Plan(source, error=str(exc) if isinstance(exc, SourceError)
                        else f"lecture impossible : {exc.__class__.__name__}")
    if len(sources) == 1:
        return [one(sources[0])]
    with ThreadPoolExecutor(max_workers=min(8, len(sources))) as pool:
        return list(pool.map(one, sources))


def estimated_size(logfile: LogFile) -> int:
    if logfile.size is None:
        return 0
    return logfile.size * (GZ_RATIO if logfile.basename.endswith(".gz") else 1)


def preflight(plans: list[Plan]) -> dict:
    """Volume au pire (tous les fichiers retenus lus) : nombre, octets sur disque, estimation décompressée."""
    files = [f for p in plans for f in p.files]
    return {"files": len(files), "bytes": sum(f.size or 0 for f in files),
            "estimated": sum(estimated_size(f) for f in files),
            "gz": sum(f.basename.endswith(".gz") for f in files),
            "unknown": sum(f.size is None for f in files)}


# --------------------------------------------------------------------------- flux

class LineBudget:
    """Garde-fou ``--max-lines`` partagé entre sources : chaque lecteur réserve des tranches."""

    def __init__(self, limit: int | None):
        self.left = limit
        self.lock = threading.Lock()

    def take(self, n: int) -> int:
        if self.left is None:
            return n
        with self.lock:
            granted = min(n, self.left)
            self.left -= granted
            return granted

    def give_back(self, n: int) -> None:
        if self.left is not None and n > 0:
            with self.lock:
                self.left += n


class BudgetExhausted(Exception):
    """``--max-lines`` atteint : lecture interrompue proprement."""


class RateLimitedReader(io.RawIOBase):
    """Lit un flux par morceaux en plafonnant le débit moyen (``rate`` octets/s).

    En SSH, ne pas vider le tube assez vite remplit les tampons TCP : ``cat`` est alors bloqué
    côté serveur par la contre-pression, sans rien installer à distance.
    """

    CHUNK = 64 * 1024

    def __init__(self, raw, rate: int, clock=time.monotonic, sleep=time.sleep):
        super().__init__()
        self.raw, self.rate, self.clock, self.sleep = raw, rate, clock, sleep
        self.start: float | None = None
        self.total = 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        if self.start is None:
            self.start = self.clock()
        want = min(len(buffer), self.CHUNK)
        data = self.raw.read1(want) if hasattr(self.raw, "read1") else self.raw.read(want)
        n = len(data)
        buffer[:n] = data
        self.total += n
        if self.rate > 0 and n:
            ahead = self.total / self.rate - (self.clock() - self.start)
            if ahead > 0:
                self.sleep(ahead)
        return n


class _Stream:
    """Ouvre un fichier en binaire (gzip détecté aux octets magiques) et ferme proprement."""

    def __init__(self, logfile: LogFile, ssh_binary: str, rate: int = 0):
        self.logfile, self.ssh_binary, self.rate = logfile, ssh_binary, rate
        self.proc = None
        self.raw = None
        self.stderr = None

    def __enter__(self):
        src = self.logfile.source
        if src.kind == "stdin":
            raw = sys.stdin.buffer
        elif src.kind == "local":
            raw = open(self.logfile.name, "rb")  # noqa: SIM115 (fermé dans __exit__)
        else:
            self.stderr = tempfile.TemporaryFile()
            self.proc = subprocess.Popen(ssh_argv(src, cat_command(self.logfile.name), self.ssh_binary),
                                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=self.stderr)
            raw = self.proc.stdout
            if self.rate > 0:
                raw = io.BufferedReader(RateLimitedReader(raw, self.rate), buffer_size=RateLimitedReader.CHUNK)
        self.raw = raw
        head = raw.peek(2)[:2] if hasattr(raw, "peek") else b""
        return gzip.GzipFile(fileobj=raw) if head == b"\x1f\x8b" else raw

    def __exit__(self, *exc):
        if self.proc is not None:
            killed = False
            if exc[0] is None:
                # flux lu jusqu'à EOF : laisser ssh se terminer pour récupérer son vrai code de sortie
                # (sinon un `cat` en échec, ex. permission refusée, serait tué avant d'être vu)
                try:
                    self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
            if self.proc.poll() is None:
                self.proc.kill()
                killed = True
            self.proc.stdout.close()
            code = self.proc.wait()
            self.stderr.seek(0)
            err = self.stderr.read()
            self.stderr.close()
            if exc[0] is None and code != 0 and not (killed and code == -9):
                raise SourceError("lecture SSH : " + (_first_line(err) if err else f"code {code}"))
        elif self.raw is not None and self.logfile.source.kind == "local":
            self.raw.close()
        return False


def iter_lines(stream, limit: int = MAX_LINE):
    """Lignes décodées ; ``None`` pour une ligne trop longue (comptée comme ignorée)."""
    while True:
        line = stream.readline(limit)
        if not line:
            return
        if len(line) >= limit and not line.endswith(b"\n"):
            while True:
                rest = stream.readline(limit)
                if not rest or rest.endswith(b"\n"):
                    break
            yield None
            continue
        yield line.decode("utf-8", "replace").rstrip("\r\n")


class Tee:
    """Collecteur en T : chaque lot part vers tous les collecteurs (ex. ``Aggregator`` puis ``FacetStore``)."""

    def __init__(self, *sinks):
        self.sinks = [s for s in sinks if s is not None]

    def add_many(self, records, tz=None) -> None:
        for sink in self.sinks:
            sink.add_many(records, tz)


class RecordList(list):
    """Collecteur simple (tests, petits volumes) : conserve tous les enregistrements."""

    def __init__(self):
        super().__init__()
        self.lock = threading.Lock()

    def add_many(self, records, tz=None) -> None:
        with self.lock:
            self.extend(records)


def read_file(logfile: LogFile, options: LoadOptions, sink) -> dict:
    """Parse un fichier en flux et transmet les enregistrements à ``sink.add_many`` par lots ; retourne ses stats.

    Lève ``BudgetExhausted`` (stats dans ``exc.args[0]``) si ``--max-lines`` est atteint.
    """
    source = logfile.source
    default_vhost = vhost_from_filename(logfile.basename) or NO_VHOST
    stats = {"name": clean(logfile.basename), "format": None, "lines": 0, "parsed": 0, "skipped": 0,
             "min": None, "max": None, "tz": None, "blank": 0, "reasons": {}, "nodes": [], "refused": None}
    tzs: Counter = Counter()
    budget = options.budget
    batch: list = []
    state = {"allow": 0, "min": None, "max": None, "tz": None}

    def flush():
        if batch:
            sink.add_many(batch, state["tz"])
            batch.clear()

    def admit() -> None:
        if budget is None:
            return
        if state["allow"] == 0:
            state["allow"] = budget.take(BATCH)
            if state["allow"] == 0:
                raise BudgetExhausted(stats)
        state["allow"] -= 1

    def refuse(line: str | None) -> None:
        stats["skipped"] += 1
        reason = formats.why(line)
        stats["reasons"][reason] = stats["reasons"].get(reason, 0) + 1
        if stats["refused"] is None and line:
            stats["refused"] = clean(line)

    def give_up(lines) -> None:
        for line in lines:
            admit()
            stats["lines"] += 1
            if line is None or line.strip():
                refuse(line)
            else:
                stats["blank"] += 1

    rate = options.ssh_rate if source.kind == "ssh" else 0
    try:
        with _Stream(logfile, options.ssh_binary, rate) as stream:
            lines = iter_lines(stream)
            head = _sample(lines)
            if options.custom is not None:
                parse, stats["format"] = options.custom, "custom"
            else:
                name = options.fmt
                while name is None and head:
                    name = formats.detect([h for h in head if h])
                    if name is None:  # début illisible : comptées, puis on cherche plus loin
                        give_up(head)
                        head = _sample(lines)
                if name is None:
                    stats["format"] = formats.UNKNOWN
                    return stats
                parse, stats["format"] = formats.get(name).parse, name
            if not (options.custom.sizes if options.custom is not None else formats.get(name).sizes):
                parse = unsized(parse)
            node = source.node
            seen: set = set()  # nœuds : celui de la source, ou ceux écrits dans les lignes
            last_node = None
            lo = hi = None

            def consume(it):
                nonlocal lo, hi, last_node
                for line in it:
                    admit()
                    stats["lines"] += 1
                    if not line:
                        if line is None:
                            refuse(None)
                        else:
                            stats["blank"] += 1
                        continue
                    try:
                        parsed = parse(line, node, default_vhost)
                    except (ValueError, KeyError, IndexError):
                        parsed = None
                    if parsed is None:
                        if line.isspace():
                            stats["blank"] += 1
                        else:
                            refuse(line)
                        continue
                    record, tz = parsed
                    if record[1] != last_node:
                        last_node = record[1]
                        if len(seen) < MAX_NODES:
                            seen.add(last_node)
                    tzs[tz] += 1
                    if state["tz"] is None:
                        state["tz"] = tz
                    ts = record[0]
                    if lo is None or ts < lo:
                        lo = ts
                    if hi is None or ts > hi:
                        hi = ts
                    stats["parsed"] += 1
                    batch.append(record)
                    if len(batch) >= BATCH:
                        flush()

            try:
                consume(head)
                consume(lines)
            finally:
                flush()
                stats["min"], stats["max"], stats["nodes"] = lo, hi, sorted(seen)
                if tzs:
                    stats["tz"] = tzs.most_common(1)[0][0]
    finally:
        if budget is not None:
            budget.give_back(state["allow"])
    return stats


def _sample(lines) -> list:
    """Lignes suivantes jusqu'à ``formats.SAMPLE`` non vides (les vides sont bornées aussi) ; ``[]`` à la fin."""
    head: list = []
    seen = 0
    for line in lines:
        head.append(line)
        seen += line is None or bool(line.strip())
        if seen >= formats.SAMPLE or len(head) >= 10 * formats.SAMPLE:
            break
    return head


def _unread(files) -> list[dict]:
    return [{"name": clean(f.basename), "format": None, "lines": 0, "parsed": 0, "skipped": 0,
             "min": None, "max": None, "tz": None, "unread": True} for f in files]


def load_source(source: Source, options: LoadOptions, sink=None, files: list | None = None):
    """Lit les fichiers du plus récent au plus ancien, un à la fois. Dès qu'un fichier commence avant la fenêtre, les
    plus anciens **de la même rotation** sont sautés ; ``node2.log`` ne dépend jamais de ``node1.log``.

    Retourne ``(sink, SourceReport)`` ; sans ``sink``, une ``RecordList`` (tous les enregistrements).
    """
    sink = RecordList() if sink is None else sink
    report = SourceReport(node=source.node, spec=source.public_spec)
    try:
        files = list_files(source, options) if files is None else files
        newest = None
        done: set = set()  # rotations dont le reste est plus ancien que la fenêtre
        for index, logfile in enumerate(files):
            family = rotation_key(logfile.name)[3]
            if family in done:
                report.files.extend(_unread([logfile]))
                continue
            try:
                stats = read_file(logfile, options, sink)
            except BudgetExhausted as exc:
                stats = exc.args[0]
                _note_refused(report, stats)
                stats["truncated"] = True
                report.truncated = True
                report.files.append(stats)
                report.files.extend(_unread(files[index + 1:]))
                break
            _note_refused(report, stats)
            if stats["max"] is not None:
                newest = stats["max"] if newest is None else max(newest, stats["max"])
                if report.tz is None:
                    report.tz = stats["tz"]
            since = options.since if options.since is not None else (
                newest - options.last if options.last is not None and newest is not None else None)
            report.files.append(stats)
            # fichiers plus anciens : inutiles dès que celui-ci commence avant la fenêtre
            if since is not None and stats["min"] is not None and stats["min"] < since and not logfile.explicit:
                done.add(family)
    except (SourceError, OSError, EOFError, gzip.BadGzipFile) as exc:
        report.error = str(exc) if isinstance(exc, SourceError) else f"lecture impossible : {exc.__class__.__name__}"
    return sink, report


def _note_refused(report: SourceReport, stats: dict) -> None:
    line = stats.pop("refused", None)
    if report.refused is None:
        report.refused = line


def host_key(source: Source) -> tuple:
    """Sources sur un même serveur SSH : lues en série, jamais en parallèle."""
    return ("ssh", source.user, source.host, source.port) if source.kind == "ssh" else ("local", id(source))


def load_all(sources: list[Source], options: LoadOptions, sink=None, plans: list[Plan] | None = None):
    """Plusieurs sources (ex. 3 nœuds d'un cluster) lues en parallèle entre hôtes, en série sur un même hôte.

    Retourne ``(sink, [SourceReport])`` dans l'ordre des sources.
    """
    sink = RecordList() if sink is None else sink
    if options.budget is None:
        options.budget = LineBudget(options.max_lines) if options.max_lines else None
    if plans is None:
        plans = [Plan(s, files=None) for s in sources]
    reports: list = [None] * len(plans)

    def one(index: int) -> None:
        plan = plans[index]
        if plan.error is not None:
            reports[index] = SourceReport(node=plan.source.node, spec=plan.source.public_spec, error=plan.error)
            return
        reports[index] = load_source(plan.source, options, sink, plan.files)[1]

    groups: dict = {}
    for index, plan in enumerate(plans):
        groups.setdefault(host_key(plan.source), []).append(index)

    def run_group(indexes: list) -> None:
        for index in indexes:
            one(index)

    if len(groups) == 1:
        run_group(next(iter(groups.values())))
    else:
        with ThreadPoolExecutor(max_workers=min(8, len(groups))) as pool:
            list(pool.map(run_group, groups.values()))
    return sink, reports
