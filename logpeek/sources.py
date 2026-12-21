"""Lecture seule des logs : fichiers locaux, répertoires, ``.gz``, stdin et SSH système.

SSH : on appelle le binaire ``ssh`` local, qui hérite de ``~/.ssh/config`` (alias, agent,
ProxyJump, port). Rien n'est installé ni écrit sur le serveur : seules ``find`` (lister) et
``cat`` (lire) sont exécutées à distance ; la décompression ``.gz`` se fait localement.

Anti-injection :
- hôte, utilisateur, port, chemin et motif validés par listes blanches strictes ;
- l'hôte ne peut pas commencer par ``-`` et ``--`` sépare toujours les options de la destination ;
- chaque argument de la commande distante passe par ``shlex.quote`` ;
- les noms de fichiers renvoyés par le serveur sont revalidés avant d'être relus.
"""

from __future__ import annotations

import gzip
import ipaddress
import os
import re
import shlex
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .parser import NO_VHOST, PARSERS, detect, intern_record, vhost_from_filename

DEFAULT_GLOB = "*access*.log*"
MAX_LINE = 65536
MAX_FILES = 64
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
        return os.path.basename(self.path.rstrip("/")) or "fichier"


@dataclass
class LogFile:
    source: Source
    name: str  # chemin complet (distant) ou local
    explicit: bool = False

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


@dataclass
class SourceReport:
    node: str
    spec: str
    files: list = field(default_factory=list)
    error: str | None = None
    tz: int | None = None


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
            raise SourceError(f"introuvable : {arg}")
        path = os.path.abspath(arg)
        node = os.path.basename(path.rstrip("/")) if os.path.isdir(path) else os.path.basename(os.path.dirname(path))
        return Source("local", arg, node or "local", path=path)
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
    return (f"if [ -d {p} ]; then find -H {p} -maxdepth 1 -type f -name {g} -print; "
            f"elif [ -f {p} ]; then printf '%s\\n' {p}; else exit 3; fi")


def cat_command(path: str) -> str:
    return "cat -- " + shlex.quote(validate_remote_path(path))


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
    if source.kind == "stdin":
        return [LogFile(source, "-", explicit=True)]
    if source.kind == "local":
        if os.path.isfile(source.path):
            return [LogFile(source, source.path, explicit=True)]
        import fnmatch
        names = [os.path.join(source.path, n) for n in sorted(os.listdir(source.path))
                 if fnmatch.fnmatch(n, options.glob) and os.path.isfile(os.path.join(source.path, n))]
    else:
        output = _run_ssh(source, list_command(source.path, options.glob), options.ssh_binary)
        names = []
        for line in output.splitlines():
            line = line.strip().replace("//", "/")
            try:
                names.append(validate_remote_path(line))
            except SourceError:
                continue  # nom de fichier inattendu côté serveur : ignoré
        if len(names) == 1 and names[0] == source.path:
            return [LogFile(source, names[0], explicit=True)]
    if not names:
        raise SourceError(f"aucun fichier « {options.glob} »")
    names.sort(key=rotation_key)
    return [LogFile(source, n) for n in names[:MAX_FILES]]


# --------------------------------------------------------------------------- flux

class _Stream:
    """Ouvre un fichier en binaire (gzip détecté aux octets magiques) et ferme proprement."""

    def __init__(self, logfile: LogFile, ssh_binary: str):
        self.logfile, self.ssh_binary = logfile, ssh_binary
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


def read_file(logfile: LogFile, options: LoadOptions) -> tuple[list, dict]:
    """Parse un fichier ; retourne (enregistrements, stats)."""
    source = logfile.source
    default_vhost = vhost_from_filename(logfile.basename) or NO_VHOST
    stats = {"name": logfile.basename, "format": None, "lines": 0, "parsed": 0, "skipped": 0,
             "min": None, "max": None, "tz": None}
    records: list = []
    tzs: Counter = Counter()
    with _Stream(logfile, options.ssh_binary) as stream:
        lines = iter_lines(stream)
        head: list = []
        for line in lines:
            head.append(line)
            if len(head) >= 64:
                break
        if options.custom is not None:
            parse, stats["format"] = options.custom, "custom"
        else:
            name = options.fmt or detect([h for h in head if h])
            if name is None:
                stats["lines"] = len(head)
                stats["skipped"] = len(head)
                stats["format"] = "inconnu"
                for _ in lines:
                    stats["lines"] += 1
                    stats["skipped"] += 1
                return records, stats
            parse, stats["format"] = PARSERS[name], name
        node = source.node

        def consume(it):
            for line in it:
                stats["lines"] += 1
                if not line:
                    if line is None:
                        stats["skipped"] += 1
                    continue
                try:
                    parsed = parse(line, node, default_vhost)
                except (ValueError, KeyError, IndexError):
                    parsed = None
                if parsed is None:
                    stats["skipped"] += 1
                    continue
                record, tz = parsed
                tzs[tz] += 1
                records.append(intern_record(record))

        consume(head)
        consume(lines)
    stats["parsed"] = len(records)
    if records:
        stats["min"] = min(r[0] for r in records)
        stats["max"] = max(r[0] for r in records)
        stats["tz"] = tzs.most_common(1)[0][0]
    return records, stats


def load_source(source: Source, options: LoadOptions) -> tuple[list, SourceReport]:
    """Lit les fichiers du plus récent au plus ancien et s'arrête dès qu'un fichier sort de la fenêtre."""
    report = SourceReport(node=source.node, spec=source.public_spec)
    records: list = []
    try:
        files = list_files(source, options)
        newest = None
        for index, logfile in enumerate(files):
            recs, stats = read_file(logfile, options)
            if stats["max"] is not None:
                newest = stats["max"] if newest is None else max(newest, stats["max"])
                if report.tz is None:
                    report.tz = stats["tz"]
            since = options.since if options.since is not None else (
                newest - options.last if options.last is not None and newest is not None else None)
            if since is not None:
                recs = [r for r in recs if r[0] >= since]
            records.extend(recs)
            report.files.append(stats)
            # fichiers plus anciens : inutiles dès que celui-ci commence avant la fenêtre
            if since is not None and stats["min"] is not None and stats["min"] < since and not logfile.explicit:
                report.files.extend({"name": f.basename, "format": None, "lines": 0, "parsed": 0, "skipped": 0,
                                     "min": None, "max": None, "tz": None, "unread": True}
                                    for f in files[index + 1:])
                break
    except (SourceError, OSError, EOFError, gzip.BadGzipFile) as exc:
        report.error = str(exc) if isinstance(exc, SourceError) else f"lecture impossible : {exc.__class__.__name__}"
    return records, report


def load_all(sources: list[Source], options: LoadOptions) -> tuple[list, list[SourceReport]]:
    """Plusieurs sources (ex. 3 nœuds d'un cluster) lues en parallèle puis fusionnées."""
    if len(sources) == 1:
        records, report = load_source(sources[0], options)
        return records, [report]
    with ThreadPoolExecutor(max_workers=min(8, len(sources))) as pool:
        results = list(pool.map(lambda s: load_source(s, options), sources))
    merged: list = []
    for recs, _ in results:
        merged.extend(recs)
    return merged, [rep for _, rep in results]
