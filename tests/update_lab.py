"""Banc d'essai de ``logpeek update`` : mini-versions de logpeek, installations jetables, faux GitHub en TLS, signaux réels."""

import atexit
import contextlib
import functools
import io
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRIVER = os.path.join(ROOT, "tests", "update_driver.py")
# ``logpeek uninstall`` efface le cache : jamais celui du poste. Passé aux seuls processus du banc : posé dans
# os.environ, il changerait le comportement des autres tests.
CACHE = tempfile.mkdtemp(prefix="logpeek-tests-")
atexit.register(shutil.rmtree, CACHE, ignore_errors=True)
OLD, NEW, NEWER = "a" * 40, "b" * 40, "c" * 40

BIN = b"""#!/usr/bin/env python3
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
from logpeek.cli import main
sys.exit(main())
"""
# La version et le marqueur viennent de deux modules : un mélange de deux versions se verrait.
CLI = b"""import sys
from . import __version__
from .verdict import MARKER
def main(argv=None):
    if sys.argv[1:3] == ["update", "--self-test"]:
        print(f"self-test ok: logpeek {__version__}")
    else:
        print(f"logpeek {__version__} ({MARKER})")
    return 0
"""


def mini(version: str, marker: str, **changes: "bytes | None") -> dict:
    """Fichiers d'un logpeek minuscule ; ``changes`` remplace ou retire (``None``) un module de ``logpeek/``."""
    files = {"bin/logpeek": BIN, "logpeek/__init__.py": f'__version__ = "{version}"\n'.encode(),
             "logpeek/__main__.py": b"import sys\nfrom .cli import main\nsys.exit(main())\n", "logpeek/cli.py": CLI,
             "logpeek/verdict.py": f'MARKER = "{marker}"\n'.encode()}
    for name, data in changes.items():
        files[f"logpeek/{name}.py"] = data
    return {rel: data for rel, data in files.items() if data is not None}


V1, V2 = mini("1.0.0", "un"), mini("1.0.1", "deux")
SAYS_V1, SAYS_V2 = "logpeek 1.0.0 (un)", "logpeek 1.0.1 (deux)"


def entry(name: str, data: bytes = b"", kind: bytes = tarfile.REGTYPE, **fields) -> tuple:
    info = tarfile.TarInfo(name)
    info.type, info.size = kind, len(data)
    for key, value in fields.items():
        setattr(info, key, value)
    return info, data


def archive(files: dict, *extra, sha: str = NEW, comment: "str | None" = None, first=()) -> bytes:
    """Archive au format de codeload ; ``extra`` ajoute des entrées hostiles."""
    out, top = io.BytesIO(), f"logpeek-{sha}"
    entries = [*first, entry(top, kind=tarfile.DIRTYPE), entry(f"{top}/README.md", b"# logpeek\n"),
               *(entry(f"{top}/{rel}", data) for rel, data in files.items()), *extra]
    headers = {"comment": sha if comment is None else comment}
    with tarfile.open(fileobj=out, mode="w:gz", compresslevel=1, pax_headers=headers) as tar:
        for info, data in entries:
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def write_tree(root: str, files: dict) -> None:
    for rel, data in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        os.chmod(path, 0o755 if rel == "bin/logpeek" else 0o644)


def read_tree(root: str, names: list) -> dict:
    files = {}
    for rel in names:
        with open(os.path.join(root, rel), "rb") as fh:
            files[rel] = fh.read()
    return files


def snapshot(root: str) -> dict:
    """Tout ce qui existe sous ``root`` (hors ``__pycache__`` et verrou) : contenu, droits, liens."""
    found = {}
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in dirs + files:
            path = os.path.join(folder, name)
            rel = os.path.relpath(path, root)
            if os.path.islink(path):
                found[rel] = os.readlink(path)
            elif os.path.isfile(path) and name != ".lock":
                with open(path, "rb") as fh:
                    found[rel] = (oct(os.stat(path).st_mode), fh.read())
    return found


def flat_install(base: str, files: dict = V1, revision: "str | None" = OLD) -> str:
    """Installation « à plat », telle que la posait l'ancien install.sh ; rend le préfixe."""
    prefix = os.path.join(base, "local")
    share = os.path.join(prefix, "share", "logpeek")
    write_tree(share, files | ({"logpeek/.revision": f"{revision}\n".encode()} if revision else {}))
    os.makedirs(os.path.join(prefix, "bin"))
    os.symlink(os.path.join(share, "bin", "logpeek"), os.path.join(prefix, "bin", "logpeek"))
    write_tree(prefix, {"bin/autre": b"outil tiers\n", "share/logpeek/rapport.html": b"a moi\n",
                        "share/logpeek/logpeek/notes.txt": b"a moi aussi\n"})
    return prefix


USER_FILES = ("bin/autre", "share/logpeek/rapport.html", "share/logpeek/logpeek/notes.txt")


def version_of(prefix: str) -> str:
    proc = subprocess.run([os.path.join(prefix, "bin", "logpeek"), "--version"], capture_output=True, text=True,
                          timeout=30, stdin=subprocess.DEVNULL)
    return proc.stdout.strip() if proc.returncode == 0 else f"CASSÉ : {proc.stderr.strip()[-200:]}"


def leftovers(prefix: str) -> list:
    versions = os.path.join(prefix, "share", "logpeek", "versions")
    names = [os.path.join("bin", n) for n in os.listdir(os.path.join(prefix, "bin")) if n.startswith(".")]
    if os.path.isdir(versions):
        names += [n for n in os.listdir(versions) if n.startswith(".")]
    return names


@functools.lru_cache(maxsize=1)
def tool() -> str:
    """Copie du dépôt sans ``.git`` : depuis un clone, ``logpeek update`` refuse de travailler."""
    base = tempfile.mkdtemp(prefix="logpeek-tests-")
    unittest.addModuleCleanup(_forget_tool, base)
    skip = shutil.ignore_patterns("__pycache__")
    for name in ("logpeek", "bin"):
        shutil.copytree(os.path.join(ROOT, name), os.path.join(base, name), ignore=skip)
    shutil.copy2(os.path.join(ROOT, "install.sh"), base)
    return base


def _forget_tool(base: str) -> None:
    tool.cache_clear()
    shutil.rmtree(base, ignore_errors=True)


class Driver:
    """``logpeek update`` dans un vrai processus, GitHub remplacé par des fichiers locaux.

    ``at`` = numéro de l'opération disque (ou du verrou, ou du processus d'essai) juste avant laquelle agir :
    envoyer ``sig`` au processus, ou s'arrêter en attendant une ligne sur l'entrée (``sig="PAUSE"``).
    """

    def __init__(self, prefix: str, *args: str, data: "bytes | None" = None, at: int = 0, sig: str = "",
                 relation: str = "ahead", env: "dict | None" = None, call: str = "update", total: float = 0,
                 encoding: str = "utf-8"):
        self.prefix = prefix
        payload = os.path.join(os.path.dirname(prefix), f"archive-{NEW}.tgz")
        os.makedirs(os.path.dirname(prefix), exist_ok=True)
        if data is not None or not os.path.exists(payload):
            with open(payload, "wb") as fh:
                fh.write(archive(V2) if data is None else data)
        settings = {"LOGPEEK_PREFIX": prefix, "HOME": os.path.dirname(prefix), "XDG_CACHE_HOME": CACHE, "LAB_TOOL": tool(), "LAB_ARCHIVE": payload,
                    "LAB_AT": str(at), "LAB_SIG": sig, "LAB_RELATION": relation, "LAB_CALL": call,
                    "LAB_TOTAL": str(total)}
        self.proc = subprocess.Popen([sys.executable, "-B", DRIVER, *args], env={**os.environ, **settings, **(env or {})},
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding=encoding)

    def wait_pause(self) -> None:
        for line in self.proc.stderr:
            if line.startswith("PAUSE"):
                return
        raise AssertionError("le pilote n'a pas atteint l'étape voulue")

    def finish(self) -> "Driver":
        self.out, self.err = self.proc.communicate(timeout=180)
        self.code = self.proc.returncode
        marks = [line for line in self.err.splitlines() if line.startswith(("AT ", "EVENTS ", "RSS "))]
        self.err = "\n".join(line for line in self.err.splitlines() if line not in marks)
        self.at = next((m[3:] for m in marks if m.startswith("AT ")), None)
        self.events = next((int(m[7:]) for m in marks if m.startswith("EVENTS ")), None)
        self.rss_mb = next((int(m[4:]) for m in marks if m.startswith("RSS ")), None)
        return self


def drive(prefix: str, *args: str, **options) -> Driver:
    return Driver(prefix, *args, **options).finish()


# --- faux GitHub ------------------------------------------------------------------------------

@functools.lru_cache(maxsize=1)
def certificates() -> str:
    """Dossier contenant une autorité de labo, un certificat pour GitHub et un pour un autre hôte."""
    if not shutil.which("openssl"):
        raise unittest.SkipTest("openssl requis pour générer les certificats de labo")
    base = tempfile.mkdtemp(prefix="logpeek-ca-")
    unittest.addModuleCleanup(lambda: (certificates.cache_clear(), shutil.rmtree(base, ignore_errors=True)))

    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=base, check=True, capture_output=True, timeout=30)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
            "-subj", "/CN=labo", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign")
    hosts = {"github": "DNS:github.com,DNS:codeload.github.com,DNS:api.github.com", "other": "DNS:autre.test"}
    for name, names in hosts.items():
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr",
                "-subj", "/CN=labo")
        with open(os.path.join(base, "ext"), "w") as fh:
            fh.write(f"subjectAltName={names}\n")
        openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                "-days", "2", "-out", f"{name}.pem", "-extfile", "ext")
    return base


def refs(sha: str, branch: str = "main") -> bytes:
    def pkt(line: bytes) -> bytes:
        return b"%04x" % (len(line) + 4) + line
    return (pkt(b"# service=git-upload-pack\n") + b"0000" + pkt(f"{sha} HEAD\0caps\n".encode())
            + pkt(f"{sha} refs/heads/{branch}\n".encode()) + b"0000")


class FakeGitHub:
    """github.com, api et codeload derrière un proxy CONNECT : logpeek suit son vrai chemin HTTPS."""

    def __init__(self, data: bytes = b"", *, sha: str = NEW, relation: str = "ahead", cert: str = "github"):
        self.data, self.sha, self.relation, self.hits, self.mode = data, sha, relation, [], ""
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(os.path.join(certificates(), f"{cert}.pem"),
                                     os.path.join(certificates(), f"{cert}.key"))
        self.server = socket.create_server(("127.0.0.1", 0))
        self.env = {"HTTPS_PROXY": f"http://127.0.0.1:{self.server.getsockname()[1]}",
                    "https_proxy": f"http://127.0.0.1:{self.server.getsockname()[1]}",
                    "NO_PROXY": "", "no_proxy": "", "SSL_CERT_FILE": os.path.join(certificates(), "ca.pem")}
        self.closing = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.closing.set()
        with contextlib.suppress(OSError):
            self.server.shutdown(socket.SHUT_RDWR)  # réveille accept()
        self.server.close()

    def _serve(self):
        with contextlib.suppress(OSError):
            while True:
                conn, _addr = self.server.accept()
                threading.Thread(target=self._client, args=(conn,), daemon=True).start()

    @staticmethod
    def _request(conn) -> str:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        return data.split(b"\r\n", 1)[0].decode("latin-1")

    def _client(self, conn):
        with contextlib.suppress(OSError, ssl.SSLError), conn:
            first = self._request(conn)
            if not first.startswith("CONNECT"):  # requête en clair passée par le proxy
                self.hits.append(first)
                return
            conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
            with self.context.wrap_socket(conn, server_side=True) as tls:
                line = self._request(tls)
                self.hits.append(first.split()[1] + " " + line)
                self._answer(tls, line.split()[1])
                with contextlib.suppress(OSError):
                    tls.unwrap()

    def _drip(self, tls, data: bytes):
        for i in range(len(data)):
            if self.closing.wait(0.2):
                return
            tls.sendall(data[i:i + 1])

    def _answer(self, tls, path: str):
        def send(body: bytes, status: str = "200 OK", length: "int | None" = None, extra: str = ""):
            size = len(body) if length is None else length
            tls.sendall(f"HTTP/1.0 {status}\r\nContent-Length: {size}\r\n{extra}\r\n".encode() + body)
        if "info/refs" in path:
            return send(refs(self.sha))
        if "/compare/" in path:
            if self.relation.isdigit():
                return send(b"{}", f"{self.relation} Refus")
            return send(b'{"status": "%s"}' % self.relation.encode())
        if self.mode == "header-drip":
            return self._drip(tls, b"HTTP/1.0 200 OK\r\nX-Lent: " + b"x" * 5000)
        if self.mode == "body-drip":
            tls.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
            return self._drip(tls, b"x" * 5000)
        if self.mode == "hang":
            return self.closing.wait(60)
        if self.mode == "truncated":
            return send(self.data[:len(self.data) // 2], length=len(self.data))
        if self.mode == "endless":
            tls.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
            while not self.closing.is_set():
                tls.sendall(bytes(65536))
        if self.mode.startswith("redirect:"):
            return send(b"", "302 Found", extra=f"Location: {self.mode[9:]}\r\n")
        return send(self.data)


def wait_until(condition, seconds: float = 90.0) -> None:
    end = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > end:
            raise AssertionError("délai de test dépassé")
        time.sleep(0.01)
