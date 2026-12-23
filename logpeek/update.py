"""``logpeek update`` : installe la branche main de ldesfontaine/logpeek, téléchargée en HTTPS vérifié.

Un seul mode, pour une installation posée par install.sh. Depuis un clone git, rien n'est modifié :
la commande ``git pull`` à lancer est affichée. La mise en service est dans ``layout``.
"""

from __future__ import annotations

import gzip
import http.client
import io
import json
import os
import shlex
import ssl
import sys
import tarfile
import urllib.error
import urllib.request
import zlib
from urllib.parse import urlsplit

from . import __version__
from .layout import (FLAT, REVISION, SHA, Guard, Place, UpdateError, clean, explain, own_root, read_revision, read_version,
                     running_place, say, self_test_passed, supervised, write_file)

REPO = "ldesfontaine/logpeek"
BRANCH = "main"
EXIT_USAGE = 64

SOCKET_TIMEOUT = 15.0
MAX_REFS_BYTES = 1024 * 1024
MAX_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_EXTRACTED_BYTES = 50 * 1024 * 1024  # tout ce qui sort de la décompression, en-têtes compris
MAX_HEADER_BYTES = 64 * 1024            # un en-tête PAX ; ceux de git font moins de 1 Ko
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_ENTRIES = 1000

HELP = f"""usage : logpeek update [--check] [--force]

Met à jour logpeek depuis la branche {BRANCH} de {REPO} (HTTPS uniquement).
  --check   dit si une mise à jour est disponible, sans rien modifier
  --force   installe {BRANCH} même si la version installée est plus récente, a divergé ou est inconnue"""

# Seul « available » autorise l'installation sans --force.
STATES = {
    "uptodate": "à jour",
    "available": "{latest} disponible",
    "newer": "plus récente que {branch} ({latest}) : rien à installer",
    "diverged": "elle contient des commits absents de {branch} ({latest})",
    "unpublished": "son commit est inconnu de GitHub, impossible de la situer par rapport à {branch} ({latest})",
    "unknown": "commit d'origine inconnu (copie modifiée ou installée sans git), "
               "impossible de la situer par rapport à {branch} ({latest})",
}


# --- réseau -----------------------------------------------------------------------------------

class HttpStatus(UpdateError):
    def __init__(self, code: int):
        super().__init__(f"le serveur distant a répondu HTTP {code}")
        self.code = code


def refs_url() -> str:
    return f"https://github.com/{REPO}.git/info/refs?service=git-upload-pack"


def archive_url(sha: str) -> str:
    return f"https://codeload.github.com/{REPO}/tar.gz/{sha}"


def compare_url(base: str, head: str) -> str:
    # Page 2 : même verdict, sans la liste des fichiers modifiés ni leurs différences.
    return f"https://api.github.com/repos/{REPO}/compare/{base}...{head}?per_page=1&page=2"


class _GitHubRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(newurl)
        if target.scheme != "https" or not f".{target.hostname}".endswith(".github.com"):
            fp.close()
            raise UpdateError("redirection hors HTTPS refusée" if target.scheme != "https" else
                              "redirection hors de github.com refusée")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def fetch_bytes(url: str, *, limit: int = MAX_ARCHIVE_BYTES, timeout: float = SOCKET_TIMEOUT) -> bytes:
    """Télécharge en HTTPS vérifié, taille bornée."""
    if urlsplit(url).scheme != "https":
        raise UpdateError(f"URL hors HTTPS refusée : {url}")
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_ssl_context()), _GitHubRedirects)
    request = urllib.request.Request(url, headers={"Accept": "*/*", "User-Agent": f"logpeek-updater/{__version__}"})
    try:
        with opener.open(request, timeout=timeout) as response:
            body = bytearray()
            while chunk := response.read(65536):
                body += chunk
                if len(body) > limit:
                    raise UpdateError("réponse distante trop volumineuse")
            declared = (response.headers.get("Content-Length") or "").strip()
            if declared.isdecimal() and len(body) != int(declared):
                raise UpdateError("téléchargement interrompu avant la fin")
            return bytes(body)
    except urllib.error.HTTPError as exc:
        raise HttpStatus(exc.code) from exc
    except (OSError, http.client.HTTPException) as exc:
        reason = getattr(exc, "reason", None)
        cause = reason if isinstance(reason, BaseException) else exc
        kind = "certificat TLS refusé" if isinstance(cause, ssl.SSLCertVerificationError) else "réseau indisponible"
        raise UpdateError(f"{kind} : {clean(str(cause) or type(cause).__name__)}") from exc


def _fetch(guard: Guard, url: str, limit: int) -> bytes:
    return guard.call(lambda: fetch_bytes(url, limit=limit))


def parse_branch_sha(payload: bytes, branch: str = BRANCH) -> str:
    """Commit de ``refs/heads/<branch>`` dans la réponse ``info/refs`` de git."""
    target, pos = f"refs/heads/{branch}", 0
    while pos + 4 <= len(payload):
        try:
            size = int(payload[pos:pos + 4], 16)
        except ValueError as exc:
            raise UpdateError("réponse distante invalide (références git illisibles)") from exc
        if size == 0:
            pos += 4
            continue
        if size < 4 or pos + size > len(payload):
            raise UpdateError("réponse distante incomplète (références git tronquées)")
        line = payload[pos + 4:pos + size].split(b"\0", 1)[0].decode("ascii", "replace").rstrip("\r\n")
        pos += size
        sha, _space, ref = line.partition(" ")
        if ref == target:
            if not SHA.fullmatch(sha):
                raise UpdateError("réponse distante invalide (identifiant de commit)")
            return sha
    raise UpdateError(f"branche {branch} introuvable sur le dépôt distant")


def relation(installed: str | None, latest: str, guard: Guard) -> str:
    """Situe la version installée par rapport à main ; dans le doute, jamais « available »."""
    if installed is None:
        return "unknown"
    if installed == latest:
        return "uptodate"
    try:
        answer = json.loads(_fetch(guard, compare_url(installed, latest), MAX_REFS_BYTES))
        status = answer["status"]
    except HttpStatus as exc:
        if exc.code == 404:
            return "unpublished"
        limited = " (limite de requêtes anonymes : réessaie dans une heure)" if exc.code in (403, 429) else ""
        raise UpdateError(f"comparaison avec {BRANCH} impossible, GitHub a répondu HTTP {exc.code}{limited}") from exc
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise UpdateError(f"comparaison avec {BRANCH} impossible, réponse illisible") from exc
    states = {"ahead": "available", "behind": "newer", "identical": "uptodate", "diverged": "diverged"}
    if not isinstance(status, str) or status not in states:
        raise UpdateError(f"comparaison avec {BRANCH} impossible, réponse inattendue")
    return states[status]


# --- archive ----------------------------------------------------------------------------------

class _Bounded:
    """Lecture séquentielle de l'archive décompressée, sans jamais dépasser la limite totale."""

    def __init__(self, data: bytes, guard: Guard):
        self.stream, self.guard, self.total = gzip.GzipFile(fileobj=io.BytesIO(data)), guard, 0

    def _chunk(self, size: int) -> bytes:
        self.guard.check()
        chunk = self.stream.read(min(65536, size))
        self.total += len(chunk)
        if self.total > MAX_EXTRACTED_BYTES:
            raise UpdateError("archive refusée : taille décompressée excessive")
        return chunk

    def read(self, size: int) -> bytes:
        out = bytearray()
        while len(out) < size:
            chunk = self._chunk(size - len(out))
            if not chunk:
                raise UpdateError("archive incomplète ou corrompue")
            out += chunk
        return bytes(out)

    def finish(self) -> None:
        """Va jusqu'au bout : c'est là que gzip contrôle la somme de l'ensemble."""
        while self._chunk(65536):
            pass


def _pax(data: bytes) -> dict[str, str]:
    values = {}
    while data:
        length, _space, _rest = data.partition(b" ")
        if not length.isdigit() or len(length) > 9 or not len(length) + 2 < int(length) <= len(data):
            raise UpdateError("archive refusée : en-tête étendu invalide")
        key, equal, value = data[len(length) + 1:int(length)].partition(b"=")
        if not equal or not value.endswith(b"\n"):
            raise UpdateError("archive refusée : en-tête étendu invalide")
        values[key.decode("utf-8", "replace")] = value[:-1].decode("utf-8", "replace")
        data = data[int(length):]
    if "size" in values or any(key.startswith("GNU.") for key in values):
        raise UpdateError("archive refusée : en-tête étendu non pris en charge")
    return values


def _relative_parts(name: str, top: str) -> list[str]:
    parts = name.split("/")
    if parts[0] != top or any(p in ("", ".", "..") or "\\" in p or ":" in p or not p.isprintable() for p in parts):
        raise UpdateError(f"entrée d'archive refusée : {clean(name)[:200]}")
    return parts[1:]


def _wanted(parts: list[str]) -> bool:
    if parts[:2] == REVISION.split("/") or "__pycache__" in parts or "".join(parts[-1:]).endswith(".pyc"):
        return False
    return parts == ["bin", "logpeek"] or parts[:1] == ["logpeek"]


def extract_archive(data: bytes, sha: str, dest: str, guard: Guard, *, write=write_file) -> None:
    """Écrit ``logpeek/`` et ``bin/logpeek`` dans ``dest``. Seuls fichiers et dossiers ordinaires sont admis.

    Lecture en flux avec ``TarInfo.frombuf`` : ``tarfile.open`` charge un en-tête PAX entier en mémoire,
    quelle que soit la taille qu'il annonce.
    """
    stream, top, path, entries = _Bounded(data, guard), f"logpeek-{sha}", None, 0
    try:
        while (block := stream.read(tarfile.BLOCKSIZE)) != bytes(tarfile.BLOCKSIZE):
            entries += 1
            if entries > MAX_ENTRIES:
                raise UpdateError("archive refusée : trop d'entrées")
            info = tarfile.TarInfo.frombuf(block, "utf-8", "surrogateescape")
            extended = info.type in (tarfile.XHDTYPE, tarfile.XGLTYPE)
            if info.size < 0 or extended and info.size > MAX_HEADER_BYTES:
                raise UpdateError("archive refusée : en-tête étendu trop volumineux")
            if info.size > MAX_FILE_BYTES:
                raise UpdateError(f"archive refusée : fichier trop volumineux, {clean(info.name)[:200]}")
            padding = -info.size % tarfile.BLOCKSIZE
            if extended:
                values = _pax(stream.read(info.size))
                stream.read(padding)
                if info.type == tarfile.XHDTYPE:
                    path = values.get("path")
                elif values.get("comment", sha) != sha:  # git y inscrit le commit archivé
                    raise UpdateError("archive refusée : elle ne correspond pas au commit demandé")
                continue
            name, path = path or info.name, None
            if info.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
                raise UpdateError(f"entrée d'archive refusée : {clean(name)[:200]}")
            is_dir = info.type == tarfile.DIRTYPE
            parts = _relative_parts(name.rstrip("/") if is_dir else name, top)
            content = stream.read(info.size)
            stream.read(padding)
            if not is_dir and _wanted(parts):
                try:
                    write(dest, "/".join(parts), content)
                except (FileExistsError, NotADirectoryError, IsADirectoryError) as exc:
                    raise UpdateError(f"archive refusée : entrée en double, {clean(name)[:200]}") from exc
        stream.finish()
    except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile) as exc:
        raise UpdateError("archive incomplète ou corrompue") from exc


# --- commande ---------------------------------------------------------------------------------

def locate() -> Place:
    """Installation à mettre à jour : ``LOGPEEK_PREFIX`` si défini, sinon celle du logpeek lancé."""
    own = own_root()
    if os.path.lexists(os.path.join(own, ".git")):
        raise UpdateError("lancé depuis un clone git, rien n'a été modifié. Pour le mettre à jour : "
                          f"git -C {shlex.quote(own)} pull --ff-only")
    place = Place(os.environ["LOGPEEK_PREFIX"]) if os.environ.get("LOGPEEK_PREFIX") else running_place()
    if place is None:
        raise UpdateError(f"ce logpeek n'a pas été posé par install.sh ({own}) : rien n'a été modifié")
    return place


def check(place: Place, guard: Guard, *, force: bool = False) -> tuple[str, str]:
    """Affiche où en est la version en service ; rend son état et le commit de main. N'écrit rien."""
    root = place.root(place.current_name() or FLAT)
    installed = read_revision(root)
    latest = parse_branch_sha(_fetch(guard, refs_url(), MAX_REFS_BYTES))
    state = "available" if force else relation(installed, latest, guard)
    commit = f" ({installed[:7]})" if installed else ""
    detail = STATES[state].format(latest=latest[:7], branch=BRANCH)
    say(f"version installée : {read_version(root) or '?'}{commit} · {detail}")
    return state, latest


_TRIAL_LOGPEEK = {
    "bin/logpeek": b"""#!/usr/bin/env python3
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
from logpeek.__main__ import main
main()
""",
    "logpeek/__main__.py": b"""import sys
from . import __version__
def main():
    print("%s" if "--self-test" in sys.argv else "logpeek " + __version__)
if __name__ == "__main__":
    main()
""" % self_test_passed("2").encode(),
}


def self_test(folder: str) -> int:
    """``logpeek update --self-test DOSSIER`` : lancé par la version en service avant de basculer sur celle-ci.

    Prouve que cette version lit un log, le montre au terminal, en JSON et dans sa page locale (``trial``), et sait se
    remettre à jour : une vraie mise à jour d'un logpeek minuscule. Rien ne sort de 127.0.0.1 ni de ``DOSSIER`` ; il ne
    doit pas exister et l'appelant l'efface.
    """
    global fetch_bytes
    try:
        os.mkdir(folder)
    except FileExistsError:
        raise UpdateError(f"{folder} existe déjà : l'essai demande un dossier à créer") from None
    except (OSError, ValueError) as exc:
        raise UpdateError(f"dossier d'essai impossible à créer : {folder or 'nom vide'} ({explain(exc)})") from None
    from . import trial
    wrong = trial.problem(folder)
    if wrong:
        raise UpdateError(f"essai raté ({wrong})")
    os.environ.update(LOGPEEK_PREFIX=folder, no_proxy="*")
    try:
        fetch_bytes("https://127.0.0.1:1/", timeout=2)
    except UpdateError:
        pass  # échec attendu : le chemin TLS se construit, sans rien contacter

    old, new = "a" * 40, "b" * 40
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        for rel, data in (*_TRIAL_LOGPEEK.items(), ("logpeek/__init__.py", b'__version__ = "2"\n')):
            info = tarfile.TarInfo(f"logpeek-{new}/{rel}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    ref = f"{new} refs/heads/{BRANCH}\n".encode()
    answers = {refs_url(): b"%04x" % (len(ref) + 4) + ref, compare_url(old, new): b'{"status": "ahead"}',
               archive_url(new): archive.getvalue()}
    fetch_bytes = lambda url, **_options: answers[url]  # noqa: E731

    place = Place(folder)
    os.makedirs(place.bin_dir)
    os.makedirs(place.share)
    for rel, data in {**_TRIAL_LOGPEEK, "logpeek/__init__.py": b'__version__ = "1"\n', REVISION: old.encode()}.items():
        write_file(place.share, rel, data)
    os.symlink(os.path.join(place.share, "bin", "logpeek"), place.link)
    code = update_place(place, Guard(), force=False)
    if code or place.describe() != f"logpeek 2 ({new[:7]})":
        raise UpdateError("la mise à jour d'essai a échoué")
    say(self_test_passed(__version__))
    return 0


def update_place(place: Place, guard: Guard, *, force: bool) -> int:
    def update() -> int:
        state, sha = check(place, guard, force=force)
        if state in ("uptodate", "newer"):
            return 0
        if state != "available":
            raise UpdateError(f"rien n'a été modifié. Pour installer {BRANCH} quand même : logpeek update --force")
        say(f"  téléchargement de {sha[:7]}")
        data = _fetch(guard, archive_url(sha), MAX_ARCHIVE_BYTES)
        say("  extraction et démarrage d'essai")
        stage = place.stage()
        extract_archive(data, sha, stage, guard, write=place.write)
        version = place.activate(stage, sha, guard)
        say(f"✓ logpeek {version} installé ({sha[:7]})")
        return 0

    return supervised(place, guard, update, existing=True)


def run(args: list[str]) -> int:
    if len(args) == 2 and args[0] == "--self-test":
        try:
            return self_test(args[1])
        except UpdateError as exc:
            say(f"logpeek : {exc}", sys.stderr)
            return 1
    if any(arg in ("--help", "-h") for arg in args):
        print(HELP)
        return 0
    for arg in args:
        if arg not in ("--check", "--force"):
            say(f"logpeek update : option inconnue : {arg}", sys.stderr)
            return EXIT_USAGE
    guard = Guard()
    try:
        place = locate()
    except UpdateError as exc:
        say(f"logpeek : {exc}", sys.stderr)
        return 1

    if "--check" in args:
        def look() -> int:
            check(place, guard)
            return 0
        return supervised(place, guard, look, existing=True, read_only=True)

    return update_place(place, guard, force="--force" in args)
