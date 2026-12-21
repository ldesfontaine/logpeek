"""Désinstallation : retire exactement ce que ``install.sh`` et logpeek créent, et rien d'autre.

install.sh crée sous ``$LOGPEEK_PREFIX`` (défaut ``$HOME/.local``) :
- ``share/logpeek/``        (copie du paquet + ``bin/logpeek``)
- ``bin/logpeek``           (lien symbolique vers ``share/logpeek/bin/logpeek``)

À l'usage, logpeek crée ``~/.cache/logpeek`` (bases de filtres, supprimées à la sortie) : le dossier est retiré s'il
est vide, donc jamais sous les pieds d'une instance encore en cours.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys

EXIT_USAGE = 64


def prefix() -> str:
    value = os.environ.get("LOGPEEK_PREFIX") or os.path.join(os.path.expanduser("~"), ".local")
    return os.path.abspath(value)


def plan(base: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Retourne ([(action, chemin)], avertissements). Refuse tout chemin hors de ses emplacements."""
    share, link = os.path.join(base, "share", "logpeek"), os.path.join(base, "bin", "logpeek")
    actions: list[tuple[str, str]] = []
    warnings: list[str] = []
    if os.path.islink(link):
        if os.path.realpath(link) == os.path.realpath(os.path.join(share, "bin", "logpeek")):
            actions.append(("lien", link))
        else:
            warnings.append(f"{link} ne pointe pas vers {share}/bin/logpeek : ignoré")
    elif os.path.lexists(link):
        warnings.append(f"{link} n'est pas un lien créé par install.sh : ignoré")
    if os.path.islink(share):
        warnings.append(f"{share} est un lien symbolique : ignoré")
    elif os.path.isdir(share):
        if os.path.isfile(os.path.join(share, "bin", "logpeek")) and os.path.isdir(os.path.join(share, "logpeek")):
            actions.append(("dossier", share))
        else:
            warnings.append(f"{share} ne ressemble pas à une installation logpeek : ignoré")
    return actions, warnings


def _rmdir_if_empty(path: str) -> None:
    try:
        os.rmdir(path)
    except OSError:
        pass


def _clean_cache() -> None:
    from .facets import FacetsUnavailable, cache_root, sweep_orphans
    try:
        root = cache_root()
    except FacetsUnavailable:
        return
    if os.path.isdir(root) and not os.path.islink(root):
        sweep_orphans(root)  # bases d'un processus tué ; celles d'un logpeek vivant restent
        _rmdir_if_empty(root)
        if os.path.dirname(root) == os.path.join(os.path.expanduser("~"), ".cache"):
            _rmdir_if_empty(os.path.dirname(root))


def uninstall(assume_yes: bool, stdin=None, out=None, err=None) -> int:
    stdin, out, err = stdin or sys.stdin, out or sys.stdout, err or sys.stderr
    base = prefix()
    if base == os.path.sep or os.path.dirname(base) == base:
        print("logpeek : préfixe invalide, désinstallation refusée.", file=err)
        return EXIT_USAGE
    actions, warnings = plan(base)
    for w in warnings:
        print(f"logpeek : {w}", file=err)
    if not actions:
        print(f"logpeek : aucune installation trouvée sous {base}.", file=out)
        return 0 if not warnings else 1
    print("logpeek va supprimer :", file=out)
    for kind, path in actions:
        print(f"  {path}  ({kind})", file=out)
    if not assume_yes:
        out.write("Continuer ? [o/N] ")
        out.flush()
        if stdin.readline().strip().lower() not in ("o", "oui", "y", "yes"):
            print("Annulé.", file=out)
            return 1
    for kind, path in actions:
        if kind == "lien":
            os.unlink(path)
        else:
            shutil.rmtree(path)
    for sub in ("bin", "share"):  # dossiers créés par install.sh, retirés seulement s'ils sont vides
        _rmdir_if_empty(os.path.join(base, sub))
    if base == os.path.join(os.path.expanduser("~"), ".local"):  # préfixe par défaut ; un préfixe choisi est gardé
        _rmdir_if_empty(base)
    _clean_cache()
    print("logpeek désinstallé.", file=out)
    return 0


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="logpeek uninstall", description="Supprime ce que install.sh a installé.")
    p.add_argument("-y", "--yes", action="store_true", help="ne pas demander de confirmation")
    p.add_argument("--uninstall", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("command", nargs="?", choices=["uninstall"], help=argparse.SUPPRESS)
    args = p.parse_args(argv)
    return uninstall(args.yes)
