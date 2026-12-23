"""Désinstallation : retire exactement ce que ``install.sh``, ``logpeek update`` et logpeek créent, et rien d'autre.

Sous ``$LOGPEEK_PREFIX`` (défaut ``$HOME/.local``) : ``bin/logpeek`` et ``share/logpeek/``, dans la disposition à
versions comme dans l'ancienne « à plat » (voir ``layout``).

À l'usage, logpeek crée ``~/.cache/logpeek`` (bases de filtres, supprimées à la sortie) : le dossier est retiré s'il
est vide, donc jamais sous les pieds d'une instance encore en cours.
"""

from __future__ import annotations

import argparse
import os
import sys

# Tout est chargé avant l'effacement : ensuite, ces fichiers n'existent plus.
from .facets import FacetsUnavailable, cache_root, sweep_orphans
from .layout import FILES, LOCK, STAGE_DIR, VERSION_DIR, Place, UpdateError, explain, listdir, running_place

EXIT_USAGE = 64


def prefix() -> str:
    """``LOGPEEK_PREFIX``, sinon l'installation du logpeek lancé, sinon ``~/.local`` (lancé depuis un clone)."""
    value = os.environ.get("LOGPEEK_PREFIX")
    if not value:
        place = running_place()
        value = place.prefix if place else os.path.join(os.path.expanduser("~"), ".local")
    return os.path.abspath(value)


def plan(base: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Retourne ([(action, chemin)], avertissements). ``Place.remove_all`` revérifie tout sous verrou."""
    place = Place(base)
    share, link = place.share, place.link
    actions: list[tuple[str, str]] = []
    warnings: list[str] = []
    if place.link_name():
        actions.append(("lien", link))
    elif os.path.islink(link):
        warnings.append(f"{link} ne pointe pas vers {share} : ignoré")
    elif os.path.lexists(link):
        warnings.append(f"{link} n'est pas un lien créé par install.sh : ignoré")
    found = sorted({os.path.join(share, rel.split("/")[0]) for rel in place.flat_files()})
    for name in [] if os.path.islink(place.versions) else listdir(place.versions):
        path = os.path.join(place.versions, name)
        if not os.path.islink(path) and (STAGE_DIR.fullmatch(name) or VERSION_DIR.fullmatch(name)
                                         and os.path.isfile(os.path.join(path, FILES))):
            found.append(path)
    if not found and os.path.isfile(os.path.join(share, LOCK)):
        found.append(os.path.join(share, LOCK))  # reste d'une première installation interrompue
    if not found and not os.path.islink(share) and os.path.isdir(share) and not os.listdir(share):
        found.append(share)  # désinstallation coupée juste avant la fin
    actions += [("installation", path) for path in found]
    if not found and os.path.isdir(share):
        warnings.append(f"{share} ne ressemble pas à une installation logpeek : ignoré")
    return actions, warnings


def _rmdir_if_empty(path: str) -> None:
    try:
        os.rmdir(path)
    except OSError:
        pass


def _clean_cache() -> None:
    try:
        root = cache_root()
    except FacetsUnavailable:
        return
    if os.path.isdir(root) and not os.path.islink(root):
        sweep_orphans(root)  # bases d'un processus tué ; celles d'un logpeek vivant restent
        _rmdir_if_empty(root)
        if os.path.dirname(root) == os.path.join(os.path.expanduser("~"), ".cache"):
            _rmdir_if_empty(os.path.dirname(root))


def _remove(base: str) -> None:
    """Sous verrou, ``remove_all`` revérifie tout : un fichier posé à la place du lien pendant la question reste."""
    place = Place(base)
    with place.lock():
        place.remove_all()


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
        return 1 if os.path.lexists(Place(base).link) else 0  # une commande étrangère : le signaler
    print("logpeek va supprimer :", file=out)
    for kind, path in actions:
        print(f"  {path}  ({kind})", file=out)
    if not assume_yes:
        out.write("Continuer ? [o/N] ")
        out.flush()
        if stdin.readline().strip().lower() not in ("o", "oui", "y", "yes"):
            print("Annulé.", file=out)
            return 1
    _clean_cache()  # d'abord : la base de filtres contient des lignes de log ; coupé ensuite, relancer reste possible
    try:
        _remove(base)
    except (UpdateError, OSError) as exc:
        print(f"logpeek : {exc if isinstance(exc, UpdateError) else explain(exc)}", file=err)
        return 1
    left = plan(base)[0]
    if left:
        print(f"logpeek : impossible d'effacer {left[0][1]} : vérifie ses droits, puis relance", file=err)
        return 1
    for sub in ("bin", "share"):  # dossiers créés par install.sh, retirés seulement s'ils sont vides
        _rmdir_if_empty(os.path.join(base, sub))
    if base == os.path.join(os.path.expanduser("~"), ".local"):  # préfixe par défaut ; un préfixe choisi est gardé
        _rmdir_if_empty(base)
    print("logpeek désinstallé.", file=out)
    place = Place(base)
    if os.path.islink(place.share) and place.has_flat():
        print(f"Conservé : {place.share} est un lien, logpeek ne peut pas prouver que logpeek/ et bin/ y sont à lui",
              file=out)
    elif os.path.isdir(place.share):
        print(f"Conservé, car ces fichiers ne viennent pas de logpeek : {place.share}", file=out)
    return 0


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="logpeek uninstall", description="Supprime ce que install.sh a installé.")
    p.add_argument("-y", "--yes", action="store_true", help="ne pas demander de confirmation")
    p.add_argument("--uninstall", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("command", nargs="?", choices=["uninstall"], help=argparse.SUPPRESS)
    args = p.parse_args(argv)
    return uninstall(args.yes)
