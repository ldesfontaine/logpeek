"""Interface en ligne de commande de logpeek."""

from __future__ import annotations

import argparse
import os
import re
import secrets
import shutil
import signal
import sys
import tempfile
import time
import webbrowser
from dataclasses import asdict

from . import __version__, formats, layout
from .analyzer import Aggregator, analyze
from .facets import FacetStore, FacetsUnavailable
from .parser import FormatError, clean, compile_custom, parse_iso_time
from .presence import Deserted
from .render_cli import render as render_cli
from .render_cli import render_json, use_color
from .render_html import font_css
from .render_html import render as render_html
from .server import ReportServer
from .sources import (DEFAULT_GLOB, GZ_RATIO, SSH_RATE, LoadOptions, NothingRead, SourceError, Tee, load_all, parse_source,
                      plan_sources, preflight, validate_glob)

EXIT_CODES = {"ok": 0, "info": 0, "warn": 1, "crit": 2}
EXIT_SOURCES = 3
EXIT_ABORT = 4
MB = 1024 * 1024
WARN_MB = 200  # au-delà (sur disque), ou au-delà de WARN_MB × 7,5 estimés décompressés : avertissement
MAX_BYTES = 10 * 1024 * MB  # plafond dur (estimé décompressé) en non interactif sans --yes
EXIT_USAGE = 64
DEFAULT_PORT = 7464  # hors plage éphémère

EXAMPLES = """exemples :
  logpeek                                          UI locale : démo, fichier ou serveur SSH en 1 clic
  logpeek --demo                                   incident démo (orage de bots Meta), sans toucher à la prod
  logpeek web1:/var/log/nginx/                     UI locale (127.0.0.1) sur les dernières 24 h
  logpeek web1:/var/log/nginx/ web2:/var/log/nginx/ web3:/var/log/nginx/   3 nœuds en parallèle
  logpeek ./logs/ --last 6h --cli                  logs téléchargés, sortie terminal
  zcat access.log.*.gz | logpeek - --all --json    stdin, JSON pour les scripts
  logpeek web1:/var/log/nginx/ --export rapport.html
  logpeek node1.log --check                        format, lignes lues et ignorées, alertes sans aucun nom

mettre à jour : logpeek update             dernière version de main (logpeek update --check : sans rien installer)
désinstaller : logpeek uninstall [--yes]   (retire ce que install.sh et logpeek update ont installé)
un fichier ou un dossier local nommé « update » ou « uninstall » : logpeek ./update

codes de sortie : 0 calme · 1 pic · 2 pic critique (attaque / 5xx) · 3 sources illisibles
                  4 lecture annulée (volume) · 64 usage"""


class VolumeRefused(Exception):
    """Pre-flight : lecture refusée (réponse « n » ou plafond dur dépassé)."""


_ARGPARSE_FR = (
    (re.compile(r"^unrecognized arguments: (.*)$"), "option inconnue : {0}"),
    (re.compile(r"^expected one argument$"), "valeur manquante"),
    (re.compile(r"^expected at least one argument$"), "valeur manquante"),
    (re.compile(r"^invalid choice: (.*?) \(choose from (.*)\)$"), "valeur {0} invalide (choix : {1})"),
    (re.compile(r"^not allowed with argument (.*)$"), "incompatible avec {0}"),
    (re.compile(r"^invalid (\w+) value: (.*)$"), "valeur invalide : {1}"),
    (re.compile(r"^ambiguous option: (.*?) could match (.*)$"), "option ambiguë : {0} ({1} ?)"),
    (re.compile(r"^the following arguments are required: (.*)$"), "argument manquant : {0}"),
)


def french(message: str) -> str:
    """Messages d'argparse (anglais, gettext) traduits ; ``argument --x: …`` devient ``--x : …``."""
    prefix = ""
    match = re.match(r"^argument ([^:]+): (.*)$", message, re.S)
    if match:
        prefix, message = match.group(1).split("/")[0] + " : ", match.group(2)
    for pattern, template in _ARGPARSE_FR:
        found = pattern.match(message)
        if found:
            return prefix + template.format(*found.groups())
    return prefix + message


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(EXIT_USAGE, f"logpeek : {clean(french(message), 500)}\n"
                              "  aide : logpeek -h  ·  essai sans risque : logpeek --demo\n")

    def format_help(self) -> str:
        return (super().format_help().replace("usage: ", "usage : ", 1)
                .replace("\npositional arguments:\n", "\narguments :\n").replace("\noptions:\n", "\noptions :\n"))

    def format_usage(self) -> str:
        return super().format_usage().replace("usage: ", "usage : ", 1)


def parse_duration(value: str) -> int:
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([smhdj]?)\s*", value.lower())
    if not match:
        raise argparse.ArgumentTypeError(f"durée invalide : {value!r} (ex. 30m, 6h, 2d)")
    number, unit = float(match.group(1)), match.group(2) or "h"
    seconds = int(number * {"s": 1, "m": 60, "h": 3600, "d": 86400, "j": 86400}[unit])
    if seconds <= 0:
        raise argparse.ArgumentTypeError("durée nulle")
    return seconds


def parse_since(value: str) -> int:
    text = value.strip()
    if re.fullmatch(r"\d{4}-\d\d-\d\d", text):
        text += "T00:00:00"
    try:
        ts, _ = parse_iso_time(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"date invalide : {value!r} (ex. 2026-12-19T14:00+01:00)") from None
    return ts


def _glob(value: str) -> str:
    try:
        return validate_glob(value)
    except SourceError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _factor(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        number = 0
    if not 1.5 <= number <= 50:
        raise argparse.ArgumentTypeError("facteur entre 1.5 et 50")
    return number


def parse_size(value: str) -> int:
    """``500M``, ``2G``, ``1.5G``, ``800k`` ; sans unité : octets."""
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([kmgt]?)[oib]{0,2}\s*", value.lower())
    if not match:
        raise argparse.ArgumentTypeError(f"taille invalide : {value!r} (ex. 500M, 2G)")
    return int(float(match.group(1)) * 1024 ** " kmgt".index(match.group(2) or " "))


def _positive(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        number = 0
    if number <= 0:
        raise argparse.ArgumentTypeError("entier > 0 attendu")
    return number


def _positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        number = 0
    if not number > 0:
        raise argparse.ArgumentTypeError("nombre > 0 attendu")
    return number


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="logpeek", formatter_class=argparse.RawDescriptionHelpFormatter, epilog=EXAMPLES,
                description="Analyse visuelle d'access logs Nginx/Apache/Traefik/Caddy : pics, diff pic vs avant, "
                            "commandes de vérification. Lecture seule, locale ou via SSH.")
    p.add_argument("sources", nargs="*", metavar="SOURCE",
                   help="fichier, dossier, .gz, - (stdin), hôte:/chemin ou ssh://user@hôte:port/chemin "
                        "(aucune : écran d'accueil dans le navigateur)")
    p.add_argument("--demo", action="store_true",
                   help="incident synthétique (orage meta-externalagent → 502/499), aucun log réel lu")
    when = p.add_mutually_exclusive_group()
    when.add_argument("--last", type=parse_duration, default=86400, metavar="DURÉE",
                      help="fenêtre depuis la dernière ligne lue (défaut : 24h)")
    when.add_argument("--since", type=parse_since, metavar="DATE", help="début absolu (ISO 8601)")
    when.add_argument("--all", action="store_true", help="tout lire, sans fenêtre")
    p.add_argument("--format", metavar="REGEX", help="regex à groupes nommés : ip, time, status, request …")
    p.add_argument("--format-name", choices=tuple(formats.BY_NAME), help="forcer un format connu")
    p.add_argument("--glob", type=_glob, default=DEFAULT_GLOB, help=f"fichiers d'un dossier (défaut : {DEFAULT_GLOB})")
    p.add_argument("--factor", type=_factor, default=3.0, help="seuil de pic en × médiane (défaut : 3)")
    p.add_argument("--export", metavar="FICHIER", help="écrit un rapport HTML autonome (cube figé ≤ 2 Mo)")
    p.add_argument("--export-mask-ip", action="store_true", help="export : IP tronquées en /24 (IPv4) et /48 (IPv6)")
    p.add_argument("--no-facets", action="store_true",
                   help="sans moteur de filtres SQLite (~/.cache/logpeek) : UI sur le rapport seul")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--cli", action="store_true", help="sortie terminal")
    out.add_argument("--json", action="store_true", help="sortie JSON")
    out.add_argument("--check", action="store_true",
                     help="contrôle de lecture : lignes lues, ignorées et pourquoi, alertes sans nom, mémoire, durée ; aucun contenu affiché")
    p.add_argument("--no-open", action="store_true", help="n'ouvre pas le navigateur")
    safe = p.add_argument_group("garde-fous (RAM, serveur distant)")
    safe.add_argument("--warn-mb", type=_positive_float, default=WARN_MB, metavar="MO",
                      help=f"avertit (et demande o/N) au-delà de MO sur disque ou MO × 7,5 décompressés (défaut : {WARN_MB})")
    safe.add_argument("--max-bytes", type=parse_size, default=MAX_BYTES, metavar="TAILLE",
                      help="plafond dur estimé décompressé si non interactif et sans --yes (défaut : 10G)")
    safe.add_argument("--max-lines", type=_positive, metavar="N", help="arrête la lecture après N lignes (analyse partielle)")
    safe.add_argument("--rate-limit", type=parse_size, default=SSH_RATE, metavar="DÉBIT",
                      help="débit max par lecture SSH, octets/s (défaut : 5M ; 0 = illimité)")
    safe.add_argument("-y", "--yes", action="store_true", help="ne pas demander confirmation au pre-flight")
    p.add_argument("--port", type=int, default=0, help=f"port de l'UI locale (défaut : {DEFAULT_PORT}, ou aléatoire s'il est pris)")
    p.add_argument("--version", action="version", version=f"logpeek {__version__}")
    return p


def _logs_hint(sources) -> str:
    for src in sources:
        if src.kind == "ssh":
            return src.path if src.path.rsplit("/", 1)[-1].count(".") and not src.path.endswith("/") \
                else src.path.rstrip("/") + "/access.log*"
    return "/var/log/nginx/access.log*"


def _human(n: int) -> str:
    if n >= 1024 * MB:
        return f"{n / (1024 * MB):.1f} Go".replace(".", ",")
    return f"{max(n, 0) / MB:.0f} Mo" if n >= MB else f"{max(n, 0) / 1024:.0f} Ko"


def volume_gate(pf: dict, args, *, interactive: bool, ask=None, err=None) -> bool:
    """Pre-flight : ``True`` pour lancer la lecture. Avertit sur stderr au-delà de ``--warn-mb``."""
    err = sys.stderr if err is None else err
    limit = args.warn_mb * MB
    if pf["bytes"] <= limit and pf["estimated"] <= limit * 7.5:
        return True
    gz = f", dont {pf['gz']} .gz comptés ×{GZ_RATIO}" if pf["gz"] else ""
    print(f"logpeek : volume important — {pf['files']} fichier{'s' if pf['files'] > 1 else ''}, "
          f"{_human(pf['bytes'])} sur disque, ~{_human(pf['estimated'])} décompressés estimés{gz} (au pire, "
          f"seuil --warn-mb {args.warn_mb:g}).\n  Lecture en flux : RAM bornée, mais l'analyse peut être longue ; "
          f"en SSH, lecture en nice/ionice, plafonnée à --rate-limit.", file=err)
    if args.yes:
        print("logpeek : --yes : lecture lancée.", file=err)
        return True
    if interactive:
        if ask is None:
            def ask(prompt: str) -> str:
                err.write(prompt)
                err.flush()
                return sys.stdin.readline()
        answer = ask("Continuer ? [o/N] ").strip().lower()
        return answer in ("o", "oui", "y", "yes")
    if pf["estimated"] > args.max_bytes:
        print(f"logpeek : non interactif : ~{_human(pf['estimated'])} > --max-bytes {_human(args.max_bytes)}, "
              "arrêt sans rien lire (ajouter --yes, relever --max-bytes ou réduire --glob / --last).", file=err)
        return False
    print(f"logpeek : non interactif : sous --max-bytes ({_human(args.max_bytes)}), lecture lancée.", file=err)
    return True


def _interactive(sources) -> bool:
    return (not any(s.kind == "stdin" for s in sources) and hasattr(sys.stdin, "isatty") and sys.stdin.isatty()
            and sys.stderr.isatty())


def run(args, gate: bool = True) -> dict:
    return run_with_facets(args, gate, facets=False)[0]


def run_with_facets(args, gate: bool = True, *, facets: bool = True, interactive: bool | None = None,
                    tally=None):
    """Lecture + rapport ; avec ``facets``, alimente aussi un ``FacetStore`` (en T). Retourne ``(report, store)``."""
    sources = [parse_source(s) for s in args.sources]
    if sum(s.kind == "stdin" for s in sources) > 1:
        raise SourceError("stdin (-) ne peut être donné qu'une fois")
    custom = compile_custom(args.format) if args.format else None
    options = LoadOptions(glob=args.glob, fmt=args.format_name, custom=custom,
                          last=None if (args.all or args.since) else args.last, since=args.since,
                          ssh_rate=getattr(args, "rate_limit", SSH_RATE), max_lines=getattr(args, "max_lines", None))
    plans = plan_sources(sources, options)
    pf = preflight(plans)
    if gate and not volume_gate(pf, args, interactive=_interactive(sources) if interactive is None else interactive):
        raise VolumeRefused()
    agg = Aggregator(last=options.last, since=options.since)
    store = None
    if facets:
        try:
            store = FacetStore(last=options.last, since=options.since, estimated=pf["estimated"],
                               generation=getattr(args, "_generation", 0))
        except (FacetsUnavailable, OSError) as exc:
            print(f"logpeek : filtres dynamiques désactivés ({exc if isinstance(exc, FacetsUnavailable) else 'cache illisible'}).",
                  file=sys.stderr)
    try:
        _, reports = load_all(sources, options, Tee(agg, store, tally), plans=plans)
    except BaseException:
        if store is not None:
            store.close()
        raise
    if store is not None:
        store.finish()
    if any(r.truncated for r in reports):
        print(f"logpeek : --max-lines {args.max_lines} atteint : analyse partielle.", file=sys.stderr)
    src_dicts = []
    counts: dict = {}
    refused = None
    for src, rep in zip(sources, reports):
        d = asdict(rep)
        d["kind"] = src.kind
        first = d.pop("refused")
        refused = refused or first
        src_dicts.append(d)
        for f in rep.files:
            if f.get("format") and f["parsed"]:
                counts[f["format"]] = counts.get(f["format"], 0) + f["parsed"]
    fmt = max(counts, key=counts.get) if counts else (args.format_name or "combined")
    tz = next((r.tz for r in reports if r.tz is not None), 0)
    window = {"last": options.last, "since": options.since, "all": bool(args.all)}
    report = analyze(agg, sources=src_dicts, window=window, factor=args.factor, fmt=fmt,
                     logs_hint=_logs_hint(sources), tz=tz)
    if refused and not counts:  # rien de reconnu : montré sur l'écran local, retiré de l'export et de --json
        only = "personnalisé" if custom else formats.label(args.format_name) if args.format_name else None
        report["unread"] = {"tried": only or formats.tried(), "line": refused}
    if store is not None:
        store.set_view(report)
        store.logs_hint, store.fmt = report["logs_hint"], fmt
        if report.get("empty"):
            store.close()
            store = None
    return report, store


def _exit_code(report: dict) -> int:
    if report.get("empty") and any(s.get("error") for s in report["sources"]):
        return EXIT_SOURCES
    return EXIT_CODES.get(report["verdict"]["level"], 0)


def _demo_args(args) -> str:
    """Prépare ``args`` pour l'incident démo ; retourne le dossier temporaire à supprimer."""
    from . import demo
    folder = demo.write()
    args.sources, args.all, args.since, args.glob, args.format_name = [demo.source_path(folder)], True, None, "*", None
    return folder


def _mark_demo(report: dict) -> dict:
    report["demo"] = True
    for src in report.get("sources", []):
        src["spec"] = "incident démo"
    return report


def _reloader(args, demo: bool):
    """« Relire » et « Contrôler tout le fichier », pour un lancement en ligne de commande comme depuis l'accueil.

    ``whole`` lève la limite de 24 h, et les relectures suivantes la gardent levée.
    """
    def reload(whole: bool = False):
        if whole:
            args.all, args.since = True, None
        args._generation = getattr(args, "_generation", 0) + 1
        report, store = run_with_facets(args, gate=False, facets=not args.no_facets)
        if store is not None:
            store.build()
        return (_mark_demo(report) if demo else report), store
    return reload


class Workspace:
    """Chargements depuis l'écran d'accueil (démo, fichier / dossier local, envoi, SSH) : même moteur que la CLI.

    Jamais de question sur le terminal (le serveur tourne en tâche de fond) : au-delà de ``--max-bytes`` estimés,
    la lecture est refusée avec un message ; en dessous, elle est lancée (en SSH : nice/ionice, débit plafonné).
    """

    def __init__(self, args):
        self.base = args
        self.temp: list[str] = []

    def _args(self, sources: list[str]):
        args = argparse.Namespace(**vars(self.base))
        args.sources, args.demo, args._generation = sources, False, 0
        return args

    def load(self, kind: str, value: str = ""):
        """``(report, store, reload)`` ; lève ``SourceError`` (message affichable)."""
        demo = kind == "demo"
        if kind == "source":  # champ unique de l'accueil : même lecture qu'en ligne de commande, un fichier existant d'abord
            first = value.split()[0] if value.split() else ""
            local = os.path.exists(os.path.expanduser(value.strip()))
            kind = "ssh" if not local and ":" in first and parse_source(first).kind == "ssh" else "path"
        if demo:
            args = self._args([])
            self.temp.append(_demo_args(args))
        elif kind == "path":
            path = os.path.abspath(os.path.expanduser(value.strip()))
            if not value.strip() or "\0" in value:
                raise SourceError("indique un fichier ou un dossier")
            if not (os.path.isfile(path) or os.path.isdir(path)):
                raise SourceError("fichier ou dossier introuvable à ce chemin : vérifie l'orthographe, Tab le complète")
            args = self._args([path])
        elif kind == "upload":
            if not os.path.isdir(value):
                raise SourceError("envoi introuvable : recommence")
            args = self._args([value])
            args.all, args.since, args.glob = True, None, "*"
        elif kind == "ssh":
            specs, glob = [], None
            for spec in value.split():
                head, _, last = spec.rpartition("/")
                if head and ("*" in last or "?" in last):  # user@hôte:/var/log/nginx/access.log* → dossier + motif
                    glob, spec = validate_glob(last), head + "/"
                if parse_source(spec).kind != "ssh":
                    raise SourceError(f"format attendu : user@serveur:/var/log/nginx/ (reçu : {spec[:80]})")
                specs.append(spec)
            if not 1 <= len(specs) <= 8:
                raise SourceError("indique 1 à 8 sources SSH, ex. web1:/var/log/nginx/")
            args = self._args(specs)
            if glob:
                args.glob = glob
        else:
            raise SourceError("source inconnue")

        try:
            report, store = run_with_facets(args, facets=not args.no_facets, interactive=False)
        except VolumeRefused:
            raise SourceError(f"volume trop important (> {_human(args.max_bytes)} estimés) : choisis moins de "
                              "fichiers, ou lance logpeek en ligne de commande avec --last / --yes") from None
        except FormatError as exc:
            raise SourceError(str(exc)) from None
        if report.get("empty"):
            errors = [s.get("error") for s in report.get("sources", []) if s.get("error")]
            if store is not None:
                store.close()
            if errors:
                raise SourceError(errors[0])
            if report.get("unread"):
                raise NothingRead(report["unread"]["tried"], report["unread"]["line"])
            raise SourceError(report["verdict"]["line"])
        if demo:
            _mark_demo(report)
        if store is not None:
            store.build_async()
        return report, store, _reloader(args, demo)

    def upload_dir(self) -> str:
        folder = tempfile.mkdtemp(prefix="logpeek-upload-")
        os.chmod(folder, 0o700)
        self.temp.append(folder)
        return folder

    def cleanup(self) -> None:
        for folder in self.temp:
            shutil.rmtree(folder, ignore_errors=True)
        self.temp.clear()


def _exit_on_signal(signum, _frame):
    raise SystemExit(128 + signum)


def _listen(report, reload=None, *, port: int, **kwargs) -> ReportServer:
    """UI locale sur ``--port``, sinon ``DEFAULT_PORT`` : l'origine reste la même d'un lancement à l'autre, donc le
    navigateur retrouve les chemins récents (``localStorage``). Port occupé : port aléatoire."""
    if not port:
        try:
            return ReportServer(report, reload, port=DEFAULT_PORT, **kwargs)
        except OSError:
            pass
    return ReportServer(report, reload, port=port, **kwargs)


def _preload() -> None:
    """Ce que la page et l'export liraient plus tard sur le disque : un serveur ouvert n'en dépend plus."""
    from . import actions, demo, verdict  # noqa: F401
    font_css()


def _serve(server: ReportServer, args) -> None:
    _preload()
    # SIGTERM / SIGHUP → SystemExit : les ``finally`` suppriment démo, envois et base de filtres
    for sig in (signal.SIGTERM, getattr(signal, "SIGHUP", None)):
        if sig is not None and signal.getsignal(sig) in (signal.SIG_DFL, None):
            signal.signal(sig, _exit_on_signal)
    print(f"logpeek : {server.url}  (ferme l'onglet ou Ctrl+C pour quitter)", file=sys.stderr)
    if not args.no_open:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    except Deserted:
        print("logpeek s'est arrêté : son dernier onglet est fermé.", file=sys.stderr)
    finally:
        server.server_close()
        server.close_store()


def main(argv: list[str] | None = None) -> int:
    raw = sys.argv[1:] if argv is None else argv
    for stream in (sys.stdout, sys.stderr):  # une locale sans ● ni → ne doit pas faire planter l'affichage
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors=layout.PLAIN)
    if raw[:1] in (["update"], ["--update"]):
        from . import update  # tarfile et urllib.request ne servent qu'ici
        return update.run(raw[1:])
    layout.hold()
    if raw[:1] == ["uninstall"] or "--uninstall" in raw:
        from .uninstall import main as uninstall_main
        return uninstall_main(raw)
    args = build_parser().parse_args(argv)
    if args.json:
        layout.lossless_json(sys.stdout)
    if args.port and not 1024 <= args.port <= 65535:
        print("logpeek : --port entre 1024 et 65535", file=sys.stderr)
        return EXIT_USAGE
    if args.demo and args.sources:
        print("logpeek : --demo s'utilise sans source (données fictives générées)", file=sys.stderr)
        return EXIT_USAGE
    serve = not (args.cli or args.json or args.export or args.check)
    if not args.sources and not args.demo:
        if not serve:
            print("logpeek : rien à analyser : donne un fichier, un dossier ou hôte:/chemin, "
                  "ou essaie logpeek --demo", file=sys.stderr)
            return EXIT_USAGE
        workspace = Workspace(args)
        server = _listen(None, port=args.port, mask_ip=args.export_mask_ip, workspace=workspace)
        try:
            _serve(server, args)
        finally:
            workspace.cleanup()
        return 0
    demo_dir = _demo_args(args) if args.demo else None
    try:
        return _analyse(args, serve, demo=bool(demo_dir))
    finally:
        if demo_dir:
            shutil.rmtree(demo_dir, ignore_errors=True)


def _check(report: dict, store, tally, started: float) -> int:
    from . import check
    read = time.monotonic() - started
    seen = None
    if store is not None:
        store.build()
        seen = store.watch
        store.close()
    sys.stdout.write(check.render(report, tally, read, time.monotonic() - started - read, seen))
    return EXIT_SOURCES if report.get("empty") else 0


def _analyse(args, serve: bool, *, demo: bool = False) -> int:
    tally = None
    if args.check:
        from .check import Tally
        tally, args.all, args.since = Tally(), True, None  # tout le fichier, pas seulement les dernières 24 h
    started = time.monotonic()
    try:
        report, store = run_with_facets(args, facets=(serve or args.check or bool(args.export)) and not args.no_facets,
                                        tally=tally)
    except (SourceError, FormatError) as exc:
        print(f"logpeek : {exc}", file=sys.stderr)
        return EXIT_USAGE
    except VolumeRefused:
        print("logpeek : lecture annulée.", file=sys.stderr)
        return EXIT_ABORT
    except KeyboardInterrupt:
        return 130
    if demo:
        _mark_demo(report)
    if args.check:
        return _check(report, store, tally, started)
    if args.export:
        path = os.path.abspath(args.export)
        cube = view = None
        if store is not None:
            store.build()
            if store.status == "ready":
                cube = store.export_cube(mask_ip=args.export_mask_ip)
                view = store.query(default_query(report, store))
            store.close()
            store = None
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(render_html(report, nonce=secrets.token_urlsafe(18), export=True, cube=cube, view=view,
                                 mask_ip=args.export_mask_ip))
        print(f"Rapport : {clean(path, 4096)}", file=sys.stderr)
    if args.json:
        sys.stdout.write(render_json(report))
        return _exit_code(report)
    if args.cli or args.export:
        if args.cli:
            sys.stdout.write(render_cli(report, color=use_color(sys.stdout)))
        return _exit_code(report)
    if any(s == "-" for s in args.sources):
        reload = None  # stdin déjà consommé : pas de relecture possible
    else:
        reload = _reloader(args, demo)
    if store is not None:
        store.build_async()
    server = _listen(report, reload, port=args.port, store=store, mask_ip=args.export_mask_ip,
                     workspace=Workspace(args))
    try:
        _serve(server, args)
    finally:
        server.workspace.cleanup()
    return _exit_code(report)


def default_query(report: dict, store=None) -> dict:
    """Vue d'accueil (D9) : le pire pic pré-sélectionné, sans autre filtre."""
    from .facets import parse_query
    peak = next((p for p in report.get("peaks", []) if p["id"] == (report.get("verdict") or {}).get("peak")), None)
    qs = f"from={peak['start']}&to={peak['end']}" if peak else ""
    return parse_query(qs)
