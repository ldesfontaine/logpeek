"""Interface en ligne de commande de logpeek."""

from __future__ import annotations

import argparse
import os
import re
import secrets
import sys
import time
import webbrowser
from dataclasses import asdict

from . import __version__
from .analyzer import analyze
from .parser import FormatError, compile_custom, parse_iso_time
from .render_cli import render as render_cli
from .render_cli import render_json, use_color
from .render_html import render as render_html
from .server import ReportServer
from .sources import DEFAULT_GLOB, LoadOptions, SourceError, load_all, parse_source, validate_glob

EXIT_CODES = {"ok": 0, "info": 0, "warn": 1, "crit": 2}
EXIT_SOURCES = 3
EXIT_USAGE = 64

EXAMPLES = """exemples :
  logpeek web1:/var/log/nginx/                     UI locale (127.0.0.1) sur les dernières 24 h
  logpeek web1:/var/log/nginx/ web2:/var/log/nginx/ web3:/var/log/nginx/   3 nœuds en parallèle
  logpeek ./logs/ --last 6h --cli                  logs téléchargés, sortie terminal
  zcat access.log.*.gz | logpeek - --all --json    stdin, JSON pour les scripts
  logpeek web1:/var/log/nginx/ --export rapport.html

désinstaller : logpeek uninstall [--yes]   (retire ce que install.sh a installé)

codes de sortie : 0 calme · 1 pic · 2 pic critique (attaque / 5xx) · 3 sources illisibles · 64 usage"""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"logpeek : erreur : {message}\n")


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


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="logpeek", formatter_class=argparse.RawDescriptionHelpFormatter, epilog=EXAMPLES,
                description="Analyse visuelle d'access logs Nginx/Apache/Traefik/Caddy : pics, diff pic vs avant, "
                            "commandes de vérification. Lecture seule, locale ou via SSH.")
    p.add_argument("sources", nargs="+", metavar="SOURCE",
                   help="fichier, dossier, .gz, - (stdin), hôte:/chemin ou ssh://user@hôte:port/chemin")
    when = p.add_mutually_exclusive_group()
    when.add_argument("--last", type=parse_duration, default=86400, metavar="DURÉE",
                      help="fenêtre depuis la dernière ligne lue (défaut : 24h)")
    when.add_argument("--since", type=parse_since, metavar="DATE", help="début absolu (ISO 8601)")
    when.add_argument("--all", action="store_true", help="tout lire, sans fenêtre")
    p.add_argument("--format", metavar="REGEX", help="regex à groupes nommés : ip, time, status, request …")
    p.add_argument("--format-name", choices=("combined", "vhost_combined", "json"), help="forcer un format connu")
    p.add_argument("--glob", type=_glob, default=DEFAULT_GLOB, help=f"fichiers d'un dossier (défaut : {DEFAULT_GLOB})")
    p.add_argument("--factor", type=_factor, default=3.0, help="seuil de pic en × médiane (défaut : 3)")
    p.add_argument("--export", metavar="FICHIER", help="écrit un rapport HTML autonome")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--cli", action="store_true", help="sortie terminal")
    out.add_argument("--json", action="store_true", help="sortie JSON")
    p.add_argument("--no-open", action="store_true", help="n'ouvre pas le navigateur")
    p.add_argument("--port", type=int, default=0, help="port de l'UI locale (défaut : aléatoire)")
    p.add_argument("--version", action="version", version=f"logpeek {__version__}")
    return p


def _logs_hint(sources) -> str:
    for src in sources:
        if src.kind == "ssh":
            return src.path if src.path.rsplit("/", 1)[-1].count(".") and not src.path.endswith("/") \
                else src.path.rstrip("/") + "/access.log*"
    return "/var/log/nginx/access.log*"


def run(args) -> dict:
    sources = [parse_source(s) for s in args.sources]
    if sum(s.kind == "stdin" for s in sources) > 1:
        raise SourceError("stdin (-) ne peut être donné qu'une fois")
    custom = compile_custom(args.format) if args.format else None
    options = LoadOptions(glob=args.glob, fmt=args.format_name, custom=custom,
                          last=None if (args.all or args.since) else args.last, since=args.since)
    records, reports = load_all(sources, options)
    src_dicts = []
    formats: dict = {}
    for src, rep in zip(sources, reports):
        d = asdict(rep)
        d["kind"] = src.kind
        src_dicts.append(d)
        for f in rep.files:
            if f.get("format") and f["parsed"]:
                formats[f["format"]] = formats.get(f["format"], 0) + f["parsed"]
    fmt = max(formats, key=formats.get) if formats else (args.format_name or "combined")
    tz = next((r.tz for r in reports if r.tz is not None), 0)
    window = {"last": options.last, "since": options.since, "all": bool(args.all)}
    return analyze(records, sources=src_dicts, window=window, factor=args.factor, fmt=fmt,
                   logs_hint=_logs_hint(sources), tz=tz)


def _exit_code(report: dict) -> int:
    if report.get("empty") and any(s.get("error") for s in report["sources"]):
        return EXIT_SOURCES
    return EXIT_CODES.get(report["verdict"]["level"], 0)


def main(argv: list[str] | None = None) -> int:
    raw = sys.argv[1:] if argv is None else argv
    if raw[:1] == ["uninstall"] or "--uninstall" in raw:
        from .uninstall import main as uninstall_main
        return uninstall_main(raw)
    args = build_parser().parse_args(argv)
    if args.port and not 1024 <= args.port <= 65535:
        print("logpeek : --port entre 1024 et 65535", file=sys.stderr)
        return EXIT_USAGE
    try:
        report = run(args)
    except (SourceError, FormatError) as exc:
        print(f"logpeek : {exc}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        return 130
    if args.export:
        path = os.path.abspath(args.export)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(render_html(report, nonce=secrets.token_urlsafe(18), export=True))
        print(f"Rapport : {path}", file=sys.stderr)
    if args.json:
        sys.stdout.write(render_json(report))
        return _exit_code(report)
    if args.cli or args.export:
        if args.cli:
            sys.stdout.write(render_cli(report, color=use_color(sys.stdout)))
        return _exit_code(report)
    if any(s == "-" for s in args.sources):
        args.sources = [s for s in args.sources]  # stdin déjà consommé : pas de relecture possible
        reload = None
    else:
        reload = lambda: run(args)  # noqa: E731
    server = ReportServer(report, reload, port=args.port)
    print(f"logpeek : {server.url}  (Ctrl+C pour quitter)", file=sys.stderr)
    if not args.no_open:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return _exit_code(report)
