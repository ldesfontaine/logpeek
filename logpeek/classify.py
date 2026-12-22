"""Taxonomie des User-Agents : 14 classes, ``classe › famille › agent``.

Classification par **UA déclaré uniquement** (décision D5) : aucune plage IP ni ASN embarqué. Chaque famille de
bot porte donc le badge « UA déclaré · non vérifié (RDNS/ASN) » ; un UA peut être usurpé.

Les règles vivent dans ``logpeek/data/ua-taxonomy.json`` (fichier de données versionné et daté). Un fichier
utilisateur ``${XDG_CONFIG_HOME:-~/.config}/logpeek/ua-taxonomy.json`` de même forme est évalué **avant** les
règles embarquées. Le résultat est mis en cache par UA distinct (en pratique moins de 5 000).

Ordre d'évaluation : ``empty`` → ``scanner`` → bots connus → ``script`` / ``script-headless`` → regex générique
(``bot-unknown``) → ``human`` / ``human-suspicious`` → ``unknown``.
"""

from __future__ import annotations

import json
import os
import re
from functools import lru_cache

from .parser import NO_VALUE

CLASSES = ("empty", "scanner", "bot-ai", "bot-social", "bot-search", "bot-seo", "bot-monitor", "bot-feed",
           "script", "script-headless", "bot-unknown", "human", "human-suspicious", "unknown")
CLASS_INDEX = {c: i for i, c in enumerate(CLASSES)}
BOT_CLASSES = tuple(c for c in CLASSES if c.startswith("bot-"))
NON_HUMAN = ("empty", "scanner", *BOT_CLASSES, "script", "script-headless")
UNVERIFIED = "UA déclaré · non vérifié (RDNS/ASN)"
DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "ua-taxonomy.json")


def _user_file() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "logpeek", "ua-taxonomy.json")


class Taxonomy:
    """Règles compilées (ordre = priorité) et métadonnées par agent (``robots``, ``no_ua_block``)."""

    def __init__(self, data: dict, extra: dict | None = None):
        rules = list((extra or {}).get("rules") or []) + list(data.get("rules") or [])
        self.version = str(data.get("version", "?"))
        if extra:
            self.version += "+local"
        self.rules: list[tuple] = []
        self.agents: dict[str, dict] = {}
        for rule in rules:
            cls = rule.get("cls")
            if cls not in CLASS_INDEX or not rule.get("match"):
                continue
            try:
                regex = re.compile(rule["match"], re.I)
            except re.error:
                continue
            fam, agent = str(rule.get("fam") or cls), str(rule.get("agent") or rule.get("fam") or cls)
            self.rules.append((regex, cls, fam, agent))
            self.agents.setdefault(agent, {"cls": cls, "fam": fam, "robots": rule.get("robots", "unknown"),
                                           "no_ua_block": bool(rule.get("no_ua_block")), "match": rule["match"]})
        self.generic = re.compile(data.get("generic_bot") or r"bot|crawl|spider", re.I)
        human = data.get("human") or {}
        self.engines = re.compile(human.get("engines") or r"gecko/|applewebkit/", re.I)
        self.ancient = re.compile(human.get("ancient") or r"msie [1-9]\.", re.I)
        self.inconsistent = re.compile(human.get("inconsistent") or r"$^", re.I)
        self.many_ips = int(human.get("many_ips") or 500)
        self.cache = lru_cache(maxsize=16384)(self._classify)

    def classify(self, ua: str) -> tuple[str, str, str]:
        return self.cache(ua)

    def _classify(self, ua: str) -> tuple[str, str, str]:
        text = (ua or "").strip()
        if not text or text in ("-", '"-"'):
            return "empty", "UA vide", "(vide)"
        if text == NO_VALUE:  # format inconnu : l'UA n'a pas été lu, ce n'est ni un bot ni un UA vide
            return "unknown", "UA non lu", "(non lu)"
        for regex, cls, fam, agent in self.rules:
            if regex.search(text):
                return cls, fam, agent
        if self.generic.search(text):
            return "bot-unknown", "Bots non identifiés", _agent_token(text)
        if text.startswith("Mozilla/5.0") and self.engines.search(text):
            browser = _browser(text)
            if self.ancient.search(text) or self.inconsistent.search(text):
                return "human-suspicious", "Navigateurs suspects", browser
            return "human", "Navigateurs", browser
        return "unknown", "Inconnus", _agent_token(text)

    def meta(self, agent: str) -> dict:
        return self.agents.get(agent, {})


def _agent_token(ua: str) -> str:
    """Premier produit lisible de l'UA (``Foo/1.2 (...)`` → ``Foo``), borné."""
    match = re.search(r"([A-Za-z][A-Za-z0-9_.+-]{1,40})(?:/[\w.]+)?", ua)
    if match and match.group(1).lower() != "mozilla":
        return match.group(1)[:40]
    rest = re.search(r"compatible; ?([A-Za-z][A-Za-z0-9_. -]{1,40}?)[/;)]", ua)
    return (rest.group(1).strip() if rest else ua[:40]) or "?"


def _browser(ua: str) -> str:
    for name, pattern in (("Edge", r"Edg(?:e|A|iOS)?/"), ("Opera", r"OPR/"), ("Firefox", r"Firefox/"),
                          ("Chrome", r"Chrome/"), ("Safari", r"Version/[\d.]+.*Safari/"), ("IE", r"MSIE |Trident/")):
        if re.search(pattern, ua):
            return name
    return "Autre navigateur"


@lru_cache(maxsize=1)
def taxonomy() -> Taxonomy:
    with open(DATA_FILE, encoding="utf-8") as fh:
        data = json.load(fh)
    extra = None
    path = _user_file()
    try:
        with open(path, encoding="utf-8") as fh:
            extra = json.load(fh)
        if not isinstance(extra, dict):
            extra = None
    except (OSError, ValueError):
        extra = None
    return Taxonomy(data, extra)


def classify_ua(ua: str) -> tuple[str, str, str]:
    """``(classe, famille, agent)`` d'un User-Agent (résultat mis en cache)."""
    return taxonomy().classify(ua)


def is_bot_class(cls: str) -> bool:
    return cls in NON_HUMAN
