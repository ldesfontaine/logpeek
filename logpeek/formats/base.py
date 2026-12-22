"""Ce qu'un format déclare : son nom, son parseur, et où sont ses champs pour les commandes à copier."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

QUOTED = r'"((?:[^"\\]|\\.)*)"'  # texte entre guillemets, ``\"`` compris ; linéaire (les deux branches s'excluent)
SCAN = re.compile(r"\\.|" + QUOTED)  # pour parcourir une ligne : un ``\"`` isolé est sauté, jamais pris pour une ouverture


@dataclass(frozen=True)
class Columns:
    """Numéros de colonnes ``awk`` (séparateur : espaces)."""

    ip: int
    method: int
    path: int
    status: int
    vhost: int | None = None
    status_prefix: str = ""  # texte collé devant le code (``StatusCode:``)


@dataclass(frozen=True)
class Format:
    """``parse(ligne, nœud, site)`` → ``(enregistrement, décalage horaire)``, ou ``None`` / ``ValueError`` si refusée.

    Sans ``columns``, les commandes proposées se limitent à ``grep``. ``head`` : regex fail2ban du début de ligne
    jusqu'au guillemet de la requête ; ``tail`` : de la fin de la requête jusqu'au guillemet de l'User-Agent.
    ``normalize`` : filtre shell à passer avant ``awk`` ou avant de montrer une ligne, si un champ peut décaler les
    colonnes ou porter un nom de personne. ``sizes`` : faux si le format ne lit pas la taille de la réponse.
    """

    name: str
    label: str
    parse: Callable
    columns: Columns | None = None
    head: str = r'^<HOST> \S+ \S+ \[[^]]*\] "'
    tail: str = r' \d{3} \S+ "[^"]*" "'
    normalize: str = ""
    approx: bool = False
    sizes: bool = True
