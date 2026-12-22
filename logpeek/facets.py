"""``FacetStore`` : filtrage croisé dynamique sur une base SQLite **sur disque** (décision D1).

Branchement : un collecteur ``Tee`` (``sources.py``) envoie chaque lot à l'``Aggregator`` (rapport, repli
instantané) puis à ``FacetStore.add_many`` (une file bornée, un seul thread écrivain : contre-pression, RAM plate).

Cycle de vie :
- ``${XDG_CACHE_HOME:-~/.cache}/logpeek/run-<pid>-<hex8>/`` en 0700 (jamais ``/tmp`` : tmpfs = RAM), base en 0600 ;
  ``SQLITE_TMPDIR`` pointe sur ce répertoire avant la première connexion, ``temp_store=FILE`` ;
- suppression à la sortie (``atexit``, ``SIGTERM``, ``SIGHUP``, ``SIGINT``) ; au démarrage, les ``run-<pid>-*``
  dont le processus est mort (``kill -9``) sont balayés ;
- ``max_page_count`` plafonne la base à 4 Go : ``SQLITE_FULL`` arrête l'ingestion, la vue est ``truncated``.

Schéma : faits ``f`` au grain minute, dictionnaire ``dim`` (id = hash 63 bits), rollups sans IP ni URI ``r`` (grain
= barre d'affichage) et ``rh`` (heure), ``rip`` / ``ruri`` à l'heure, ``ripw`` (IP) et ``rsip`` (site × IP) sur la
fenêtre entière, ``tl`` (timeline totale = silhouette fantôme). ``nd`` : nœud. ``dim.sens`` : genre de sonde du chemin
(``probes.KINDS``) ; ``leak`` et ``doubt`` : chemins au nom sûr ou ambigu ; ``sz`` : tailles des réponses des seconds. Si les logs portent des durées : ``rl`` (barre × histogramme de latence), ``rlw`` (le même sur la
fenêtre entière), ``rlh`` (durées par heure et par site) et l'index couvrant ``f_wide`` (plus lents, vues larges). Index composites ``(facette, temps)``. Un
rollup de plus d'un tiers de ``f`` (cardinalité de botnet) est abandonné : la requête retombe sur ``f``. Le bloc « À
regarder » (``watch``) est calculé une seule fois, à la fin de la construction.

Sécurité des requêtes : valeurs toujours en paramètres ``?`` ; noms de colonnes et de tables issus de
dictionnaires codés en dur ; connexion de lecture séparée en ``mode=ro`` + ``query_only`` + ``set_authorizer``
(``SELECT``, ``READ`` et une liste blanche de fonctions uniquement) ; budget de 1,5 s par requête.
"""

from __future__ import annotations

import atexit
import heapq
import ipaddress
import json
import os
import queue
import re
import secrets
import shutil
import signal
import sqlite3
import stat
import threading
import time
from collections import OrderedDict
from operator import itemgetter
from urllib.parse import parse_qsl, quote

from . import analyzer, latency, probes, thresholds, watch
from .classify import BOT_CLASSES, CLASS_INDEX, CLASSES, NON_HUMAN, UNVERIFIED, taxonomy
from .parser import IP, METHOD, NO_STATUS, NO_VALUE, NODE, PATH, RT, SIZE, STATUS, TS, UA, UT, VHOST, parse_iso_time

K_VH, K_UA, K_IP, K_URI, K_FAM, K_AG, K_ND = 1, 2, 3, 4, 5, 6, 7
_SECOND = itemgetter(1)
METHODS = ("autre", "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE", "PROPFIND")
METHOD_INDEX = {m: i for i, m in enumerate(METHODS)}
MASK63 = (1 << 63) - 1
FLUSH_KEYS = 100_000
SEEN_MAX = 200_000
QUEUE_MAX = 8
MAX_DB_BYTES = 4 * 1024 ** 3
PAGE_SIZE = 8192
HEAP_LIMIT = 256 * 1024 * 1024
SOFT_HEAP = 48 * 1024 * 1024  # SQLite libère son cache au-delà : RAM plate pendant la construction
BUDGET_S = 1.5
WARM_BUDGET_S = 10  # vues d'accueil, calculées une fois à la fin de la construction puis servies depuis le cache
MAX_IN = 20
MAX_QS = 4096
MAX_Q = 128
MAX_VALUE = 300
LRU_SIZE = 64
LRU_SITES = 20_000  # lignes « site » gardées en cache, toutes vues confondues : RAM bornée même avec des milliers de sites
EXPORT_MAX = 2 * 1024 * 1024
ALLOWED_FUNCTIONS = frozenset(("sum", "count", "min", "max", "char", "like"))
# dimension de filtre → (colonne, type de dim) ; seuls ces noms peuvent atteindre le SQL
DIMS = {"vhost": ("vh", K_VH), "cls": ("cls", None), "fam": ("fam", K_FAM), "agent": ("ag", K_AG),
        "ua": ("ua", K_UA), "ip": ("ip", K_IP), "uri": ("uri", K_URI), "status": ("st", None),
        "method": ("me", None), "probe": ("uri", None), "node": ("nd", K_ND)}
FACETS = ("vhost", "bot", "status", "uri", "ip", "node")
FACET_OWN = {"vhost": {"vhost"}, "bot": {"cls", "fam", "agent", "ua"}, "status": {"status"}, "uri": {"uri"},
             "ip": {"ip"}, "node": {"node"}}
R_COLS = {"vh", "cls", "fam", "ag", "st", "nd"}  # colonnes du rollup r (grain = barre d'affichage)
L_COLS = {"rb", "ub"}  # classes de latence (requête, upstream) : colonnes de f, et du rollup rl avec R_COLS
W_COLS = {"ip", "vh", "cls", "fam", "nd"}  # colonnes de ripw (IP × fenêtre entière)
H_COLS = {"rip": {"ip"}, "rlh": {"vh", "rb", "ub"}, "ruri": {"vh", "cls", "fam", "ag", "st", "uri", "me", "nd"}}  # rollups horaires
WIDE = "uri, vh, rb, m, nd, cls, st, ip, ub, n"  # index couvrant f_wide : une vue large s'y lit sans toucher à la table
WIDE_COLS = set(WIDE.split(", "))
SELECTIVE = {"vhost", "ip", "status", "probe"}  # filtres qui gardent peu de lignes : leur propre index est plus rapide
NO_CODE = "-"  # valeur du filtre ``status`` pour une ligne sans code HTTP
SINGLE = ("from", "to", "q", "facets", "top", "net", "split")


class QueryError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class FacetsUnavailable(RuntimeError):
    """Moteur de facettes indisponible (disque insuffisant, répertoire refusé…) : repli sur l'Aggregator."""


def hid(kind: int, value: str) -> int:
    """Identifiant 63 bits d'une valeur de dimension (stable pendant la vie du processus)."""
    return hash((kind, value)) & MASK63


# --------------------------------------------------------------------------- répertoire & nettoyage

_LIVE: set = set()
_LIVE_LOCK = threading.Lock()
_HOOKS = {"installed": False}
_RUN = {"dir": None}
_RUN_RE = re.compile(r"^run-(\d+)-[0-9a-f]{8}$")


def _forbidden_root(path: str) -> bool:
    real = os.path.realpath(path)
    return any(real == p or real.startswith(p + "/") for p in ("/tmp", "/var/tmp", "/dev/shm", "/run"))


def cache_root() -> str:
    """``${XDG_CACHE_HOME:-~/.cache}/logpeek`` ; un ``XDG_CACHE_HOME`` sous /tmp, /dev/shm ou /run est ignoré."""
    home = os.path.join(os.path.expanduser("~"), ".cache")
    base = os.environ.get("XDG_CACHE_HOME") or home
    if not os.path.isabs(base) or _forbidden_root(base):
        base = home
    root = os.path.join(base, "logpeek")
    if _forbidden_root(root):
        raise FacetsUnavailable("répertoire de cache refusé (tmpfs)")
    return root


def _check_private_dir(path: str) -> None:
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise FacetsUnavailable("répertoire de cache refusé (lien symbolique ou propriétaire inattendu)")
    if info.st_mode & 0o077:
        os.chmod(path, 0o700)


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def sweep_orphans(root: str) -> list[str]:
    """Supprime les ``run-<pid>-*`` laissés par un processus mort (``kill -9``) ; retourne leurs noms."""
    removed = []
    try:
        names = os.listdir(root)
    except OSError:
        return removed
    for name in names:
        match = _RUN_RE.match(name)
        if not match or int(match.group(1)) == os.getpid() or _pid_alive(int(match.group(1))):
            continue
        path = os.path.join(root, name)
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISLNK(info.st_mode) or info.st_uid != os.getuid():
            continue
        shutil.rmtree(path, ignore_errors=True)
        removed.append(name)
    return removed


def run_dir() -> str:
    """Répertoire de ce processus (créé une fois, 0700) ; ``SQLITE_TMPDIR`` y pointe."""
    if _RUN["dir"] and os.path.isdir(_RUN["dir"]):
        return _RUN["dir"]
    root = cache_root()
    os.makedirs(root, mode=0o700, exist_ok=True)
    _check_private_dir(root)
    sweep_orphans(root)
    path = os.path.join(root, f"run-{os.getpid()}-{secrets.token_hex(4)}")
    os.mkdir(path, 0o700)
    _check_private_dir(path)
    os.environ["SQLITE_TMPDIR"] = path
    _RUN["dir"] = path
    _install_hooks()
    return path


def cleanup_all() -> None:
    """Ferme toutes les bases vivantes et supprime le répertoire du processus."""
    with _LIVE_LOCK:
        stores = list(_LIVE)
    for store in stores:
        store.close()
    path = _RUN["dir"]
    if path and os.path.isdir(path):
        shutil.rmtree(path, ignore_errors=True)
    _RUN["dir"] = None


def _on_signal(signum, _frame):
    cleanup_all()
    raise SystemExit(128 + signum)


def _install_hooks() -> None:
    if _HOOKS["installed"]:
        return
    _HOOKS["installed"] = True
    atexit.register(cleanup_all)
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGTERM, getattr(signal, "SIGHUP", None)):
            if sig is not None and signal.getsignal(sig) in (signal.SIG_DFL, None):
                signal.signal(sig, _on_signal)
    # SIGINT : KeyboardInterrupt → atexit


def disk_preflight(estimated: int, root: str | None = None) -> None:
    """Refuse si l'espace libre est inférieur à 2 × l'estimation de la base (1,6 × le volume décompressé)."""
    root = root or cache_root()
    probe = root
    while not os.path.exists(probe):
        probe = os.path.dirname(probe)
    need = int(2 * 1.6 * max(estimated, 0))
    free = shutil.disk_usage(probe).free
    if need and free < need:
        raise FacetsUnavailable(f"espace disque insuffisant pour le moteur de filtres "
                                f"({free // (1024 * 1024)} Mo libres, {need // (1024 * 1024)} Mo requis)")


# --------------------------------------------------------------------------- validation de requête

def _printable(value: str) -> str:
    if len(value) > MAX_VALUE or not value.isprintable():
        raise QueryError(400, "valeur refusée (300 caractères imprimables au plus)")
    return value


def _time(value: str) -> int:
    text = value.strip()
    if re.fullmatch(r"\d{9,11}", text):
        return int(text)
    try:
        return parse_iso_time(text)[0]
    except ValueError:
        raise QueryError(400, "date invalide (epoch ou ISO 8601)") from None


def _ip_value(value: str):
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            if net.version == 6 and 64 < net.prefixlen < 128:
                raise QueryError(400, "préfixe IPv6 : /64 au plus (ou /128)")
            return net
        return ipaddress.ip_address(value)
    except ValueError:
        raise QueryError(400, "IP ou CIDR invalide") from None


_STATUS = re.compile(r"^(?:\d{3}|[1-5]xx|-)$")


def parse_query(qs: str, *, families: set | None = None) -> dict:
    """Query string → requête normalisée. Lève ``QueryError`` (400 / 413)."""
    if len(qs) > MAX_QS:
        raise QueryError(413, "requête trop longue")
    try:
        pairs = parse_qsl(qs, keep_blank_values=False, strict_parsing=False, max_num_fields=200)
    except ValueError:
        raise QueryError(400, "requête illisible") from None
    query = {"inc": {}, "exc": {}, "from": None, "to": None, "q": None, "facets": list(FACETS), "top": 15,
             "net": "ip", "split": "class"}
    singles = set()
    for key, value in pairs:
        if key in SINGLE:
            if key in singles:
                raise QueryError(400, f"paramètre répété : {key}")
            singles.add(key)
            _printable(value)
            if key in ("from", "to"):
                query[key] = _time(value)
            elif key == "q":
                if len(value) > MAX_Q:
                    raise QueryError(400, "recherche : 128 caractères au plus")
                query["q"] = value
            elif key == "facets":
                wanted = [f for f in value.split(",") if f]
                if any(f not in FACETS for f in wanted):
                    raise QueryError(400, "facette inconnue")
                query["facets"] = wanted
            elif key == "top":
                if not value.isdigit() or not 1 <= int(value) <= 50:
                    raise QueryError(400, "top : entre 1 et 50")
                query["top"] = int(value)
            elif key == "net":
                if value not in ("ip", "24", "16"):
                    raise QueryError(400, "net : ip, 24 ou 16")
                query["net"] = value
            elif key == "split":
                if value != "class":
                    raise QueryError(400, "split : class")
            continue
        neg = key.startswith("no_")
        dim = key[3:] if neg else key
        if dim not in DIMS:
            raise QueryError(400, "paramètre inconnu")
        _printable(value)
        if dim == "cls":
            if value in ("bot-*", "bots"):
                values = list(NON_HUMAN)
            elif value in ("human-*", "humans"):
                values = ["human", "human-suspicious"]
            elif value in CLASS_INDEX:
                values = [value]
            else:
                raise QueryError(400, "classe inconnue")
        elif dim == "fam":
            if families is not None and value not in families:
                raise QueryError(400, "famille inconnue")
            values = [value]
        elif dim == "status":
            if not _STATUS.match(value):
                raise QueryError(400, "code : 3 chiffres, 1xx…5xx ou - (sans code)")
            values = [value]
        elif dim == "method":
            if value not in METHOD_INDEX:
                raise QueryError(400, "méthode inconnue")
            values = [value]
        elif dim == "probe":
            if value not in probes.FILTERS:
                raise QueryError(400, "sonde : *, secret, exploit, auth, leak ou doubt")
            values = [value]
        elif dim == "ip":
            if value != NO_VALUE:
                _ip_value(value)
            values = [value]
        else:
            values = [value]
        bucket = query["exc" if neg else "inc"].setdefault(dim, [])
        for v in values:
            if v not in bucket:
                bucket.append(v)
        if len(bucket) > len(NON_HUMAN) + MAX_IN:
            raise QueryError(400, "20 valeurs au plus par filtre")
    for side in ("inc", "exc"):
        for dim, values in query[side].items():
            if dim != "cls" and len(values) > MAX_IN:
                raise QueryError(400, "20 valeurs au plus par filtre")
    if query["from"] is not None and query["to"] is not None and query["to"] < query["from"]:
        raise QueryError(400, "to < from")
    return query


def canonical(query: dict) -> str:
    return json.dumps(query, sort_keys=True, separators=(",", ":"))


# --------------------------------------------------------------------------- SQL : conditions

def _ip_cond(value: str) -> tuple[str, list]:
    if value == NO_VALUE:
        return "ip = ?", [hid(K_IP, NO_VALUE)]
    obj = _ip_value(value)
    if isinstance(obj, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        if obj.num_addresses == 1:
            obj = obj.network_address
        elif obj.version == 4:
            return (f"ip IN (SELECT id FROM dim WHERE kind={K_IP} AND ip4 BETWEEN ? AND ?)",
                    [int(obj.network_address), int(obj.broadcast_address)])
        else:
            lo = _signed64(int(obj.network_address) >> 64)
            hi = _signed64(int(obj.broadcast_address) >> 64)
            return f"ip IN (SELECT id FROM dim WHERE kind={K_IP} AND ip6hi BETWEEN ? AND ?)", [lo, hi]
    return "ip = ?", [hid(K_IP, str(obj))]


def _signed64(value: int) -> int:
    return value - (1 << 64) if value >= (1 << 63) else value


def _dim_cond(dim: str, values: list) -> tuple[str, list]:
    col, kind = DIMS[dim]
    if dim == "cls":
        idx = [CLASS_INDEX[v] for v in values]
        return f"cls IN ({','.join('?' * len(idx))})", idx
    if dim == "method":
        idx = [METHOD_INDEX[v] for v in values]
        return f"me IN ({','.join('?' * len(idx))})", idx
    if dim == "status":
        parts, params = [], []
        for v in values:
            if v.endswith("xx"):
                parts.append("st BETWEEN ? AND ?")
                params += [int(v[0]) * 100, int(v[0]) * 100 + 99]
            else:
                parts.append("st = ?")
                params.append(NO_STATUS if v == NO_CODE else int(v))
        return "(" + " OR ".join(parts) + ")", params
    if dim == "ip":
        parts, params = [], []
        for v in values:
            sql, p = _ip_cond(v)
            parts.append(sql)
            params += p
        return "(" + " OR ".join(parts) + ")", params
    if dim == "probe":
        return _probe_cond(values)
    ids = [hid(kind, v) for v in values]
    return f"{col} IN ({','.join('?' * len(ids))})", ids


def _uris_of(kinds) -> str:
    """URI des genres donnés (indices entiers codés en dur) ; ``sens > 0`` active l'index partiel ``dim_sens``."""
    return f"uri IN (SELECT id FROM dim WHERE sens > 0 AND sens IN ({', '.join(str(int(k)) for k in kinds)}))"


# chemins à vérifier s'ils sont servis, nom sûr ou ambigu : tables remplies à la construction par ``probes.level``, seule règle
LEAKS, DOUBTS = "uri IN (SELECT id FROM leak)", "uri IN (SELECT id FROM doubt)"
_TABLES = {"leak": LEAKS, "doubt": DOUBTS}


def _probe_cond(values: list) -> tuple[str, list]:
    """Même règle que ``probes.counts`` : porte d'administration et nom ambigu comptés seulement s'ils sont refusés."""
    refused = set(probes.REFUSED)
    wanted = {probes.SECRET, probes.EXPLOIT} | refused if "*" in values else {probes.KINDS.index(v) for v in values if v not in _TABLES}
    parts = [sql for name, sql in _TABLES.items() if name in values]
    parts += [_uris_of(sorted(wanted - refused))] if wanted - refused else []
    if wanted & refused:
        parts.append(f"({_uris_of(sorted(wanted & refused))} AND st >= 400)")
    return "(" + " OR ".join(parts) + ")", []


def _like(text: str) -> str:
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def build_where(query: dict, *, skip: set = frozenset(), q_ids: dict | None = None) -> tuple[list[str], list, set]:
    """Conditions SQL (sans le temps) et colonnes touchées ; ``skip`` : dimensions ignorées (facette).

    ``q_ids`` : résultat de ``resolve_q`` (texte libre déjà résolu dans ``dim``) ; sinon sous-requêtes ``LIKE``.
    """
    parts, params, cols = [], [], set()
    for side in ("inc", "exc"):
        for dim, values in sorted(query[side].items()):
            if dim in skip or not values:
                continue
            sql, p = _dim_cond(dim, values)
            parts.append(sql if side == "inc" else f"NOT {sql}")
            params += p
            cols.add(DIMS[dim][0])
            if dim == "probe":
                cols.add("st")
    if query.get("q"):
        targets = (("vh", K_VH), ("ua", K_UA), ("uri", K_URI), ("ip", K_IP))
        if q_ids is not None:
            ors = []
            for col, kind in targets:
                ids = q_ids.get(kind) or []
                if ids:
                    ors.append(f"{col} IN ({','.join('?' * len(ids))})")
                    params += ids
                    cols.add(col)
            parts.append("(" + " OR ".join(ors) + ")" if ors else "0")
        else:
            like = _like(query["q"])
            sub = "SELECT id FROM dim WHERE kind={k} AND val LIKE ? ESCAPE '\\'"
            parts.append("(" + " OR ".join(f"{c} IN ({sub.format(k=k)})" for c, k in targets) + ")")
            params += [like] * 4
            cols |= {"vh", "ua", "uri", "ip"}
    return parts, params, cols


Q_IDS_MAX = 5000


def resolve_q(conn_q, text: str) -> dict | None:
    """Texte libre → ids par dimension, résolus **dans dim** (jamais par scan de f) ; ``None`` si trop large."""
    rows = conn_q(f"SELECT kind, id FROM dim WHERE kind IN ({K_VH}, {K_UA}, {K_URI}, {K_IP}) AND val LIKE ? "
                  f"ESCAPE '\\' LIMIT {Q_IDS_MAX + 1}", [_like(text)])
    if len(rows) > Q_IDS_MAX:
        return None
    out: dict = {}
    for kind, ident in rows:
        out.setdefault(kind, []).append(ident)
    return out


_COLUMNS = frozenset(("vh", "ua", "cls", "fam", "ag", "ip", "st", "uri", "me", "nd", "rb", "ub"))


def _cols(exprs) -> set:
    """Colonnes de faits citées dans des expressions SQL codées en dur (``st / 100`` → ``{st}``)."""
    return {w for e in exprs if e for w in re.findall(r"[a-z]+", e) if w in _COLUMNS}


def _ranges_sql(col: str, ranges: list[tuple[int, int]]) -> tuple[str, list]:
    if not ranges:
        return "0", []
    sql = " OR ".join(f"{col} BETWEEN ? AND ?" for _ in ranges)
    return "(" + sql + ")", [x for r in ranges for x in r]


# --------------------------------------------------------------------------- store

class FacetStore:
    """Base de facettes d'une lecture. ``add_many`` (thread-safe, bloquant si la file est pleine), puis
    ``finish()`` (fin d'ingestion), puis ``build()`` (index, rollups ; peut tourner en tâche de fond)."""

    def __init__(self, *, last: int | None = None, since: int | None = None, until: int | None = None,
                 estimated: int = 0, generation: int = 0):
        disk_preflight(estimated)
        base = run_dir()
        self.dir = os.path.join(base, f"gen-{generation}-{secrets.token_hex(3)}")
        os.mkdir(self.dir, 0o700)
        self.path = os.path.join(self.dir, "facets.sqlite")
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        self.last, self.since, self.until = last, since, until
        self.max_ts: int | None = None
        self.status = "ingest"
        self.error: str | None = None
        self.truncated = False
        self.collisions = 0
        self.rows = 0
        self.lines = 0
        self.timed = False  # au moins une durée loggée : latence affichée, rollup rl construit
        self.progress = {"step": "lecture", "done": 0, "total": 0}
        self.rollups: set = set()
        self.rollup_ratio = 3  # un rollup de plus d'un tiers de f est abandonné (0 : toujours gardé, tests)
        self.peaks: list = []
        self.warm: list = []
        self.logs_hint = "/var/log/nginx/access.log*"
        self.fmt = "combined"
        self.view: dict | None = None
        self.watch: dict | None = None  # bloc « À regarder » (``watch.evaluate``) ; ``None`` : pas calculé
        self.peaks_flag: set = set()
        self.families: set = set()
        self.nodes = 1  # nœuds distincts : la facette n'existe qu'à partir de deux
        self.sites = 0
        self._queue: queue.Queue = queue.Queue(maxsize=QUEUE_MAX)
        self._lock = threading.RLock()
        self._build_lock = threading.RLock()  # réentrant : un signal peut fermer depuis le thread qui construit
        self._read: sqlite3.Connection | None = None
        self._deadline = 0.0
        self._cache: OrderedDict = OrderedDict()
        self._closed = False
        self._ready = threading.Event()
        self._w = self._connect_writer()
        self._writer = threading.Thread(target=self._write_loop, name="logpeek-facets", daemon=True)
        self._writer.start()
        with _LIVE_LOCK:
            _LIVE.add(self)

    # ---------------------------------------------------------------- écriture

    def _connect_writer(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)
        for pragma in ("journal_mode=OFF", "synchronous=OFF", "locking_mode=EXCLUSIVE", f"page_size={PAGE_SIZE}",
                       "cache_size=-8192",  # ingestion = ajouts en fin de table : 8 Mo suffisent ; 32 Mo au build "mmap_size=0", "temp_store=FILE",
                       f"max_page_count={MAX_DB_BYTES // PAGE_SIZE}", f"hard_heap_limit={HEAP_LIMIT}",
                       f"soft_heap_limit={SOFT_HEAP}"):
            conn.execute(f"PRAGMA {pragma}")
        conn.executescript("""
            CREATE TABLE f(m INTEGER, vh INTEGER, ua INTEGER, cls INTEGER, fam INTEGER, ag INTEGER, ip INTEGER,
                           st INTEGER, uri INTEGER, me INTEGER, nd INTEGER, rb INTEGER, ub INTEGER, n INTEGER);
            CREATE TABLE dim(id INTEGER, kind INTEGER, val TEXT, ip4 INTEGER, ip6hi INTEGER, sens INTEGER);
            CREATE TABLE uvar(uri INTEGER, h INTEGER);
            CREATE TABLE sz(m INTEGER, vh INTEGER, uri INTEGER, lo INTEGER, hi INTEGER, n INTEGER);
            CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT);
        """)
        return conn

    def add_many(self, records, tz: int | None = None) -> None:
        if self.status != "ingest" or self.truncated:
            return
        self._queue.put(list(records))

    def _write_loop(self) -> None:
        agg: dict = {}
        dims: list = []
        uvars: set = set()
        sizes: dict = {}  # (minute, site, page) → [taille minimale, maximale, réponses] : fichiers au nom ambigu servis
        unread: set = set()  # (minute, site, page) : les mêmes, lus par un format qui ignore la taille
        ids: dict = {k: {} for k in (K_VH, K_UA, K_IP, K_URI, K_FAM, K_AG, K_ND)}  # valeur → id (objets int partagés)
        minutes: dict = {}
        size = [0]
        uas: dict = {}
        tax = taxonomy()
        lo = self.since if self.since is not None else None
        hi = self.until

        def dim(kind: int, value: str, extra=None) -> int:
            table = ids[kind]
            ident = table.get(value)
            if ident is None:
                if size[0] >= SEEN_MAX:
                    for t in ids.values():
                        t.clear()  # pas d'éviction élément par élément (quadratique) ; doublons dédupliqués au build
                    uas.clear()
                    size[0] = 0
                ident = hid(kind, value)
                table[value] = ident
                size[0] += 1
                if extra is None:
                    dims.append((ident, kind, value, None, None, 0))
                else:
                    dims.append((ident, kind, value, *extra))
            return ident

        def ip_extra(value: str):
            try:
                obj = ipaddress.ip_address(value)
            except ValueError:
                return (None, None, 0)
            if obj.version == 4:
                return (int(obj), None, 0)
            return (None, _signed64(int(obj) >> 64), 0)

        def flush() -> None:
            if not agg and not dims:
                return
            try:
                self._w.execute("BEGIN")
                self._w.executemany("INSERT INTO dim VALUES (?,?,?,?,?,?)", dims)
                self._w.executemany("INSERT INTO f VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                    [(*k, n) if len(k) == 13 else (*k, None, None, n) for k, n in agg.items()])
                if sizes:
                    self._w.executemany("INSERT INTO sz VALUES (?,?,?,?,?,?)", [(*k, *v) for k, v in sizes.items()])
                if unread:
                    self._w.executemany("INSERT INTO sz VALUES (?,?,?,NULL,NULL,0)", list(unread))
                if uvars:
                    self._w.executemany("INSERT INTO uvar VALUES (?,?)", list(uvars))
                self._w.execute("COMMIT")
                self.rows += len(agg)
            except sqlite3.Error as exc:
                self._abort_ingest(exc)
            agg.clear()
            dims.clear()
            uvars.clear()
            sizes.clear()
            unread.clear()

        while True:
            batch = self._queue.get()
            if batch is None:
                break
            if self.truncated:
                continue
            for r in batch:
                ts = r[TS]
                if hi is not None and ts > hi:
                    continue
                if self.max_ts is None or ts > self.max_ts:
                    self.max_ts = ts
                    if self.last is not None:
                        bound = ts - self.last - 60
                        lo = bound if self.since is None else max(self.since, bound)
                if lo is not None and ts < lo:
                    continue
                self.lines += 1
                ua = r[UA]
                info = uas.get(ua)
                if info is None:
                    cls, fam, agent = tax.classify(ua)
                    info = (dim(K_UA, ua), CLASS_INDEX[cls], dim(K_FAM, fam), dim(K_AG, agent))
                    self.families.add(fam)
                    if len(uas) > 50_000:
                        uas.clear()
                    uas[ua] = info
                ip = r[IP]
                ip_id = ids[K_IP].get(ip)
                if ip_id is None:
                    ip_id = dim(K_IP, ip, ip_extra(ip))
                path = r[PATH]
                uri_id = ids[K_URI].get(path)
                if uri_id is None:
                    uri_id = dim(K_URI, path, (None, None, probes.kind(path)))
                vh_id = ids[K_VH].get(r[VHOST])
                if vh_id is None:
                    vh_id = dim(K_VH, r[VHOST])
                nd_id = ids[K_ND].get(r[NODE])
                if nd_id is None:
                    nd_id = dim(K_ND, r[NODE])
                if len(r) > 8 and r[8]:
                    uvars.add((uri_id, r[8]))
                minute = ts // 60
                minute = minutes.setdefault(minute, minute)
                if len(minutes) > 4096:
                    minutes.clear()
                key = (minute, vh_id, info[0], info[1], info[2], info[3], ip_id, r[STATUS], uri_id,
                       METHOD_INDEX.get(r[METHOD], 0), nd_id)
                if len(r) > RT:
                    self.timed = self.timed or r[RT] is not None
                    if len(r) > SIZE:
                        if r[SIZE] is None:
                            unread.add((minute, vh_id, uri_id))
                        else:
                            seen = sizes.setdefault((minute, vh_id, uri_id), [r[SIZE], r[SIZE], 0])
                            seen[:] = min(seen[0], r[SIZE]), max(seen[1], r[SIZE]), seen[2] + 1
                    key = (*key, latency.bin_of(r[RT]), latency.bin_of(r[UT]))
                agg[key] = agg.get(key, 0) + 1
            self.progress["done"] = self.lines
            if len(agg) >= FLUSH_KEYS or len(uvars) >= FLUSH_KEYS:
                flush()
        flush()

    def _abort_ingest(self, exc: Exception) -> None:
        try:
            self._w.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        self.truncated = True
        self.error = "base pleine (4 Go) : vue tronquée" if "full" in str(exc).lower() else "écriture interrompue"

    def finish(self) -> None:
        """Fin d'ingestion : vide la file et attend le thread écrivain."""
        if self.status != "ingest":
            return
        self._queue.put(None)
        self._writer.join()
        self.status = "building"

    # ---------------------------------------------------------------- construction

    def set_view(self, report: dict) -> None:
        """Aligne la timeline sur le rapport (t0, pas, barres) et mémorise les pics globaux."""
        series = report.get("series")
        if series:
            win = report.get("window") or {}
            self.view = {"t0": series["t0"], "step": series["step"], "n": series["n"], "tz": report.get("tz", 0),
                         "start": win.get("start"), "end": win.get("end")}
            self.peaks_flag = {i for p in report.get("peaks", []) for i in range(p["a"], p["b"] + 1)}
            self.peaks = [{"id": p["id"], "a": p["a"], "b": p["b"], "label": p["label"], "level": p["level"]}
                          for p in report.get("peaks", [])]
            worst = next((p for p in report.get("peaks", []) if p["id"] == (report.get("verdict") or {}).get("peak")),
                         None)
            self.warm = [""] + ([f"from={worst['start']}&to={worst['end']}"] if worst else [])
        else:
            self.view = None
            self.peaks = []

    def build(self) -> None:
        """Index, rollups, ANALYZE puis connexion de lecture. Sûr à lancer dans un thread."""
        try:
            with self._build_lock:  # close() attend : fermer une connexion en cours d'usage fait planter l'interpréteur
                self.finish()
                if self._closed:
                    return
                self._build()
                self._open_reader()
                self.watch = self._watch()
                self.status = "ready"
            for qs in self.warm:  # vue d'accueil (pire pic) et fenêtre entière : déjà en cache au 1er affichage
                try:
                    self.query(parse_query(qs), budget=WARM_BUDGET_S)
                except (QueryError, sqlite3.Error):
                    pass
        except Exception as exc:  # noqa: BLE001 (le serveur reste sur le repli Aggregator)
            if self._closed:
                return
            self.status = "failed"
            self.error = "construction impossible" if not isinstance(exc, sqlite3.Error) else (
                "base pleine (4 Go)" if "full" in str(exc).lower() else "construction impossible")
        finally:
            self._ready.set()

    def build_async(self) -> threading.Thread:
        thread = threading.Thread(target=self.build, name="logpeek-facets-build", daemon=True)
        thread.start()
        return thread

    def wait_ready(self, timeout: float | None = None) -> bool:
        self._ready.wait(timeout)
        return self.status == "ready"

    def _step(self, name: str, total: int) -> None:
        self.progress["step"] = name
        self.progress["done"] += 1
        self.progress["total"] = total

    def _build(self) -> None:
        w = self._w
        self.progress.update({"step": "index", "done": 0, "total": 10})
        w.execute("PRAGMA cache_size=-16384")
        w.execute("CREATE INDEX f_ua ON f(ua, m)")  # avant l'UPDATE : GROUP BY ua, m dans l'ordre de l'index
        suspicious = CLASS_INDEX["human-suspicious"]
        # même UA « navigateur » depuis plus de N IP distinctes **dans une même minute** : signature de botnet.
        # (Sur toute la fenêtre, une version courante de Chrome dépasse vite 500 IP : faux positif massif.)
        w.execute("UPDATE f SET cls=? WHERE cls=? AND ua IN (SELECT ua FROM f WHERE cls=? GROUP BY ua, m "
                  "HAVING COUNT(DISTINCT ip) > ?)", (suspicious, CLASS_INDEX["human"], CLASS_INDEX["human"],
                                                     taxonomy().many_ips))
        self._step("dictionnaire", 10)
        w.executescript("""
            CREATE TABLE d2(id INTEGER PRIMARY KEY, kind INTEGER, val TEXT, ip4 INTEGER, ip6hi INTEGER, sens INTEGER);
            INSERT OR IGNORE INTO d2 SELECT id, kind, val, ip4, ip6hi, sens FROM dim;
        """)
        self.collisions = w.execute("SELECT COUNT(*) FROM (SELECT id FROM dim GROUP BY id "
                                    "HAVING COUNT(DISTINCT val) > 1)").fetchone()[0]
        w.executescript("""
            DROP TABLE dim; ALTER TABLE d2 RENAME TO dim;
            CREATE INDEX dim_kv ON dim(kind, val);
            CREATE INDEX dim_ip4 ON dim(ip4) WHERE ip4 IS NOT NULL;
            CREATE INDEX dim_ip6 ON dim(ip6hi) WHERE ip6hi IS NOT NULL;
            CREATE INDEX dim_sens ON dim(sens) WHERE sens > 0;
            CREATE TABLE uv AS SELECT uri, COUNT(DISTINCT h) AS v FROM uvar GROUP BY uri;
            DROP TABLE uvar;
            CREATE INDEX uv_uri ON uv(uri);
        """)
        levels = [(ident, probes.level(path)) for ident, path in w.execute("SELECT id, val FROM dim WHERE sens > 0")]
        for name, wanted in (("leak", probes.SURE), ("doubt", probes.MAYBE)):
            w.execute(f"CREATE TABLE {name}(id INTEGER PRIMARY KEY)")
            w.executemany(f"INSERT INTO {name} VALUES (?)", [(ident,) for ident, found in levels if found == wanted])
        self._step("faits", 10)
        for col in ("m", "vh", "cls", "fam", "ag", "ip", "uri", "st", "nd"):
            w.execute(f"CREATE INDEX f_{col} ON f({col}, m)" if col != "m" else "CREATE INDEX f_m ON f(m)")
        if self.timed:  # couvrant et trié par page : le classement se lit en flux, sans tri ni table temporaire
            w.execute(f"CREATE INDEX f_wide ON f({WIDE})")
        self._step("rollups", 10)
        frows = max(1, w.execute("SELECT COUNT(*) FROM f").fetchone()[0])
        v = self.view or {"t0": 0, "step": 60, "n": 0}
        t0, step = int(v["t0"]), int(v["step"])
        m_lo, m_hi = t0 // 60, (t0 + v["n"] * step) // 60 - 1
        specs = {
            # r : grain = barre d'affichage (toute plage de l'UI est alignée sur les barres)
            "r": (f"(m * 60 - {t0}) / {step} AS b, vh, cls, fam, ag, st, nd", "b, vh, cls, fam, ag, st, nd",
                  f"WHERE m BETWEEN {m_lo} AND {m_hi}", ("b", "vh", "fam", "cls", "ag", "nd"), "b"),
            "rh": ("m / 60 AS h, vh, cls, fam, ag, st, nd", "h, vh, cls, fam, ag, st, nd", f"WHERE m BETWEEN {m_lo} AND {m_hi}",
                   ("h", "vh", "fam", "cls", "ag", "nd"), "h"),
            "rip": ("m / 60 AS h, ip", "h, ip", "", ("h", "ip"), "h"),
            # ripw : IP sur la fenêtre entière (sans le temps) — vues larges sans plage sélectionnée
            "ripw": ("vh, cls, fam, nd, ip", "vh, cls, fam, nd, ip", f"WHERE m BETWEEN {m_lo} AND {m_hi}", ("ip",), None),
            # rsip : site × IP sur la fenêtre entière, bien plus petit : filtres de site seuls et bloc « À regarder »
            "rsip": ("vh, ip", "vh, ip", f"WHERE m BETWEEN {m_lo} AND {m_hi}", ("vh",), None),
            "ruri": ("m / 60 AS h, vh, cls, fam, ag, st, uri, me, nd", "h, vh, cls, fam, ag, st, uri, me, nd", "",
                     ("h", "vh", "fam", "uri"), "h"),
        }
        if self.timed:
            # rlw : durées de la fenêtre entière (sans le temps), comme ripw pour les IP
            specs["rlw"] = ("vh, cls, fam, ag, st, nd, rb, ub", "vh, cls, fam, ag, st, nd, rb, ub",
                            f"WHERE rb IS NOT NULL AND m BETWEEN {m_lo} AND {m_hi}", ("vh",), None)
            # rlh : durées par heure et par site, pour le p95 de tous les sites sur une période
            specs["rlh"] = ("m / 60 AS h, vh, rb, ub", "h, vh, rb, ub", "WHERE rb IS NOT NULL", ("h",), "h")
            specs["rl"] = (f"(m * 60 - {t0}) / {step} AS b, vh, cls, fam, ag, st, nd, rb, ub", "b, vh, cls, fam, ag, st, nd, rb, ub",
                           f"WHERE rb IS NOT NULL AND m BETWEEN {m_lo} AND {m_hi}", ("b", "vh"), "b")
        for name, (select, group, where, idx, time_col) in specs.items():
            source = "f INDEXED BY f_wide" if name in ("rsip", "rlh") and self.timed else "f"
            w.execute(f"CREATE TABLE {name} AS SELECT {select}, SUM(n) AS n FROM {source} {where} GROUP BY {group}")
            count = w.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]
            if self.rollup_ratio and count * self.rollup_ratio > frows:  # rollup inutile (botnet) : abandonné
                w.execute(f"DROP TABLE {name}")
                continue
            for col in idx:
                suffix = "" if time_col is None or col == time_col else ", " + time_col
                w.execute(f"CREATE INDEX {name}_{col} ON {name}({col}{suffix})")
            self.rollups.add(name)
            self._step("rollups", 10)
        w.execute("CREATE TABLE tl AS SELECT m, SUM(n) AS n FROM f GROUP BY m")
        w.execute("CREATE INDEX tl_m ON tl(m)")
        fams = [row[0] for row in w.execute("SELECT val FROM dim WHERE kind=?", (K_FAM,))]
        self.families = set(fams)
        self.nodes, self.sites = (w.execute("SELECT COUNT(*) FROM dim WHERE kind=?", (k,)).fetchone()[0] for k in (K_ND, K_VH))
        w.execute("ANALYZE")
        self._step("prêt", 10)
        w.close()
        self._w = None

    def _open_reader(self) -> None:
        uri = "file:" + quote(self.path) + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, check_same_thread=False, isolation_level=None)
        conn.execute("PRAGMA query_only=1")
        conn.execute("PRAGMA temp_store=FILE")
        conn.execute("PRAGMA cache_size=-16384")
        conn.execute("PRAGMA mmap_size=0")
        conn.set_authorizer(_authorizer)
        conn.set_progress_handler(self._progress, 2000)
        self._read = conn

    def _watch(self) -> dict | None:
        """Alertes de toute la fenêtre chargée. Un échec laisse les filtres utilisables : le bloc est dit indisponible."""
        if self.view is None:
            return None
        self._step("points à regarder", 10)
        try:
            return {**_Engine(self, parse_query("")).watch(), "truncated": self.truncated}
        except sqlite3.Error:
            if self._closed:
                raise
            return None

    def _progress(self) -> int:
        return 1 if self._deadline and time.monotonic() > self._deadline else 0

    @property
    def reader(self) -> sqlite3.Connection:
        """Connexion de lecture (tests : vérifier que toute écriture est refusée)."""
        if self._read is None:
            raise FacetsUnavailable("base non prête")
        return self._read

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self.status == "ingest":
            self.truncated = True  # le thread écrivain vide la file sans plus rien écrire
            while self._writer.is_alive():
                try:
                    self._queue.put(None, timeout=0.1)
                    self._writer.join()
                except queue.Full:
                    pass
        for lock in (self._build_lock, self._lock):  # construction puis requête en cours : interrompues, puis attendues
            while not lock.acquire(timeout=0.05):
                for conn in (self._read, self._w):
                    try:
                        if conn is not None:
                            conn.interrupt()
                    except sqlite3.Error:
                        pass
        try:
            for conn in (self._read, self._w):
                try:
                    if conn is not None:
                        conn.close()
                except sqlite3.Error:
                    pass
            self._read = self._w = None
            self.status = "closed"
        finally:
            self._lock.release()
            self._build_lock.release()
        shutil.rmtree(self.dir, ignore_errors=True)
        with _LIVE_LOCK:
            _LIVE.discard(self)

    # ---------------------------------------------------------------- lecture

    def _q(self, sql: str, params: list) -> list:
        return self._read.execute(sql, params).fetchall()

    def labels(self, ids) -> dict:
        ids = [i for i in set(ids) if i is not None]
        out = {}
        for k in range(0, len(ids), 500):
            chunk = ids[k:k + 500]
            for ident, val in self._q(f"SELECT id, val FROM dim WHERE id IN ({','.join('?' * len(chunk))})", chunk):
                out[ident] = val
        return out

    def values(self, facet: str, prefix: str, limit: int = 20) -> list[str]:
        kinds = {"vhost": K_VH, "ua": K_UA, "uri": K_URI, "ip": K_IP, "fam": K_FAM, "agent": K_AG, "node": K_ND}
        if facet not in kinds:
            raise QueryError(400, "facette inconnue")
        _printable(prefix)
        if len(prefix) > MAX_Q:
            raise QueryError(400, "préfixe trop long")
        with self._lock:
            if self._read is None:
                raise QueryError(503, "base fermée")
            self._deadline = time.monotonic() + BUDGET_S
            try:
                rows = self._q("SELECT val FROM dim WHERE kind=? AND val >= ? AND val < ? ORDER BY val LIMIT ?",
                               [kinds[facet], prefix, prefix + "\U0010ffff", limit])
            finally:
                self._deadline = 0.0
        return [r[0] for r in rows]

    def query(self, query: dict, *, budget: float | None = None) -> dict:
        budget = budget or BUDGET_S
        if self.status != "ready" or self._read is None:
            raise QueryError(503, "base en construction")
        key = canonical(query)
        with self._lock:
            if self._read is None:  # fermée entre-temps (autre source ouverte)
                raise QueryError(503, "base fermée")
            hit = self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
                return {**hit, "cached": True}
            started = time.monotonic()
            self._deadline = started + budget
            partial = False
            try:
                engine = _Engine(self, query)
                out = engine.run()
                if self.timed:  # à part : un classement trop long ne prive jamais du reste de la vue
                    self._deadline = time.monotonic() + budget
                    out["slow"] = engine.slow()
            except sqlite3.OperationalError as exc:
                if "interrupt" not in str(exc).lower():
                    raise
                partial = True
                out = {"message": "affine (vhost, bot ou plage)"}
            finally:
                self._deadline = 0.0
            out["partial"] = partial
            out["watch"] = self.watch
            out["truncated"] = self.truncated
            out["took_ms"] = round((time.monotonic() - started) * 1000, 1)
            if not partial and not (out.get("slow") or {}).get("partial"):
                self._cache[key] = out
                weight = sum(map(_sites_in, self._cache.values()))
                while len(self._cache) > 1 and (len(self._cache) > LRU_SIZE or weight > LRU_SITES):
                    weight -= _sites_in(self._cache.popitem(last=False)[1])
            return out

    # ---------------------------------------------------------------- export

    def export_cube(self, *, mask_ip: bool = False) -> dict:
        """Cube figé ``[bucket, vh, cls, fam, classe_http, n]`` + tops IP/URI/UA des 10 couples les plus lourds."""
        if self.status != "ready" or self.view is None:
            return {}
        with self._lock:
            self._deadline = time.monotonic() + 30
            try:
                return self._export_cube(mask_ip)
            finally:
                self._deadline = 0.0

    def _export_cube(self, mask_ip: bool) -> dict:
        v = self.view
        t0, step, n = v["t0"], v["step"], v["n"]
        m0, m1 = t0 // 60, (t0 + n * step) // 60 - 1
        if "r" in self.rollups:
            rows = self._q("SELECT b, vh, cls, fam, st / 100, SUM(n) FROM r WHERE b BETWEEN ? AND ? "
                           "GROUP BY 1, 2, 3, 4, 5", [0, n - 1])
        else:
            rows = self._q("SELECT (m * 60 - ?) / ?, vh, cls, fam, st / 100, SUM(n) FROM f "
                           "WHERE m BETWEEN ? AND ? GROUP BY 1, 2, 3, 4, 5", [t0, step, m0, m1])
        totals: dict = {}
        for _b, vh, _c, _f, _h, cnt in rows:
            totals[vh] = totals.get(vh, 0) + cnt
        names = self.labels(list(totals) + [r[3] for r in rows])
        vh_rank = sorted(totals, key=totals.get, reverse=True)
        for keep in (len(vh_rank), 100, 50, 15, 8):
            kept = set(vh_rank[:keep])
            vh_labels = [names.get(x, "?") for x in vh_rank[:keep]] + (["autres"] if keep < len(vh_rank) else [])
            vh_index = {x: i for i, x in enumerate(vh_rank[:keep])}
            other = len(vh_labels) - 1
            fam_labels: list = []
            fam_index: dict = {}
            cube: dict = {}
            for b, vh, c, fm, h, cnt in rows:
                fi = fam_index.get(fm)
                if fi is None:
                    fi = fam_index[fm] = len(fam_labels)
                    fam_labels.append(names.get(fm, "?"))
                hc = h - 2 if 2 <= h <= 5 else 4
                k = (b, vh_index.get(vh, other) if vh in kept else other, c, fi, hc)
                cube[k] = cube.get(k, 0) + cnt
            cells = [[*k, cnt] for k, cnt in cube.items()]
            size = len(json.dumps(cells, separators=(",", ":")))
            if size <= EXPORT_MAX * 0.8:
                break
        # tops figés des 10 couples (vhost, famille) les plus lourds
        pairs: dict = {}
        for _b, vh, _c, fm, _h, cnt in rows:
            pairs[(vh, fm)] = pairs.get((vh, fm), 0) + cnt
        pairs = [(vh, fm, cnt) for (vh, fm), cnt in sorted(pairs.items(), key=lambda kv: -kv[1])[:10]]
        tops = []
        for vh, fm, cnt in pairs:
            entry = {"vh": names.get(vh) or self.labels([vh]).get(vh, "?"), "fam": names.get(fm, "?"), "n": cnt}
            for col, label in (("ip", "ip"), ("uri", "uri"), ("ua", "ua")):
                top = self._q(f"SELECT {col}, SUM(n) FROM f WHERE vh = ? AND fam = ? AND m BETWEEN ? AND ? "
                              f"GROUP BY 1 ORDER BY 2 DESC LIMIT 10", [vh, fm, m0, m1])
                lab = self.labels([t[0] for t in top])
                values = [[lab.get(t[0], "?"), t[1]] for t in top]
                if col == "ip" and mask_ip:
                    values = mask_ips(values)
                entry[label] = values
            tops.append(entry)
        cube_out = {"t0": t0, "step": step, "n": n, "vhosts": vh_labels, "fams": fam_labels,
                    "classes": list(CLASSES), "cells": cells, "tops": tops, "ghost": None}
        if len(json.dumps(cube_out, separators=(",", ":"))) > EXPORT_MAX:
            cube_out["tops"] = []
        return cube_out


def _sites_in(view: dict) -> int:
    return len((view["facets"].get("vhost") or {}).get("rows") or [])


def mask_ips(values: list) -> list:
    """Tronque des IP en /24 (IPv4) ou /48 (IPv6) et regroupe les compteurs."""
    out: dict = {}
    for ip, cnt in values:
        try:
            obj = ipaddress.ip_address(ip)
            net = ipaddress.ip_network(f"{obj}/{24 if obj.version == 4 else 48}", strict=False)
            key = str(net)
        except ValueError:
            key = "non-IP"
        out[key] = out.get(key, 0) + cnt
    return sorted(([k, v] for k, v in out.items()), key=lambda kv: -kv[1])


def _authorizer(action, arg1, arg2, _db, _src):
    if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ):
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in ALLOWED_FUNCTIONS:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


# --------------------------------------------------------------------------- moteur d'une requête

class _Engine:
    """Calcule une vue : totaux W et baseline B, timeline filtrée + fantôme, facettes, causes, actions."""

    def __init__(self, store: FacetStore, query: dict):
        self.s = store
        self.qr = query
        v = store.view or {}
        self.t0, self.step, self.n = v.get("t0", 0), v.get("step", 60), v.get("n", 0)
        self.tz = v.get("tz", 0)
        self.m_lo, self.m_hi = self.t0 // 60, (self.t0 + self.n * self.step) // 60 - 1
        self.q_ids = resolve_q(store._q, query["q"]) if query.get("q") else None

    def where(self, skip: set = frozenset()) -> tuple:
        return build_where(self.qr, skip=skip, q_ids=self.q_ids)

    # -- fenêtres

    def _snap(self) -> tuple[int, int, bool]:
        """Indices de barres [a, b] de la sélection temporelle (bornée à la timeline)."""
        q = self.qr
        if q["from"] is None and q["to"] is None:
            return 0, self.n - 1, False
        a = 0 if q["from"] is None else (q["from"] - self.t0) // self.step
        b = self.n - 1 if q["to"] is None else -(-(q["to"] - self.t0) // self.step) - 1
        a, b = max(0, min(self.n - 1, a)), max(0, min(self.n - 1, b))
        if b < a:
            b = a
        return a, b, True

    def _minutes(self, a: int, b: int) -> tuple[int, int]:
        return (self.t0 + a * self.step) // 60, (self.t0 + (b + 1) * self.step) // 60 - 1

    def _idx_ranges(self, idx: list[int]) -> list[tuple[int, int]]:
        ranges: list = []
        for i in sorted(idx):
            if ranges and ranges[-1][1] == i - 1:
                ranges[-1][1] = i
            else:
                ranges.append([i, i])
        return [self._minutes(a, b) for a, b in ranges]

    # -- primitives SQL

    def _bucket_ranges(self, ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
        return [((m0 * 60 - self.t0) // self.step, ((m1 + 1) * 60 - self.t0) // self.step - 1) for m0, m1 in ranges]

    def _facts(self, cols: set, ranges, skip: set = frozenset()) -> str:
        """Table des faits, ou son index couvrant ``f_wide`` quand la requête lit au moins un quart de la période sans
        filtre sélectif : sinon SQLite part de l'index du temps ou du filtre et relit la table ligne à ligne. ``f_wide``
        est trié par page puis par site : un filtre de page y mène droit, avec ou sans filtre de site. ``skip`` :
        filtres que la requête ignore."""
        inc = set(self.qr["inc"]) - skip
        few = bool((SELECTIVE - ({"vhost"} if "uri" in inc else set())) & inc) or (self.q_ids is not None and sum(map(len, self.q_ids.values())) <= MAX_IN)
        wide = self.s.timed and 4 * sum(m1 - m0 + 1 for m0, m1 in ranges) * 60 >= self.n * self.step
        return "f INDEXED BY f_wide" if wide and not few and cols <= WIDE_COLS else "f"

    def _hourly(self, hourly: str | None, cols: set) -> bool:
        return bool(hourly) and hourly in self.s.rollups and cols <= H_COLS[hourly]

    def _split_hours(self, ranges):
        hours, edges = [], []
        for m0, m1 in ranges:
            h0, h1 = -(-m0 // 60), (m1 + 1) // 60 - 1
            if h1 >= h0:
                hours.append((h0, h1))
                if m0 < h0 * 60:
                    edges.append((m0, h0 * 60 - 1))
                if (h1 + 1) * 60 <= m1:
                    edges.append(((h1 + 1) * 60, m1))
            else:
                edges.append((m0, m1))
        return hours, edges

    def _sum_group(self, group: list[str], where: tuple, ranges: list[tuple[int, int]], *, extra: tuple = ("", []),
                   order_limit: int | None = None, hourly: str | None = None, timeline: bool = False,
                   skip: set = frozenset()) -> list:
        """SUM(n) groupé, routé vers le plus petit rollup compatible : ``r`` (barres), ``rip`` / ``ruri`` (heures
        pleines + ``f`` aux bords), sinon ``f``. ``timeline`` : 1er groupe = indice de barre."""
        parts, params, cols = where
        cols = cols | _cols(group) | _cols([extra[0]])
        conds = " AND ".join(parts + ([extra[0]] if extra[0] else []))
        cparams = params + list(extra[1])
        use_r = "r" in self.s.rollups and cols <= R_COLS
        use_l = "rl" in self.s.rollups and bool(cols & L_COLS) and cols <= R_COLS | L_COLS
        if timeline:
            group = ["b" if use_r else f"(m * 60 - {int(self.t0)}) / {int(self.step)}", *group]
        gl = ", ".join(group)
        tail = (f" GROUP BY {gl}" + (f" ORDER BY SUM(n) DESC, {gl} LIMIT {int(order_limit)}" if order_limit else "")) \
            if group else ""
        lead = gl + ", " if group else ""
        if not use_r and not timeline and hourly is None and "ruri" in self.s.rollups and cols <= H_COLS["ruri"]:
            hourly = "ruri"  # ex. filtre URI : heures pleines depuis ruri plutôt qu'un scan de f
        if not use_r and not timeline and self._hourly(hourly, cols):
            hours, edges = self._split_hours(ranges)
            hsql, hp = _ranges_sql("h", hours)
            esql, ep = _ranges_sql("m", edges)
            where_h = " AND ".join([hsql] + ([conds] if conds else []))
            where_e = " AND ".join([esql] + ([conds] if conds else []))
            select = ", ".join(sorted(_cols(group)) + ["n"])  # colonnes brutes ; expressions dans la requête externe
            sql = (f"SELECT {lead}SUM(n) FROM (SELECT {select} FROM {hourly} WHERE {where_h} "
                   f"UNION ALL SELECT {select} FROM f WHERE {where_e}){tail}")
            return self.s._q(sql, hp + cparams + ep + cparams)
        if use_r and not timeline and "rh" in self.s.rollups:
            hours, edges = self._split_hours(ranges)
            if hours:  # heures pleines depuis rh, bords (alignés sur les barres) depuis r
                hsql, hp = _ranges_sql("h", hours)
                esql, ep = _ranges_sql("b", self._bucket_ranges(edges))
                where_h = " AND ".join([hsql] + ([conds] if conds else []))
                where_e = " AND ".join([esql] + ([conds] if conds else []))
                select = ", ".join(sorted(_cols(group)) + ["n"])  # colonnes brutes ; expressions dans la requête externe
                sql = (f"SELECT {lead}SUM(n) FROM (SELECT {select} FROM rh WHERE {where_h} "
                       f"UNION ALL SELECT {select} FROM r WHERE {where_e}){tail}")
                return self.s._q(sql, hp + cparams + ep + cparams)
        if cols & L_COLS and cols <= R_COLS | L_COLS and "rlw" in self.s.rollups and not timeline \
                and ranges == [(self.m_lo, self.m_hi)]:
            return self.s._q(f"SELECT {lead}SUM(n) FROM rlw WHERE {conds or '1'}{tail}", cparams)
        if use_r or use_l:
            tsql, tp = _ranges_sql("b", self._bucket_ranges(ranges))
            table = "r" if use_r else "rl"
        else:
            tsql, tp = _ranges_sql("m", ranges)
            table = self._facts(cols, ranges, skip) if _cols([extra[0]]) <= L_COLS else "f"  # ``extra`` : liste courte de valeurs
        where_sql = " AND ".join([tsql] + ([conds] if conds else []))
        return self.s._q(f"SELECT {lead}SUM(n) FROM {table} WHERE {where_sql}{tail}", tp + cparams)

    # -- calcul

    def run(self) -> dict:
        q = self.qr
        a, b, selected = self._snap()
        win = [self._minutes(a, b)]
        full = [(self.m_lo, self.m_hi)]
        where = self.where()
        # baseline D11 : reference_window() existante, repli médiane
        if selected:
            ref_idx, side = analyzer.reference_window(a, b, self.n, self.s.peaks_flag, self.step)
            base = self._idx_ranges(ref_idx)
            base_minutes = len(ref_idx) * self.step / 60
            base_label = self._base_label(ref_idx, side)
        else:
            ref_idx, side, base, base_minutes, base_label = [], "median", [], 0, "médiane de la fenêtre"
        w_minutes = (b - a + 1) * self.step / 60

        # timeline filtrée (sans le temps) + fantôme
        tl_cls = [[0] * 5 for _ in range(self.n)]
        for bi, h, cnt in self._sum_group(["st / 100"], where, full, timeline=True):
            if 0 <= bi < self.n:
                tl_cls[bi][h - 2 if 2 <= h <= 5 else 4] += cnt
        ghost = [0] * self.n
        for bi, cnt in self.s._q(f"SELECT (m * 60 - ?) / ?, SUM(n) FROM tl WHERE m BETWEEN ? AND ? GROUP BY 1",
                                 [self.t0, self.step, self.m_lo, self.m_hi]):
            if 0 <= bi < self.n:
                ghost[bi] += cnt
        series = [sum(c) for c in tl_cls]
        c5 = [c[3] for c in tl_cls]
        windows, _base, _thr = analyzer.detect_peaks(series, c5, self.step / 60, 3.0)
        peaks = [{"id": i + 1, "a": pa, "b": pb, "label": self._span(pa, pb),
                  "level": "crit" if sum(c5[pa:pb + 1]) >= 0.15 * max(1, sum(series[pa:pb + 1])) else "warn"}
                 for i, (pa, pb) in enumerate(windows)]

        # totaux W et B
        tot = self._totals(where, win)
        tot["minutes"] = w_minutes
        tot["global_n"] = sum(ghost[a:b + 1])
        tot["max_rpm"] = round(max(series[a:b + 1] or [0]) / (self.step / 60), 3)
        # mêmes barres que le pic, et sans le plancher de detect_peaks : la médiane ne le dépasse jamais
        tot["median_rpm"] = round(analyzer.median(series[a:b + 1]) / (self.step / 60), 3)
        btot = self._totals(where, base) if base else None
        if btot is not None:
            btot["minutes"] = base_minutes
            btot["max_rpm"] = round(max([series[i] for i in ref_idx] or [0]) / (self.step / 60), 3)
            btot["global_n"] = sum(ghost[i] for i in ref_idx)
        self.times = self._site_times(win)
        tot["latency"] = self._view_latency()
        if btot is not None:
            btot["latency"] = self._latency(where, base)
        self.passes = {}
        ip_pass = self._pass("ip", where, win)
        tot.update({"ips": ip_pass["count"], "nets": ip_pass["nets"], "nets_capped": ip_pass.get("nets_capped", False)})
        uri_pass = self._pass("uri", where, win)
        tot["uris"] = uri_pass["count"]
        if "ip" not in q["inc"] and "ip" not in q["exc"]:
            self.passes["ip"] = ip_pass  # mêmes filtres : la facette IP réutilise la passe
        if "uri" not in q["inc"] and "uri" not in q["exc"]:
            self.passes["uri"] = uri_pass

        self.probed: set = set()  # chemins comptés comme sondes dans cette vue
        sens = self._sensitive(where, win)
        facets = {}
        for name in q["facets"]:
            facets[name] = self._facet(name, win, base, q["top"])
        tot["vhosts_total"] = self.s.sites

        from . import actions as actions_mod
        from . import verdict as verdict_mod
        ctx = {"w": tot, "b": btot, "facets": facets, "sensitive": sens, "base_label": base_label,
               "selected": selected, "query": q}
        causes = verdict_mod.causes(ctx)
        kpis = verdict_mod.kpis(ctx)
        acts = actions_mod.for_view(q, facets, causes, logs_hint=self.s.logs_hint, fmt=self.s.fmt,
                                    sensitive=sens)
        return {
            "window": {"a": a, "b": b, "selected": selected, "from": self.t0 + a * self.step,
                       "to": self.t0 + (b + 1) * self.step, "label": self._span(a, b)},
            "baseline": {"label": base_label, "side": side, "minutes": base_minutes,
                         "a": min(ref_idx) if ref_idx else None, "b": max(ref_idx) if ref_idx else None},
            "totals": tot, "base_totals": btot,
            "timeline": {"t0": self.t0, "step": self.step, "n": self.n, "cls": tl_cls, "ghost": ghost,
                         "peaks": peaks, "global_peaks": self.s.peaks},
            "facets": facets, "sensitive": sens, "causes": causes, "kpis": kpis, "actions": acts,
            "unverified": UNVERIFIED, "collisions": self.s.collisions,
        }

    def _span(self, a: int, b: int) -> str:
        return f"{analyzer.hhmm(self.t0 + a * self.step, self.tz)}–{analyzer.hhmm(self.t0 + (b + 1) * self.step, self.tz)}"

    def _base_label(self, ref_idx: list, side: str) -> str:
        if not ref_idx:
            return "sans période de référence"
        minutes = len(ref_idx) * self.step / 60
        dur = f"{minutes / 60:g} h" if minutes >= 60 and minutes % 30 == 0 else f"{minutes:g} min"
        return f"{dur} {'avant' if side == 'avant' else 'après'}"

    def _totals(self, where, ranges) -> dict:
        cls = [0] * 5
        codes = {"429": 0, "444": 0, "499": 0}
        n = 0
        bots = 0
        rows = self._sum_group(["st", "cls"], where, ranges)
        for st, c, cnt in rows:
            n += cnt
            k = st // 100 - 2 if 200 <= st < 600 else 4
            cls[k] += cnt
            if str(st) in codes:
                codes[str(st)] += cnt
            if CLASSES[c] in NON_HUMAN:
                bots += cnt
        vh = self._sum_group(["vh"], where, ranges)
        return {"n": n, "cls": cls, "codes": codes, "bots_n": bots, "vhosts_hit": len(vh)}

    def _latency(self, where, ranges) -> dict | None:
        """Percentiles de durée (requête et upstream) ; ``None`` si les logs n'en portent pas."""
        if not self.s.timed or not ranges:
            return None
        rt: dict = {}
        ut: dict = {}
        for rb, ub, cnt in self._sum_group(["rb", "ub"], where, ranges, extra=("rb IS NOT NULL", []), hourly="rlh"):
            rt[rb] = rt.get(rb, 0) + cnt
            if ub is not None:
                ut[ub] = ut.get(ub, 0) + cnt
        return latency.summary(rt, ut)

    def _site_times(self, win: list) -> dict:
        """``{site: (durées, durées upstream)}`` en histogrammes, hors filtre de site comme la facette Vhosts : une seule
        lecture sert au p95 de chaque site, au classement des plus lents et au chiffre de la vue."""
        out: dict = {}
        if self.s.timed:
            whole = win == [(self.m_lo, self.m_hi)]  # fenêtre entière : rlw, encore plus petit
            for vh, rb, ub, n in self._sum_group(["vh", "rb", "ub"], self.where({"vhost"}), win, extra=("rb IS NOT NULL", []),
                                                 hourly=None if whole else "rlh", skip={"vhost"}):
                rt, ut = out.setdefault(vh, ({}, {}))
                rt[rb] = rt.get(rb, 0) + n
                if ub is not None:
                    ut[ub] = ut.get(ub, 0) + n
        return out

    def _kept_times(self) -> dict:
        """Les mêmes, pour les seuls sites que garde le filtre de site."""
        inc, exc = ({hid(K_VH, v) for v in self.qr[side].get("vhost", ())} for side in ("inc", "exc"))
        return {vh: times for vh, times in self.times.items() if (not inc or vh in inc) and vh not in exc}

    def _view_latency(self) -> dict | None:
        rt: dict = {}
        ut: dict = {}
        for hists in self._kept_times().values():
            for total, hist in zip((rt, ut), hists):
                for b, n in hist.items():
                    total[b] = total.get(b, 0) + n
        return latency.summary(rt, ut)

    def slow(self) -> dict | None:
        """Sites et pages les plus lents de la vue : ``{vhost: [...], uri: [...]}`` ; ``None`` sans durée classable.

        Une page est comptée par site : ``/`` de deux sites, ce sont deux pages. ``{"partial": True}`` : budget dépassé.
        """
        a, b, _ = self._snap()
        parts, params, cols = self.where()
        tsql, tp = _ranges_sql("m", [self._minutes(a, b)])
        cond = " AND ".join([tsql, "rb IS NOT NULL", *parts])
        # vue large : tout l'index couvrant, en flux ; vue étroite : SQLite part de l'index du temps ou du filtre
        table = "f INDEXED BY f_wide" if cols <= WIDE_COLS and 4 * (b - a + 1) >= self.n else "f"
        top = self.qr["top"]
        try:
            pages = latency.slowest(latency.histograms(((uri, vh), rb, n) for uri, vh, rb, n in self.s._read.execute(
                f"SELECT uri, vh, rb, SUM(n) FROM {table} WHERE {cond} GROUP BY uri, vh, rb ORDER BY uri, vh, rb",
                tp + params)), top)
        except sqlite3.OperationalError as exc:
            if "interrupt" not in str(exc).lower():
                raise
            return {"partial": True, "vhost": [], "uri": []}
        sites = latency.slowest(((vh, rt) for vh, (rt, _) in self._kept_times().items()), top)
        lab = self.s.labels([k for k, *_ in sites] + [x for k, *_ in pages for x in k])
        site_rows = [{"v": lab.get(k, "?"), "n": n, "p50": p50, "p95": p95} for k, n, p50, p95 in sites]
        page_rows = [{"v": lab.get(uri, "?"), "vhost": lab.get(vh, "?"), "n": n, "p50": p50, "p95": p95}
                     for (uri, vh), n, p50, p95 in pages]
        if [r["v"] for r in site_rows] == [NO_VALUE]:  # logs sans site : rien à classer
            site_rows = []
        return {"vhost": site_rows, "uri": page_rows, "min": latency.MIN_RANKED} if site_rows or page_rows else None

    def watch(self) -> dict:
        """Entrées du bloc « À regarder » : par site, par couple (site, IP), par IP et par fichier sensible, sur toute la
        fenêtre."""
        full, every = [(self.m_lo, self.m_hi)], ([], [], set())
        sites: dict = {}
        for vh, st, n in self._sum_group(["vh", "st"], every, full):
            row = sites.setdefault(vh, {"n": 0, "c5": 0, "rt": {}})
            row["n"] += n
            row["c5"] += n if 500 <= st < 600 else 0
        if self.s.timed:
            for vh, rb, n in self._sum_group(["vh", "rb"], every, full, extra=("rb IS NOT NULL", [])):
                sites[vh]["rt"][rb] = n
        unread = hid(K_IP, NO_VALUE)
        scans: dict = {}
        codes = ", ".join(str(int(c)) for c in thresholds.SCAN_CODES)
        for ip, vh, n in self._sum_group(["ip", "vh"], every, full, extra=(f"st IN ({codes})", [])):
            if ip != unread:
                row = scans.setdefault(ip, [0, 0, []])
                row[0] += n
                row[2].append(vh)
        scans = {ip: row for ip, row in scans.items() if row[0] >= thresholds.SCAN_MIN}
        busy = {vh: s["n"] for vh, s in sites.items() if s["n"] >= thresholds.IP_SITE_MIN}
        shares = []
        if "rsip" in self.s.rollups:
            pairs = self.s._read.execute("SELECT ip, vh, n FROM rsip")
        else:
            tsql, tp = _ranges_sql("m", full)
            pairs = self.s._read.execute(f"SELECT ip, vh, SUM(n) FROM {self._facts({'ip', 'vh'}, full)} WHERE {tsql} GROUP BY ip, vh", tp)
        for ip, vh, n in pairs:
            if ip in scans:
                scans[ip][1] += n
            if ip != unread and vh in busy and n > thresholds.IP_SHARE * busy[vh]:
                shares.append((vh, ip, n, busy[vh]))
        leaks: dict = {}  # site → [demandes, {(chemin, code): réponses servies}, y a-t-il aussi des HEAD à écarter ?]
        for vh, uri, st, me, n in self._sum_group(["vh", "uri", "st", "me"], every, full, extra=(LEAKS, [])):
            row = leaks.setdefault(vh, [0, {}, False])
            row[0] += n
            if probes.served(st, METHODS[me]):
                row[1][(uri, st)] = row[1].get((uri, st), 0) + n
            row[2] |= METHODS[me] == "HEAD"
        leaks = {vh: row for vh, row in leaks.items() if row[1]}
        lab = self.s.labels([*sites, *scans, *(row[1] for row in shares), *(uri for _, hits, _ in leaks.values() for uri, _ in hits)])
        for vh, row in sites.items():
            row["v"] = lab.get(vh, "?")
        return watch.evaluate(list(sites.values()), [(lab.get(vh, "?"), lab.get(ip, "?"), n, total) for vh, ip, n, total in shares],
                              [(lab.get(ip, "?"), hits, n, [lab.get(vh, "?") for vh in vhs]) for ip, (hits, n, vhs) in scans.items()],
                              [(lab.get(vh, "?"), {(lab.get(uri, "?"), st): n for (uri, st), n in hits.items()}, asked, heads)
                               for vh, (asked, hits, heads) in leaks.items()], self._doubts(every, full, scans),
                              timed=self.s.timed)

    def _doubts(self, every: tuple, full: list, scans: dict) -> list:
        """Fichiers au nom ambigu servis, par site, avec leurs deux indices : taille des réponses et visiteurs qui les ont reçus.
        ``scans`` : IP au-dessus de ``SCAN_MIN`` refus. Rien de tout cela n'est lu si aucun n'a été servi."""
        read = self.s._read.execute
        if not read("SELECT 1 FROM doubt LIMIT 1").fetchone():
            return []
        files: dict = {}
        heads = set()
        for vh, uri, st, me, n in self._sum_group(["vh", "uri", "st", "me"], every, full, extra=(DOUBTS, [])):
            row = files.setdefault((vh, uri), {"hits": {}, "asked": 0, "size": None, "ips": 0, "probing": 0})
            row["asked"] += n
            if probes.served(st, METHODS[me]):
                row["hits"][st] = row["hits"].get(st, 0) + n
            elif METHODS[me] == "HEAD":
                heads.add(vh)
        files = {key: row for key, row in files.items() if row["hits"]}
        if not files:
            return []
        tsql, tp = _ranges_sql("m", full)
        for vh, uri, lo, hi, known, unread_size in read(f"SELECT vh, uri, MIN(lo), MAX(hi), SUM(n), MAX(lo IS NULL) FROM sz WHERE {tsql} GROUP BY vh, uri", tp):
            if (vh, uri) in files:
                files[vh, uri].update(size=(lo, hi, known) if known else None, unread=bool(unread_size))
        cond, params = _probe_cond(["secret", "exploit"])  # ni nom ambigu ni porte d'administration refusés : un visiteur ordinaire en fait
        probing = set(scans) | {ip for ip, _ in read(f"SELECT ip, SUM(n) FROM f WHERE {tsql} AND {cond} GROUP BY ip HAVING SUM(n) >= ?",
                                                     [*tp, *params, thresholds.KEY_PROBES])}
        codes, unread = ", ".join(str(int(c)) for c in thresholds.LEAK_CODES), hid(K_IP, NO_VALUE)
        for vh, uri, ip in read(f"SELECT vh, uri, ip FROM f WHERE {tsql} AND {DOUBTS} AND st IN ({codes}) AND me != ? GROUP BY vh, uri, ip",
                                [*tp, METHOD_INDEX["HEAD"]]):
            if ip != unread:
                files[vh, uri]["ips"] += 1
                files[vh, uri]["probing"] += ip in probing
        lab = self.s.labels({ident for key in files for ident in key})
        sites: dict = {}
        for (vh, uri), row in files.items():
            sites.setdefault(vh, []).append({**row, "path": lab.get(uri, "?")})
        return [(lab.get(vh, "?"), rows, vh in heads) for vh, rows in sites.items()]

    def _pass(self, col: str, where, ranges) -> dict:
        """Une seule passe en flux groupée par IP (ou URI) : nombre distinct, réseaux /24|/64 distincts (plafonnés),
        top-N (tas borné), grain réseau. Le curseur est itéré : la RAM ne dépend pas du nombre d'IP."""
        inner, params = self._inner_sql(col, where, ranges)
        top = max(self.qr["top"], 15)
        heap: list = []
        count = 0
        if col == "uri":
            for k, n in self.s._read.execute(f"SELECT k, n FROM ({inner})", params):
                count += 1
                _keep(heap, top, n, k)
            return {"count": count, "nets": 0, "top": _top(heap), "net": []}
        nets: set = set()
        capped = False
        grain = self.qr["net"]
        s4, s6 = (8, 0) if grain == "24" else (16, 16)
        agg: dict = {}
        unread = hid(K_IP, NO_VALUE)  # IP non lue : une ligne du tableau, pas une adresse de plus
        for k, n, ip4, ip6 in self.s._read.execute(
                f"SELECT x.k, x.n, d.ip4, d.ip6hi FROM ({inner}) x LEFT JOIN dim d ON d.id = x.k", params):
            count += k != unread
            _keep(heap, top, n, k)
            if not capped and (ip4 is not None or ip6 is not None):
                nets.add((ip4 >> 8, 0) if ip4 is not None else (ip6, 1))
                capped = len(nets) >= NETS_MAX
            if grain != "ip" and len(agg) < NETS_MAX:
                key = (None if ip4 is None else ip4 >> s4, None if ip6 is None else ip6 >> s6)
                agg[key] = agg.get(key, 0) + n
        net_rows = heapq.nlargest(top, agg.items(), key=_SECOND) if grain != "ip" else []
        return {"count": count, "nets": len(nets), "nets_capped": capped, "top": _top(heap),
                "net": [(_net_label(k4, k6, s4, s6), n) for (k4, k6), n in net_rows]}

    def _inner_sql(self, col: str, where, ranges) -> tuple[str, list]:
        """``SELECT col AS k, SUM(n) AS n … GROUP BY col`` (rollup horaire si possible) — pour sous-requête."""
        parts, params, cols = where
        cols = cols | {col}
        conds = " AND ".join(parts)
        hourly = {"ip": "rip", "uri": "ruri"}.get(col)
        if col == "ip" and ranges == [(self.m_lo, self.m_hi)]:
            table = next((t for t, has in (("rsip", {"ip", "vh"}), ("ripw", W_COLS)) if t in self.s.rollups and cols <= has), None)
            if table:
                return f"SELECT ip AS k, SUM(n) AS n FROM {table} WHERE {conds or '1'} GROUP BY ip", list(params)
        if self._hourly(hourly, cols):
            hours, edges = self._split_hours(ranges)
            hsql, hp = _ranges_sql("h", hours)
            esql, ep = _ranges_sql("m", edges)
            wh = " AND ".join([hsql] + ([conds] if conds else []))
            we = " AND ".join([esql] + ([conds] if conds else []))
            return (f"SELECT {col} AS k, SUM(n) AS n FROM (SELECT {col}, n FROM {hourly} WHERE {wh} UNION ALL "
                    f"SELECT {col}, n FROM f WHERE {we}) GROUP BY {col}", hp + params + ep + params)
        tsql, tp = _ranges_sql("m", ranges)
        wsql = " AND ".join([tsql] + ([conds] if conds else []))
        # « + » : sans lui, SQLite parcourt tout l'index de la colonne groupée au lieu de partir du filtre (100 × plus lent)
        return f"SELECT {col} AS k, SUM(n) AS n FROM {self._facts(cols, ranges)} WHERE {wsql} GROUP BY +{col}", tp + params

    def _facet(self, name: str, win, base, top: int) -> dict:
        q = self.qr
        where = self.where(FACET_OWN[name])
        total = self._sum_group([], where, win)[0][0] or 0
        rows_out: list = []
        if name == "vhost":
            sites: dict = {}  # tous les sites de la vue : la page les cherche, les trie et les déroule elle-même
            for vh, h, cnt in self._sum_group(["vh", "st / 100"], where, win):
                row = sites.setdefault(vh, [0, 0])
                row[0] += cnt
                row[1] += cnt if h == 5 else 0
            before = dict(self._sum_group(["vh"], where, base)) if base else {}
            lab = self.s.labels(list(sites))
            rows_out = [{"v": lab.get(vh, "?"), "n": n, "b": before.get(vh), "c5": c5} for vh, (n, c5) in sites.items()]
            if self.times:  # sans durée dans le log : pas de p95 du tout ; trop peu de durées : p95 vide
                p95 = {vh: p95 for vh, _, _, p95 in latency.slowest(((vh, rt) for vh, (rt, _) in self.times.items()), len(self.times))}
                for row, vh in zip(rows_out, sites):
                    row["p95"] = p95.get(vh)
            rows_out.sort(key=lambda r: (-r["n"], r["v"]))
        elif name == "bot":
            rows = self._sum_group(["cls", "fam", "ag"], where, win, order_limit=max(top * 4, 60))
            ags = [r[2] for r in rows]
            basec = self._base_counts(["cls", "fam", "ag"], where, base, "ag", ags)
            lab = self.s.labels([r[1] for r in rows] + ags)
            tax = taxonomy()
            for c, fm, ag, cnt in rows:
                agent = lab.get(ag, "?")
                meta = tax.meta(agent)
                rows_out.append({"cls": CLASSES[c], "fam": lab.get(fm, "?"), "v": agent, "n": cnt,
                                 "b": basec.get((c, fm, ag)), "robots": meta.get("robots"),
                                 "no_ua_block": meta.get("no_ua_block", False),
                                 "verified": False if CLASSES[c] in NON_HUMAN and c != CLASS_INDEX["empty"] else None})
        elif name == "status":
            rows = self._sum_group(["st"], where, win, order_limit=max(top, 20))
            basec = self._base_counts(["st"], where, base, "st", [r[0] for r in rows])
            for st, cnt in rows:
                rows_out.append({"v": NO_CODE if st == NO_STATUS else str(st), "n": cnt, "b": basec.get((st,))})
        elif name == "node" and self.s.nodes > 1:
            rows = self._sum_group(["nd"], where, win, order_limit=top)
            ids = [r[0] for r in rows]
            basec = self._base_counts(["nd"], where, base, "nd", ids)
            lab = self.s.labels(ids)
            for nd, cnt in rows:
                rows_out.append({"v": lab.get(nd, "?"), "n": cnt, "b": basec.get((nd,))})
        elif name == "uri":
            pas = self.passes.get("uri") or self._pass("uri", where, win)
            rows = pas["top"][:top]
            ids = [r[0] for r in rows]
            basec = self._base_counts(["uri"], where, base, "uri", ids, hourly="ruri")
            lab = self.s.labels(ids)
            variants = {}
            if ids:
                variants = dict(self.s._q(f"SELECT uri, v FROM uv WHERE uri IN ({','.join('?' * len(ids))})", ids))
            for uri, cnt in rows:
                label = lab.get(uri, "?")
                rows_out.append({"v": label, "n": cnt, "b": basec.get((uri,)), "variants": variants.get(uri, 0)})
                if label in self.probed:  # jamais le wp-login.php d'un WordPress légitime
                    rows_out[-1]["probe"] = probes.KINDS[probes.kind(label)]
        elif name == "ip":
            pas = self.passes.get("ip") or self._pass("ip", where, win)
            if q["net"] == "ip":
                rows = pas["top"][:top]
                ids = [r[0] for r in rows]
                basec = self._base_counts(["ip"], where, base, "ip", ids, hourly="rip")
                lab = self.s.labels(ids)
                for ip, cnt in rows:
                    rows_out.append({"v": lab.get(ip, "?"), "n": cnt, "b": basec.get((ip,))})
            else:
                for label, cnt in pas["net"][:top]:
                    rows_out.append({"v": label, "n": cnt, "b": None})
        for row in rows_out:
            row["share"] = round(row["n"] / total, 4) if total else 0
        return {"rows": rows_out, "total": total}

    def _base_counts(self, group: list[str], where, base, col: str, ids: list, hourly: str | None = None) -> dict:
        if not base or not ids:
            return {}
        ids = list(dict.fromkeys(ids))[:200]
        extra = (f"{col} IN ({','.join('?' * len(ids))})", ids)
        rows = self._sum_group(group, where, base, extra=extra, hourly=hourly)
        return {tuple(r[:-1]): r[-1] for r in rows}

    def _sensitive(self, where, win) -> dict:
        """Sondes (chemins sensibles, voir ``probes.py``) et brute-force d'authentification ; vide s'il n'y en a pas."""
        extra = (_uris_of((probes.SECRET, probes.EXPLOIT, probes.AUTH, probes.LOGIN, probes.DOUBT)), [])
        rows = self._sum_group(["uri", "st", "me"], where, win, extra=extra, order_limit=1000, hourly="ruri")
        if not rows:
            return {"hits": [], "post_bf": 0, "probes": None, "bf": None}
        lab = self.s.labels([r[0] for r in rows])
        hits: dict = {}
        kinds: dict = {}
        post_bf = tries = 0
        for uri, st, me, cnt in rows:
            label = lab.get(uri, "?")
            kind = probes.kind(label)
            if METHODS[me] == "POST" and (kind == probes.AUTH or (kind == probes.LOGIN and st >= 400)):
                tries += cnt
                post_bf += cnt if kind == probes.AUTH else 0
            if not probes.counts(kind, st):
                continue
            entry = hits.setdefault(label, {"v": label, "n": 0, "ok": 0, "secret": probes.level(label) == probes.SURE,
                                            "kind": probes.KINDS[kind]})
            entry["n"] += cnt
            kinds[probes.KINDS[kind]] = kinds.get(probes.KINDS[kind], 0) + cnt
            if probes.served(st, METHODS[me]):
                entry["ok"] += cnt
        seen = None
        self.probed = set(hits)
        if hits:
            cond, params = _probe_cond(["*"])
            ips = [r for r in self._sum_group(["ip"], where, win, extra=(cond, params), order_limit=PROBE_IPS)
                   if r[0] != hid(K_IP, NO_VALUE)]
            total = self._sum_group([], where, win, extra=(cond, params))[0][0] or 0
            seen = {"n": total, "ok": sum(h["ok"] for h in hits.values()), "kinds": kinds,
                    "ips": len(ips), "ips_capped": len(ips) >= PROBE_IPS}
        return {"hits": sorted(hits.values(), key=lambda e: (-(e["ok"] > 0 and e["secret"]), -e["n"]))[:20],
                "post_bf": post_bf, "probes": seen, "bf": self._bruteforce(where, win) if tries >= BF_MIN else None}

    def _bruteforce(self, where, win) -> dict | None:
        """IP qui envoie le plus de ``POST`` d'authentification, avec son débit par minute **active** (une rafale de
        5 min ne se dilue pas dans une fenêtre de 24 h). Connexions ordinaires : seulement les réponses ≥ 400."""
        parts, params, _ = where
        tsql, tp = _ranges_sql("m", win)
        cond = (f"me = {METHOD_INDEX['POST']} AND ({_uris_of([probes.AUTH])} OR ({_uris_of([probes.LOGIN])} "
                "AND st >= 400))")
        rows = self.s._q(f"SELECT ip, uri, SUM(n), COUNT(DISTINCT m) FROM f WHERE {' AND '.join([tsql, cond, *parts])} "
                         "AND ip != ? GROUP BY ip, uri ORDER BY 3 DESC LIMIT 1", [*tp, *params, hid(K_IP, NO_VALUE)])
        if not rows or rows[0][2] < BF_MIN:
            return None
        ip, uri, n, minutes = rows[0]
        lab = self.s.labels([ip, uri])
        return {"ip": lab.get(ip, "?"), "uri": lab.get(uri, "?"), "n": n, "per_min": round(n / minutes, 1)}


BF_MIN = 30  # POST d'authentification d'une même IP : en dessous, ce sont des erreurs de frappe
PROBE_IPS = 1000
NETS_MAX = 100_000


def _keep(heap: list, size: int, n: int, key) -> None:
    """Tas borné des ``size`` plus gros compteurs."""
    if len(heap) < size:
        heapq.heappush(heap, (n, key))
    elif n > heap[0][0]:
        heapq.heapreplace(heap, (n, key))


def _top(heap: list) -> list:
    return [(k, n) for n, k in sorted(heap, reverse=True)]


def _net_label(k4, k6, s4: int, s6: int) -> str:
    if k4 is not None:
        return f"{ipaddress.IPv4Address((k4 << s4) & 0xFFFFFFFF)}/{32 - s4}"
    if k6 is not None:
        hi = (k6 << s6) & 0xFFFFFFFFFFFFFFFF
        return f"{ipaddress.IPv6Address(hi << 64)}/{64 - s6}"
    return "non-IP"


def cube_from_report(report: dict) -> dict:
    """Cube de repli (sans classes de bots) depuis la série vhost × classe de l'Aggregator."""
    s = report.get("series")
    if not s:
        return {}
    vhosts = list(s.get("vhosts") or [])
    other = len(vhosts)
    cells = []
    for i in range(s["n"]):
        known = [0] * 5
        for row in s["vcls"][i]:
            j, counts = row[0], row[1:]
            for k, c in enumerate(counts):
                if c:
                    cells.append([i, j, -1, -1, k, c])
                    known[k] += c
        for k in range(5):
            rest = s["cls"][i][k] - known[k]
            if rest > 0:
                cells.append([i, other, -1, -1, k, rest])
    return {"t0": s["t0"], "step": s["step"], "n": s["n"], "vhosts": vhosts + ["autres"], "fams": [],
            "classes": list(CLASSES), "cells": cells, "tops": [], "fallback": True}


BOT_CLASS_SET = frozenset(BOT_CLASSES)
