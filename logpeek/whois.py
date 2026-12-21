"""« Qui possède cette IP ? » : RDAP à la demande (``GET /api/whois``), une requête par clic, jamais d'office.

- ``ipaddress.ip_address`` strict ; loopback, RFC 1918, CGNAT, lien local, réservées et documentation : réponse
  immédiate, **sans aucune requête** ;
- HTTPS vérifié, vers les seuls registres officiels (ARIN, qui redirige vers RIPE, APNIC, LACNIC, AFRINIC) :
  toute redirection hors de cette liste est refusée ;
- 2,5 s au total (DNS et redirections compris), 128 Ko au plus, 2 requêtes simultanées au plus ;
- cache mémoire borné : une IP n'est demandée qu'une fois (échec réseau : réessai possible après 30 s) ;
- seule l'IP part, avec un ``User-Agent`` neutre ; la réponse, donnée non fiable, est nettoyée et bornée.
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from urllib.parse import urlsplit

TIMEOUT = 2.5
MAX_BYTES = 128 * 1024
MAX_CACHE = 512
RETRY_AFTER = 30.0
PARALLEL = 2  # au-delà, ARIN coupe les connexions
RDAP_URL = "https://rdap.arin.net/registry/ip/"
RDAP_HOSTS = frozenset({"rdap.arin.net", "rdap.db.ripe.net", "rdap.apnic.net", "rdap.lacnic.net", "rdap.afrinic.net",
                        "rdap.registro.br"})
DOC_NETS = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
                                                   "2001:db8::/32", "3fff::/20"))
CGNAT = ipaddress.ip_network("100.64.0.0/10")
_COUNTRIES = {"united states": "US", "canada": "CA", "ireland": "IE", "france": "FR", "germany": "DE",
              "netherlands": "NL", "united kingdom": "GB"}


class InvalidIP(ValueError):
    """Valeur qui n'est pas une adresse IP."""


class NoRecord(Exception):
    """Le registre a répondu, mais ne connaît pas cette adresse."""


def parse_ip(text: str):
    if not text or len(text) > 45 or "%" in text or text != text.strip():
        raise InvalidIP("adresse IP invalide")
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise InvalidIP("adresse IP invalide") from None
    return getattr(ip, "ipv4_mapped", None) or ip


def local_answer(ip) -> dict | None:
    """Réponse sans réseau pour une adresse non routable, ou ``None`` si elle est publique."""
    if any(ip.version == net.version and ip in net for net in DOC_NETS):
        return {"state": "doc", "org": "Adresse de documentation",
                "detail": "RFC 5737" if ip.version == 4 else "RFC 3849"}
    if ip.is_loopback:
        detail = "cette machine (loopback)"
    elif ip.is_link_local:
        detail = "lien local"
    elif ip.version == 4 and ip in CGNAT:
        detail = "CGNAT opérateur (RFC 6598)"
    elif ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        detail = "plage réservée"
    elif ip.is_private:
        detail = "RFC 1918" if ip.version == 4 else "adresse locale unique (RFC 4193)"
    elif not ip.is_global:
        detail = "plage réservée"
    else:
        return None
    return {"state": "private", "org": "Réseau privé / local", "detail": detail}


# --------------------------------------------------------------------------- réseau

def _check_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in RDAP_HOSTS or parts.port not in (None, 443) or parts.username:
        raise urllib.error.URLError("redirection refusée")


class _Redirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_rdap(ip, deadline: float) -> tuple[dict, str]:
    """``(réponse RDAP, registre)``. Lève ``NoRecord`` (404), ``OSError`` ou ``ValueError``."""
    url = RDAP_URL + str(ip)
    _check_url(url)
    request = urllib.request.Request(url, headers={"Accept": "application/rdap+json", "User-Agent": "rdap-client"})
    opener = urllib.request.build_opener(_Redirect())
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    try:
        with opener.open(request, timeout=left) as resp:
            body = b""
            while chunk := resp.read1(16384):
                body += chunk
                if len(body) > MAX_BYTES:
                    raise ValueError("réponse trop volumineuse")
                if time.monotonic() > deadline:
                    raise TimeoutError
            host = urlsplit(resp.url).hostname or ""
    except urllib.error.HTTPError as exc:
        exc.close()
        if exc.code == 404:
            raise NoRecord from None
        raise
    data = json.loads(body)
    if not isinstance(data, dict):
        raise ValueError("réponse inattendue")
    return data, host


# --------------------------------------------------------------------------- lecture de la réponse

def _text(value: object, size: int = 90) -> str:
    if not isinstance(value, str):
        return ""
    text = " ".join("".join(c if c.isprintable() else " " for c in value[:1000]).split())
    return text if len(text) <= size else text[:size - 1].rstrip() + "…"


def _dicts(value: object) -> list[dict]:
    return [v for v in value if isinstance(v, dict)][:50] if isinstance(value, list) else []


def _vcard(entity: dict) -> dict:
    out: dict = {}
    card = entity.get("vcardArray")
    if isinstance(card, list) and len(card) > 1 and isinstance(card[1], list):
        for prop in card[1]:
            if isinstance(prop, list) and len(prop) >= 4 and isinstance(prop[0], str):
                out.setdefault(prop[0], prop)
    return out


def _organisation(data: dict) -> tuple[str, dict]:
    """Titulaire (entité ``registrant`` de type ``org``), sinon description du réseau, sinon son nom."""
    for entity in _dicts(data.get("entities")):
        card = _vcard(entity)
        if ("registrant" in (entity.get("roles") or []) and "fn" in card
                and _text(card.get("kind", [0] * 4)[3]).lower() == "org" and _text(card["fn"][3])):
            return _text(card["fn"][3]), card
    for remark in _dicts(data.get("remarks")):
        lines = remark.get("description")
        if _text(remark.get("title")).lower() in ("", "description") and isinstance(lines, list) and lines:
            if _text(lines[0]):
                return _text(lines[0]), {}
    return _text(data.get("name")), {}


def _country(data: dict, card: dict) -> str:
    code = _text(data.get("country"), 40)
    if not code and "adr" in card:
        params = card["adr"][1]
        label = params.get("label") if isinstance(params, dict) else None
        if isinstance(label, str) and label.strip():
            code = _text(label.strip().splitlines()[-1], 40)
    return code.upper() if len(code) == 2 else _COUNTRIES.get(code.lower(), code)


def _range(data: dict) -> str:
    try:
        first = ipaddress.ip_address(data.get("startAddress"))
        last = ipaddress.ip_address(data.get("endAddress"))
        nets = list(ipaddress.summarize_address_range(first, last))
    except (ValueError, TypeError):
        return ""
    return str(nets[0]) if len(nets) == 1 else f"{first} – {last}"


def parse_rdap(data: dict) -> dict:
    """Champs affichables ; lève ``NoRecord`` si l'espace n'est attribué à personne (bloc racine)."""
    org, card = _organisation(data)
    cidr = _range(data)
    if not org or cidr in ("0.0.0.0/0", "::/0"):
        raise NoRecord
    asns = data.get("arin_originas0_originautnums")
    asn = next((f"AS{n}" for n in asns if isinstance(n, int) and 0 < n < 2 ** 32), "") if isinstance(asns, list) else ""
    return {"state": "public", "org": org, "country": _country(data, card), "range": cidr, "asn": asn,
            "net": _text(data.get("name"), 60)}


# --------------------------------------------------------------------------- service (cache, délai total)

class Whois:
    def __init__(self, fetch=fetch_rdap, timeout: float = TIMEOUT):
        self._fetch = fetch
        self._timeout = timeout
        self._cache: OrderedDict[str, tuple[dict, float]] = OrderedDict()  # IP → (réponse, péremption)
        self._pending: dict[str, threading.Event] = {}
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(PARALLEL)

    def lookup(self, text: str, *, demo=None) -> dict:
        """``demo`` : fonction ``ip → réponse`` du jeu démo ; avec elle, aucune requête n'est jamais envoyée."""
        ip = parse_ip(text)
        key = str(ip)
        if demo is not None:
            return {"ip": key, **(demo(ip) or local_answer(ip) or self._unavailable("hors du jeu démo"))}
        answer = local_answer(ip) or self._cached(key)
        if answer is not None:
            return {"ip": key, **answer}
        with self._lock:
            done = self._pending.get(key)
            if done is None:  # sinon : la même IP est déjà demandée, on attend sa réponse
                done = self._pending[key] = threading.Event()
                # fil séparé : le délai total couvre aussi la résolution DNS, qui n'a pas de timeout
                threading.Thread(target=self._work, args=(ip, key, done), daemon=True).start()
        done.wait(self._timeout)
        return {"ip": key, **(self._cached(key) or self._unavailable("le registre n'a pas répondu à temps"))}

    @staticmethod
    def _unavailable(detail: str) -> dict:
        return {"state": "unavailable", "org": "Indisponible", "detail": detail}

    def _cached(self, key: str) -> dict | None:
        with self._lock:
            hit = self._cache.get(key)
            if hit is None:
                return None
            if hit[1] < time.monotonic():
                del self._cache[key]
                return None
            self._cache.move_to_end(key)
            return hit[0]

    def _work(self, ip, key: str, done: threading.Event) -> None:
        deadline = time.monotonic() + self._timeout
        answer, ttl = self._unavailable("hors ligne ou registre injoignable"), RETRY_AFTER
        try:
            if self._slots.acquire(timeout=self._timeout):
                try:
                    data, host = self._fetch(ip, deadline)
                    answer, ttl = {**parse_rdap(data), "source": host}, float("inf")
                finally:
                    self._slots.release()
        except NoRecord:
            answer, ttl = self._unavailable("aucun titulaire connu du registre"), float("inf")
        except Exception:  # noqa: BLE001 (réseau, TLS, JSON hostile : même message, jamais de trace)
            pass
        finally:
            with self._lock:
                self._cache[key] = (answer, time.monotonic() + ttl)
                while len(self._cache) > MAX_CACHE:
                    self._cache.popitem(last=False)
                self._pending.pop(key, None)
            done.set()
