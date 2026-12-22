"""Mitigations générées depuis le filtre actif (touche ``c`` = action principale).

Onglets : Vérifier (``zgrep``) · Nginx · robots.txt · Apache · Caddy · Traefik · fail2ban · nft.
Trois niveaux : observer → ralentir → bloquer. Chaque action fournit la commande de test, le retour arrière et
le rechargement.

Règles :
- valeurs hostiles neutralisées : UA réduit à ``[A-Za-z0-9_-]`` (tout autre caractère → ``.`` joker de regex,
  donc ni guillemet, ni ``$``, ni ``;``, ni espace, ni saut de ligne), arguments shell via ``shlex.quote``,
  IP / CIDR validés par ``ipaddress`` ;
- jamais de blocage par UA pour Googlebot, bingbot, Applebot (suicide SEO) ni pour ``bot-monitor`` ;
  ``facebookexternalhit`` (ignore ``robots.txt``, aperçus de liens) est **ralenti** (429), pas bloqué ;
- aucune règle sur ``/.well-known/acme-challenge/`` ; aucune règle par ASN (décision D6).
"""

from __future__ import annotations

import ipaddress
import re
import shlex

from . import formats, probes
from .classify import taxonomy

RELOAD = "nginx -t && systemctl reload nginx"
ACME = "/.well-known/acme-challenge/"
_SAFE_PATH = re.compile(r"^/[A-Za-z0-9._/-]{0,120}$")


# équivalent grep des sondes les plus courantes (constante : rien ne vient des logs)
PROBE_GREP = (r"(/|%2f)(\.|%2e)(env|git|svn|aws|ssh|htpasswd|DS_Store)|(/|%2f)id_(rsa|dsa|ecdsa|ed25519)|/wp-(login|config)\.php|/xmlrpc\.php|/phpmyadmin|/actuator|"
              r"/vendor/phpunit|/cgi-bin/|\.(sql|bak|swp)[ .?]|(\.|%2e){2}(/|%2f)")


def ua_regex(value: str) -> str:
    """Motif regex sûr partout (Nginx, Apache, Caddy, Traefik, fail2ban) : ``[A-Za-z0-9_\\-.\\\\]`` seulement."""
    out = []
    for ch in value[:120]:
        if ch.isascii() and (ch.isalnum() or ch in "_-"):
            out.append(ch)
        elif ch == ".":
            out.append("\\.")
        else:
            out.append(".")
    text = "".join(out).strip(".") or "."
    return text.replace("-", "\\-")


def slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")[:24] or "x"


def _net(value: str):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _tab(name: str, code: str, note: str = "") -> dict:
    return {"name": name, "code": code, "note": note}


def _zgrep(needles: list[str], logs: str, tail: str = "wc -l") -> str:
    """``zcat -f LOGS | grep -F -- a | grep -F -- b | wc -l`` (chaque motif passe par ``shlex.quote``)."""
    parts = [f"zcat -f {logs}"] + [f"grep -F -- {shlex.quote(n)}" for n in needles if n]
    return " | ".join(parts + [tail])


def _status_awk(fmt: str, status: str) -> str:
    cols = formats.columns(fmt)
    col, prefix = cols.status, cols.status_prefix
    if status.endswith("xx"):
        return f"awk '${col} ~ /^{prefix}{int(status[0])}/'"
    code = "-" if status == "-" else str(int(status))
    return f"awk '${col} == \"{prefix}{code}\"'" if prefix or code == "-" else f"awk '${col} == {code}'"


def _ip_awk(fmt: str) -> str:
    """Classement des IP d'un flux de lignes ; sans colonnes connues, un simple compte."""
    cols = formats.columns(fmt)
    return f"awk '{{print ${cols.ip}}}' | sort | uniq -c | sort -rn | head" if cols else "wc -l"


def verify_command(query: dict, logs: str, fmt: str, tail: str = "wc -l") -> str:
    """Pipeline de vérification du filtre actif (``Mod+⇧L``) : compte, ou échantillon avec ``head``."""
    inc = query.get("inc") or {}
    needles = []
    for dim in ("vhost", "agent", "ua", "uri"):
        for v in inc.get(dim, [])[:1]:
            needles.append(v.split("?", 1)[0].split("{", 1)[0] if dim == "uri" else v)
    for v in inc.get("ip", [])[:1]:
        net = _net(v)
        if net is not None and net.num_addresses == 1:
            needles.append(str(net.network_address) + " ")
    cmd = _zgrep(needles, logs, tail="")
    cmd = cmd.rstrip(" |")
    normalize = formats.get(fmt).normalize
    if normalize and (inc.get("status") or tail != "wc -l"):  # avant awk, et avant de montrer une ligne
        cmd += " | " + normalize
    for v in inc.get("status", [])[:1]:
        if formats.columns(fmt):
            cmd += " | " + _status_awk(fmt, v)
        elif fmt != "json":  # format inconnu : le code entouré d'autre chose que des chiffres
            code = r"[1-5][0-9][0-9]" if v == "-" else v[0] + "[0-9][0-9]" if v.endswith("xx") else v
            cmd += (" | grep -vE -- " if v == "-" else " | grep -E -- ") + shlex.quote(f"[ :=]{code}([^0-9]|$)")
        else:
            cmd += " | grep -E -- " + shlex.quote(f'"status": ?"?{v[0]}' + ("" if v.endswith("xx") else v[1:]))
    if inc.get("probe"):
        cmd += " | grep -iE -- " + shlex.quote(PROBE_GREP)
    return cmd + " | " + tail


def _ua_block(agents: list[str], vhost: str | None, logs: str, fmt: str, robots: bool) -> dict:
    rx = [ua_regex(a) for a in agents]
    key = slug(agents[0])
    host = vhost or "example.com"
    nginx = ("# bloc http {}\n"
             f"map $http_user_agent $logpeek_block_{key} {{\n    default 0;\n"
             + "".join(f'    "~*{r}" 1;\n' for r in rx) + "}\n"
             "# bloc server {} du vhost\n"
             f"location ^~ {ACME} {{ }}  # jamais bloqué\n"
             f"if ($logpeek_block_{key}) {{ return 444; }}")
    alt = "|".join(rx)
    tabs = [
        _tab("Vérifier", _zgrep([agents[0]], logs), "requêtes de cet agent dans les logs"),
        _tab("Nginx", nginx, "444 : connexion fermée sans réponse"),
    ]
    if robots:
        tabs.append(_tab("robots.txt", "".join(f"User-agent: {re.sub(r'[^A-Za-z0-9_-]', '', a)}\n" for a in agents)
                         + "Disallow: /", "effet en heures, ne stoppe pas l'incident"))
    tabs += [
        _tab("Apache", f"RewriteEngine On\nRewriteCond %{{REQUEST_URI}} !^{ACME.replace('.', chr(92) + '.')}\n"
                       f"RewriteCond %{{HTTP_USER_AGENT}} ({alt}) [NC]\nRewriteRule .* - [F,L]", "403"),
        _tab("Caddy", f"@logpeek_{key} {{\n    header_regexp User-Agent (?i)({alt})\n    not path {ACME}*\n}}\n"
                      f"abort @logpeek_{key}"),
        _tab("Traefik", "http:\n  routers:\n"
                        f"    logpeek-block-{key.replace('_', '-')}:\n"
                        f"      rule: \"HeaderRegexp(`User-Agent`, `(?i)({alt})`) && !PathPrefix(`{ACME}`)\"\n"
                        "      priority: 10000\n      service: noop@internal",
             "router prioritaire sans backend (configuration dynamique)"),
    ]
    if not formats.get(fmt).approx:  # format inconnu : aucune règle fail2ban ne peut être sûre
        tabs.append(_tab("fail2ban", _fail2ban(key, alt, logs, fmt), "bannit les IP qui insistent (pare-feu)"))
    return {"id": f"block-ua-{key}", "level": "bloquer", "title": f"Bloquer {agents[0]} (Nginx 444)",
            "tabs": tabs,
            "test": f"curl -s -o /dev/null -w '%{{http_code}}\\n' -A {shlex.quote(agents[0])} "
                    f"{shlex.quote('https://' + host + '/')}   # 000 attendu (444)",
            "rollback": f"retirer le map $logpeek_block_{key} et le if du vhost, puis : {RELOAD}",
            "reload": RELOAD, "warning": ""}


def _fail2ban(key: str, alt: str, logs: str, fmt: str) -> str:
    shape = formats.get(fmt)
    logpath = logs.split("*")[0].rstrip(".") or "/var/log/nginx/access.log"
    return (f"# /etc/fail2ban/filter.d/logpeek-{key}.conf\n[Definition]\n"
            f'failregex = {shape.head}[^"]*"{shape.tail}[^"]*(?i:{alt})\n\n'
            f"# /etc/fail2ban/jail.d/logpeek-{key}.local\n[logpeek-{key}]\nenabled = true\nport = http,https\n"
            f"filter = logpeek-{key}\nlogpath = {logpath}\nmaxretry = 60\nfindtime = 60\nbantime = 3600\n"
            f"# fail2ban-client reload && fail2ban-client status logpeek-{key}")


def _ua_limit(agents: list[str], fam: str, vhost: str | None, logs: str) -> dict:
    rx = [ua_regex(a) for a in agents]
    key = slug(fam)
    host = vhost or "example.com"
    alt = "|".join(rx)
    nginx = ("# bloc http {}\n"
             f"map $http_user_agent $logpeek_{key}_key {{\n    default \"\";\n"
             + "".join(f'    "~*{r}" {key};\n' for r in rx) + "}\n"
             f"limit_req_zone $logpeek_{key}_key zone=logpeek_{key}:10m rate=2r/s;\n"
             "# bloc server {} du vhost\n"
             f"limit_req zone=logpeek_{key} burst=10 nodelay;\nlimit_req_status 429;")
    tabs = [
        _tab("Vérifier", _zgrep([agents[0]], logs), "requêtes de cet agent"),
        _tab("Nginx", nginx, "clé vide = non limité : seuls ces agents partagent 2 req/s"),
        _tab("Apache", "# Apache n'a pas de limite de débit native par UA (mod_evasive / mod_qos)\n"
                       f"# blocage seulement après confirmation :\nRewriteCond %{{HTTP_USER_AGENT}} ({alt}) [NC]\n"
                       "RewriteRule .* - [R=429,L]", "429 sans limitation : casse les aperçus"),
        _tab("Caddy", "# Caddy : limitation via le module caddy-ratelimit (non standard)\n"
                      f"# blocage seulement après confirmation :\n@logpeek_{key} header_regexp User-Agent (?i)({alt})\n"
                      f"respond @logpeek_{key} 429"),
        _tab("Traefik", "http:\n  middlewares:\n"
                        f"    logpeek-{key.replace('_', '-')}-ratelimit:\n      rateLimit:\n        average: 2\n"
                        "        burst: 10\n        sourceCriterion:\n          requestHeaderName: User-Agent",
             "à attacher au router du vhost"),
    ]
    return {"id": f"limit-ua-{key}", "level": "ralentir", "title": f"Ralentir {fam} social (Nginx 429)",
            "tabs": tabs,
            "test": f"for i in $(seq 30); do curl -s -o /dev/null -w '%{{http_code}} ' -A {shlex.quote(agents[0])} "
                    f"{shlex.quote('https://' + host + '/')}; done; echo   # des 429 attendus",
            "rollback": f"retirer map, limit_req_zone et limit_req, puis : {RELOAD}", "reload": RELOAD,
            "warning": f"{agents[0]} ignore robots.txt (aperçus de liens) : bloquer casse les aperçus "
                       "Facebook / Instagram / WhatsApp. Blocage 444 seulement après confirmation explicite."}


def _ip_block(nets: list, logs: str, fmt: str) -> dict:
    cidrs = [str(n.network_address) if n.num_addresses == 1 else str(n) for n in nets][:20]
    v4 = [c for c in cidrs if ":" not in c]
    v6 = [c for c in cidrs if ":" in c]
    nft = ["nft add table inet logpeek",
           "nft add chain inet logpeek input '{ type filter hook input priority -10; }'"]
    if v4:
        nft += ["nft add set inet logpeek block4 '{ type ipv4_addr; flags interval, timeout; }'",
                "nft add rule inet logpeek input ip saddr @block4 drop",
                f"nft add element inet logpeek block4 '{{ {', '.join(c + ' timeout 1h' for c in v4)} }}'"]
    if v6:
        nft += ["nft add set inet logpeek block6 '{ type ipv6_addr; flags interval, timeout; }'",
                "nft add rule inet logpeek input ip6 saddr @block6 drop",
                f"nft add element inet logpeek block6 '{{ {', '.join(c + ' timeout 1h' for c in v6)} }}'"]
    first = cidrs[0]
    tabs = [
        _tab("Vérifier", _zgrep([str(nets[0].network_address) + " "] if nets[0].num_addresses == 1 else [], logs,
                                "wc -l") if nets[0].num_addresses == 1 else
             f"zcat -f {logs} | {_ip_awk(fmt)}",
             "IP observées dans les logs filtrés"),
        _tab("Nginx", "\n".join(f"deny {c};" for c in cidrs), "bloc server {} ou http {}"),
        _tab("Apache", "<RequireAll>\n    Require all granted\n" + "".join(f"    Require not ip {c}\n" for c in cidrs)
             + "</RequireAll>"),
        _tab("Caddy", f"@logpeek_ip remote_ip {' '.join(cidrs)}\nabort @logpeek_ip"),
        _tab("Traefik", "http:\n  routers:\n    logpeek-block-ip:\n"
                        f"      rule: \"{' || '.join(f'ClientIP(`{c}`)' for c in cidrs)}\"\n"
                        "      priority: 10000\n      service: noop@internal"),
        _tab("nft", "\n".join(nft), "expire seul après 1 h · retour : nft delete table inet logpeek"),
    ]
    return {"id": "block-ip", "level": "bloquer", "title": f"Bloquer {first}" + (f" (+{len(cidrs) - 1})" if len(cidrs) > 1 else ""),
            "tabs": tabs, "test": f"zcat -f {logs} | grep -c -F -- {shlex.quote(str(nets[0].network_address))}",
            "rollback": f"retirer les deny puis : {RELOAD} · nft delete table inet logpeek", "reload": RELOAD,
            "warning": "IP derrière un CDN ou un proxy : vérifier que c'est bien l'IP client"}


def _probe_block(paths: list[str], vhost: str | None, logs: str, fmt: str) -> dict | None:
    """Ferme les chemins sondés, tous sites confondus. Motifs constants (``probes.rules_for``), choisis d'après les
    chemins vus ; jamais ``wp-login.php`` & co (un site voisin peut en avoir besoin)."""
    rules = probes.rules_for(paths)
    if not rules:
        return None
    alt = "|".join(rules)
    tail = _ip_awk(fmt)
    sample = next((p.partition("?")[0] for p in paths if probes.rules_for([p]) and _SAFE_PATH.match(p.partition("?")[0])),
                  "/.env")
    logpath = logs.split("*")[0].rstrip(".") or "/var/log/nginx/access.log"
    jail = ("# /etc/fail2ban/filter.d/logpeek-sondes.conf\n[Definition]\n"
            f'failregex = {formats.get(fmt).head}[A-Z]+ [^" ]*(?i:{alt.replace("$", "(?=[ ?])")})\n\n'
            "# /etc/fail2ban/jail.d/logpeek-sondes.local\n[logpeek-sondes]\nenabled = true\nport = http,https\n"
            f"filter = logpeek-sondes\nlogpath = {logpath}\nmaxretry = 3\nfindtime = 600\nbantime = 86400\n"
            "# fail2ban-client reload && fail2ban-client status logpeek-sondes")
    tabs = [
        _tab("Vérifier", f"zcat -f {logs} | grep -iE -- {shlex.quote(PROBE_GREP)} | {tail}", "IP qui sondent"),
        _tab("Nginx", "# bloc server {}, avant les autres « location ~ »\n"
                      f'location ~* "{alt}" {{ return 444; }}', "444 : connexion fermée ; /.well-known/ reste servi"),
        _tab("Apache", f'<LocationMatch "(?i){alt}">\n    Require all denied\n</LocationMatch>', "403"),
        _tab("Caddy", f"@logpeek_sondes path_regexp (?i){alt}\nabort @logpeek_sondes"),
        _tab("Traefik", "http:\n  routers:\n    logpeek-sondes:\n"
                        f"      rule: 'PathRegexp(`(?i){alt}`)'\n      priority: 10000\n      service: noop@internal"),
    ]
    if not formats.get(fmt).approx:
        tabs.append(_tab("fail2ban", jail, "bannit 24 h dès la 3e sonde en 10 min"))
    warning = "/actuator : garder l'accès de la supervision (allow IP) avant de fermer" if "/actuator(/|$)" in rules else ""
    return {"id": "block-probes", "level": "bloquer", "title": "Fermer les chemins sondés (Nginx 444)", "tabs": tabs,
            "test": f"curl -s -o /dev/null -w '%{{http_code}}\\n' "
                    f"{shlex.quote('https://' + (vhost or 'example.com') + sample)}   # 000 attendu (444)",
            "rollback": f"retirer la location ajoutée, puis : {RELOAD}", "reload": RELOAD, "warning": warning}


def _uri_limit(uri: str, logs: str, fmt: str = "combined") -> dict | None:
    path = uri.split("?", 1)[0].split("{", 1)[0]
    if path.startswith(ACME) or not _SAFE_PATH.match(path):
        return None
    tabs = [_tab("Vérifier", _zgrep([path], logs, _ip_awk(fmt)),
                 "qui appelle cette URI")]
    if re.search(r"xmlrpc\.php$", path):
        nginx = "location = /xmlrpc.php { return 403; }"
        title = "Fermer xmlrpc.php (403)"
        level = "bloquer"
    else:
        auth = probes.kind(path) in (probes.AUTH, probes.LOGIN)  # 10 essais/min suffisent à un humain
        nginx = (f"# bloc http {{}}\nlimit_req_zone $binary_remote_addr zone=logpeek_uri:10m rate={'10r/m' if auth else '5r/s'};\n"
                 f"# bloc server {{}} : dans la location existante qui sert {path}\n"
                 f"limit_req zone=logpeek_uri burst={5 if auth else 20} nodelay;\nlimit_req_status 429;")
        title = f"Ralentir {path} par IP (429)"
        level = "ralentir"
    tabs += [_tab("Nginx", nginx),
             _tab("Apache", f"<Location \"{path}\">\n    # mod_qos / mod_evasive requis pour limiter le débit\n"
                            "    Require all granted\n</Location>"),
             _tab("Caddy", f"# limitation : module caddy-ratelimit\n@logpeek_uri path {path}*"),
             _tab("Traefik", "http:\n  middlewares:\n    logpeek-uri-ratelimit:\n      rateLimit:\n"
                             "        average: 5\n        burst: 20")]
    return {"id": "limit-uri", "level": level, "title": title, "tabs": tabs,
            "test": f"tail -f /var/log/nginx/access.log | grep -F -- {shlex.quote(path)} | grep -E '\" (429|403) '",
            "rollback": f"retirer limit_req / location puis : {RELOAD}", "reload": RELOAD, "warning": ""}


def _observe(query: dict, logs: str, fmt: str, title: str, extra: str = "") -> dict:
    tabs = [_tab("Vérifier", verify_command(query, logs, fmt), "compte des lignes du filtre actif"),
            _tab("Échantillon", verify_command(query, logs, fmt, tail="head -n 10"), "10 lignes brutes")]
    if extra:
        tabs.append(_tab("Hors logs", extra))
    return {"id": "observe", "level": "observer", "title": title, "tabs": tabs,
            "test": verify_command(query, logs, fmt), "rollback": "—", "reload": "", "warning": ""}


CHECKLIST = ("systemctl status 'php*-fpm' nginx --no-pager\njournalctl -u nginx --since '-30 min' --no-pager | tail -50\n"
             "df -h\ndmesg | grep -i oom | tail")


def for_view(query: dict, facets: dict, causes: list, *, logs_hint: str | None = None, fmt: str = "combined",
             sensitive: dict | None = None) -> list:
    """Actions classées (la première est l'action principale, touche ``c``)."""
    logs = logs_hint or "/var/log/nginx/access.log*"
    inc = query.get("inc") or {}
    tax = taxonomy()
    vhost = (inc.get("vhost") or [None])[0]
    isolate = causes[0]["filter"] if causes else {}
    bot_rows = (facets.get("bot") or {}).get("rows") or []
    ip_rows = (facets.get("ip") or {}).get("rows") or []
    out: list = []

    # cible = agents du filtre actif, sinon ceux de la première cause
    agents = list(inc.get("agent") or [])
    if not agents and inc.get("fam"):
        agents = [r["v"] for r in bot_rows if r["fam"] in inc["fam"]][:6]
    if not agents and inc.get("cls"):
        agents = [r["v"] for r in bot_rows if r["cls"] in inc["cls"]][:6]
    if not agents and not inc and isolate.get("agent"):
        agents = [isolate["agent"]]

    if agents:
        metas = {a: tax.meta(a) for a in agents}
        rows = {r["v"]: r for r in bot_rows}
        cls_of = {a: metas[a].get("cls") or (rows.get(a) or {}).get("cls") for a in agents}
        protected = [a for a in agents if metas[a].get("no_ua_block") or cls_of[a] == "bot-monitor"]
        social = [a for a in agents if cls_of[a] == "bot-social" and a not in protected]
        blockable = [a for a in agents if a not in protected and a not in social
                     and cls_of[a] not in ("human", "human-suspicious", None, "unknown")]
        if social:
            fam = metas[social[0]].get("fam") or "social"
            same = [a for a, m in tax.agents.items() if m["fam"] == fam and m["cls"] == "bot-social"]
            out.append(_ua_limit(sorted(set(social) | set(same), key=lambda a: a not in social), fam, vhost, logs))
        if blockable:
            robots = all(metas[a].get("robots") in ("respected", None) for a in blockable)
            out.append(_ua_block(blockable, vhost, logs, fmt, robots))
        if protected:
            top_ips = [r["v"] for r in ip_rows[:5] if _net(r["v"]) is not None]
            rdns = "\n".join(f"host {shlex.quote(ip)}   # puis host <nom> doit redonner {ip}" for ip in top_ips) or \
                "host <ip>"
            act = _observe(query, logs, fmt, f"Vérifier {protected[0]} (rDNS) avant toute action", extra=rdns)
            act["warning"] = (f"{protected[0]} : jamais de blocage par UA (SEO / supervision). Si le rDNS ne confirme "
                              "pas, agir sur les IP observées.")
            out.append(act)
            if top_ips:
                spoof = _ip_block([_net(ip) for ip in top_ips], logs, fmt)
                spoof["title"] = "Si spoof confirmé : " + spoof["title"]
                out.append(spoof)

    targets = inc.get("ip") or ([isolate["ip"]] if isolate.get("ip") and not inc else [])
    nets = [n for n in map(_net, targets) if n is not None]
    if nets:
        out.insert(0, _ip_block(nets, logs, fmt))

    uris = inc.get("uri") or ([isolate["uri"]] if isolate.get("uri") and not inc else [])
    hits = [h["v"] for h in (sensitive or {}).get("hits") or []]
    closing = _probe_block([u for u in uris if probes.kind(u)] or hits, vhost, logs, fmt)
    probing = bool(inc.get("probe")) or isolate.get("probe") or any(h["secret"] and h["ok"] for h in (sensitive or {}).get("hits") or []) or any(probes.rules_for([u]) for u in uris[:1])
    if closing and probing:
        out.insert(0, closing)
    for uri in uris[:1] or [h for h in hits if inc.get("probe") and not closing][:1]:
        act = _uri_limit(uri, logs, fmt) if not (closing and probing) else None
        if act:
            out.append(act)

    status = inc.get("status") or []
    if any(s.startswith("5") for s in status) and not agents and not nets:
        out.insert(0, _observe(query, logs, fmt, "Vérifier les 5xx (backend)", extra=CHECKLIST))

    if not out and causes and causes[0]["name"] == "scanner":
        top = [n for n in (_net(r["v"]) for r in ip_rows[:5]) if n is not None]
        if top:
            out.append(_ip_block(top, logs, fmt))
    out.append(_observe(query, logs, fmt, "Vérifier le filtre actif"))
    if closing and not probing:  # sondes en bruit de fond : proposé, jamais en premier
        out.append(closing)
    for i, act in enumerate(out):
        act["primary"] = i == 0
    return out
