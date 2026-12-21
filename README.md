# logpeek

Analyse visuelle d'access logs **Nginx / Apache / Traefik / Caddy** : timeline, pics détectés
automatiquement et **diff « pic vs avant »** (quelle IP, quel vhost, quelle URL, quel User-Agent,
quels codes ont changé), avec pour chaque constat la commande de vérification prête à copier.

![logpeek : verdict, timeline et diff du pic sélectionné](docs/preview.png)

- Python 3.10+, bibliothèque standard uniquement : rien à `pip install`, aucun `node_modules`.
- Linux et macOS (Intel / ARM).
- **Lecture seule** : en SSH, seuls `find` (lister) et `cat` (lire) tournent sur le serveur ;
  rien n'y est installé ni écrit. La décompression `.gz` se fait en local.

## Installation

```sh
git clone https://github.com/ldesfontaine/logpeek && cd logpeek && ./install.sh
```

Installe `~/.local/bin/logpeek` (sans sudo, relançable). Désinstaller : `logpeek uninstall`
(ou `logpeek --uninstall`), confirmation o/N, `--yes` / `-y` pour l'ignorer ; ne supprime que ce qu'a créé `install.sh`.

## Utilisation

```sh
logpeek web1:/var/log/nginx/                         # SSH, dernières 24 h, UI locale 127.0.0.1
logpeek web1:/var/log/nginx/ web2:/var/log/nginx/ web3:/var/log/nginx/   # 3 nœuds en parallèle
logpeek ssh://ops@203.0.113.10:2222/var/log/nginx/   # port / utilisateur explicites
logpeek ./logs-mutualise/ --last 6h --cli            # logs téléchargés (dossier, .gz)
zcat access.log.*.gz | logpeek - --all --json        # stdin, JSON pour les scripts
logpeek web1:/var/log/nginx/ --export rapport.html   # rapport HTML autonome, partageable
```

| Option | Rôle |
| --- | --- |
| `--last 24h` · `--since 2026-12-19T14:00` · `--all` | fenêtre analysée (`--last` part de la dernière ligne lue) |
| `--format-name combined\|vhost_combined\|json` | forcer un format (sinon détection auto) |
| `--format REGEX` | regex à groupes nommés `ip`, `time`, `status`, `request` (ou `method` + `path`), optionnels `vhost`, `ua` |
| `--glob '*access*.log*'` | fichiers retenus dans un dossier |
| `--factor 3` | seuil de pic en × médiane |
| `--cli` · `--json` · `--export F` · `--no-open` · `--port N` | sorties |

Codes de sortie : `0` calme · `1` pic · `2` pic critique (attaque, 5xx) · `3` sources illisibles · `64` usage.

SSH passe par le binaire `ssh` du poste : alias, agent, `ProxyJump` et ports de `~/.ssh/config`
s'appliquent tels quels (`BatchMode=yes` : clé ou agent requis). Les fichiers sont lus du plus
récent au plus ancien (`access.log`, `.1`, `.2.gz`…) et la lecture s'arrête dès qu'un fichier
commence avant la fenêtre.

## Dans la page

- **Verdict** sur une ligne, chiffres clés, **timeline** (zones orange = pics, pointillé = seuil).
- Clic sur un pic ou une barre, ou glisser pour sélectionner une période : tout se met à jour sur place.
- À gauche, **ce qui a changé** vs la période précédente (4 × la durée, 30 min min., hors pics) :
  `203.0.113.66 · 73 % du pic · 0 % avant`, `blog.example.com · +495 req/min`,
  `502/504 · 100 % sur api.example.com`. Filtres vhost / classe de code pour la timeline.
- À droite (fixe), Top IPs / URLs / vhosts / codes de la fenêtre ; clic sur une IP ou un vhost
  pour son profil. Chaque fiche a un `Comment vérifier ▸` replié : `zcat | awk` de contrôle,
  `deny <ip>;` Nginx, ajout à un alias OPNsense (`pfctl -t logpeek_block -T add <ip>`).

## Formats

| Format | Exemple de 1er champ |
| --- | --- |
| `combined` / `common` | `203.0.113.5 - - [19/Dec/2026:14:02:11 +0100] "GET / HTTP/1.1" 200 …` |
| `vhost_combined` | `blog.example.com:443 203.0.113.5 - - [...]` (Apache `%v:%p`, Nginx `$host`) |
| `json` | Nginx `escape=json`, Traefik (`ClientHost`, `DownstreamStatus`…), Caddy (`request.remote_ip`…) |

Sans vhost dans la ligne, il est déduit du nom de fichier (`boutique.example.com.access.log`).

## Sécurité

- Sources SSH : hôte, utilisateur, port, chemin et motif validés par liste blanche ; `--` avant la
  destination ; chaque argument distant passe par `shlex.quote` ; noms de fichiers distants revalidés.
- Logs = données hostiles : caractères de contrôle / ANSI / bidi neutralisés au parsing ; dans la
  page, JSON inerte + DOM construit en `textContent` (jamais `innerHTML`) ; CSP `default-src 'none'`
  à nonce ; valeurs échappées dans les commandes proposées, règle de blocage seulement pour une IP valide.
- UI locale : `127.0.0.1` seulement, `Host` vérifié (anti DNS-rebinding), relecture en `POST` avec
  cookie `SameSite=Strict` + jeton CSRF HMAC + contrôle d'`Origin`.
- Export : aucun chemin local ni utilisateur SSH, aucune ressource externe.

## Tests

```sh
python3 -m unittest discover -s tests
python3 tests/fixtures/gen_demo.py /tmp/demo && ./bin/logpeek /tmp/demo/web1 /tmp/demo/web2 /tmp/demo/web3
```

La fixture simule 3 nœuds, 8 vhosts et trois incidents (scan, crawler, brute-force `wp-login`
+ panne d'amont en 502/504), avec uniquement des adresses et domaines réservés à la documentation.

## Licence

MIT
