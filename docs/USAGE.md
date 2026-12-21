# logpeek : guide d'utilisation

## Sources

```sh
logpeek web1:/var/log/nginx/                         # SSH, dernières 24 h, UI locale 127.0.0.1
logpeek web1:/var/log/nginx/ web2:/var/log/nginx/ web3:/var/log/nginx/   # 3 nœuds en parallèle
logpeek ssh://ops@203.0.113.10:2222/var/log/nginx/   # port / utilisateur explicites
logpeek ./logs-mutualise/ --last 6h --cli            # logs téléchargés (dossier, .gz)
zcat access.log.*.gz | logpeek - --all --json        # stdin, JSON pour les scripts
logpeek web1:/var/log/nginx/ --export rapport.html   # rapport HTML autonome, partageable
```

Une source est un fichier, un dossier (filtré par `--glob`), un `.gz` (détecté aux octets magiques), `-` (stdin),
`hôte:/chemin` ou `ssh://user@hôte:port/chemin`. Les fichiers sont lus du plus récent au plus ancien
(`access.log`, `.1`, `.2.gz`…), 64 au plus par source, et la lecture s'arrête dès qu'un fichier commence avant la
fenêtre.

## Options

| Option | Rôle |
| --- | --- |
| `--last 24h` · `--since 2026-12-19T14:00` · `--all` | fenêtre analysée (`--last` part de la dernière ligne lue) |
| `--format-name combined\|vhost_combined\|json` | forcer un format (sinon détection auto) |
| `--format REGEX` | regex à groupes nommés `ip`, `time`, `status`, `request` (ou `method` + `path`), optionnels `vhost`, `ua` |
| `--glob '*access*.log*'` | fichiers retenus dans un dossier |
| `--factor 3` | seuil de pic en × médiane |
| `--cli` · `--json` · `--export F` · `--no-open` · `--port N` | sorties |
| `--warn-mb 200` | pre-flight : avertit et demande `o/N` au-delà de 200 Mo sur disque ou 1,5 Go décompressés estimés |
| `--max-bytes 10G` | plafond dur (estimé décompressé) quand logpeek tourne sans terminal et sans `--yes` |
| `--max-lines N` | arrête la lecture après N lignes au total (analyse partielle, signalée sur stderr) |
| `--rate-limit 5M` | débit max d'une lecture SSH, en octets/s (`0` = illimité) |
| `-y` · `--yes` | ne pas demander confirmation au pre-flight |

Codes de sortie : `0` calme · `1` pic · `2` pic critique (attaque, 5xx) · `3` sources illisibles ·
`4` lecture annulée (pre-flight) · `64` usage.

SSH passe par le binaire `ssh` du poste : alias, agent, `ProxyJump` et ports de `~/.ssh/config` s'appliquent tels
quels (`BatchMode=yes` : clé ou agent requis).

## Formats

| Format | Exemple de 1er champ |
| --- | --- |
| `combined` / `common` | `203.0.113.5 - - [19/Dec/2026:14:02:11 +0100] "GET / HTTP/1.1" 200 …` |
| `vhost_combined` | `blog.example.com:443 203.0.113.5 - - [...]` (Apache `%v:%p`, Nginx `$host`) |
| `json` | Nginx `escape=json`, Traefik (`ClientHost`, `DownstreamStatus`…), Caddy (`request.remote_ip`…) |

Sans vhost dans la ligne, il est déduit du nom de fichier (`boutique.example.com.access.log`).

## Dans la page

- **Verdict** sur une ligne, chiffres clés, **timeline** (zones orange = pics, pointillé = seuil).
- Clic sur un pic ou une barre, ou glisser pour sélectionner une période : tout se met à jour sur place.
- À gauche, **ce qui a changé** vs la période précédente (4 × la durée, 30 min min., hors pics) :
  `203.0.113.66 · 73 % du pic · 0 % avant`, `blog.example.com · +495 req/min`,
  `502/504 · 100 % sur api.example.com`. Filtres vhost / classe de code pour la timeline.
- À droite, Top IPs / URLs / vhosts / codes de la fenêtre ; clic sur une IP ou un vhost pour son profil.
  Chaque fiche a un `Comment vérifier ▸` replié : `zcat | awk` de contrôle, `deny <ip>;` Nginx,
  ajout à un alias OPNsense (`pfctl -t logpeek_block -T add <ip>`).

## Garde-fous : RAM du poste

- **Lecture en flux** : chaque ligne est parsée puis agrégée immédiatement ; aucun enregistrement n'est conservé.
  Le pic RAM reste plat (≈ 7,5 Mo mesurés par `tracemalloc` sur 250 000 lignes à IPs/URLs quasi uniques, contre
  ≈ 190 Mo de RSS pour la version précédente), quel que soit le nombre de fichiers `.gz`.
- Agrégats bornés : créneaux d'une minute (1 500 au plus, élargis à 5, 15, 60 min… sur de longues périodes) qui
  gardent compteurs exacts (total, classes de codes, 5xx par vhost) et un top-K élagué par dimension ; blocs
  horaires (48 au plus) pour le top global, les profils et le nombre d'IPs distinctes. Avec `--last`, ce qui sort
  de la fenêtre est libéré pendant la lecture.
- Précision : la série, les pics et leurs constats sont ceux de l'agrégation exacte (les « heavy hitters », ceux qui
  pèsent ≥ 10 % d'un pic, ne sont jamais élagués). Les tops globaux et profils sont approchés pour les valeurs de
  faible poids (distribution plate) ; le nombre d'IPs distinctes est exact jusqu'à 4 096 puis estimé à ≈ 2 %
  (HyperLogLog). Avec `--last`, la borne de début de fenêtre est au créneau (1 min) près.
- **Pre-flight** : avant toute lecture, logpeek liste les fichiers retenus et mesure leur taille (`os.stat` en local,
  `wc -c` à distance, qui lit la taille sans parcourir le fichier). Les `.gz` sont estimés ×8 une fois décompressés.
  Au-delà de `--warn-mb`, il affiche le nombre de fichiers, la taille sur disque et l'estimation décompressée, puis :
  - en terminal : demande `Continuer ? [o/N]` (défaut : non → code 4) ;
  - avec `--yes` : continue ;
  - sans terminal (cron, CI) ni `--yes` : avertit sur stderr et continue sous `--max-bytes`, sinon s'arrête
    proprement sans rien lire (code 4).
- `--max-lines` est un garde-fou dur partagé entre toutes les sources.

## Garde-fous : serveur distant (SSH)

logpeek ne doit jamais charger un serveur de production, ni en CPU, ni en I/O disque, ni en bande passante.

1. **Priorité minimale** : la lecture tourne sous `nice -n 19` et `ionice -c 3` (classe *idle* : le disque ne sert
   logpeek que lorsque rien d'autre ne le demande). Sans `ionice` (macOS, BSD, busybox) ou s'il est refusé,
   repli silencieux sur `nice` seul.
2. **Débit plafonné** (`--rate-limit`, 5 Mo/s par défaut) : logpeek lit le flux SSH par morceaux de 64 Ko à un débit
   moyen borné. Ce qui n'est pas lu reste dans les tampons TCP/SSH, et la contre-pression bloque `cat` sur le
   serveur. Rien n'est installé à distance.
3. **Lecture séquentielle par hôte** : les fichiers d'un même serveur sont lus l'un après l'autre, jamais deux
   `cat` simultanés, même si plusieurs chemins du même hôte sont donnés. Seuls des hôtes différents sont lus en
   parallèle.
4. **Aucune décompression à distance** : le serveur n'exécute que `find` + `wc -c` (lister, mesurer) et `cat`
   (lire les octets bruts) ; les `.gz` sont décompressés sur le poste. Le pre-flight prévient avant un gros
   transfert.

## Sécurité

- Sources SSH : hôte, utilisateur, port, chemin et motif validés par liste blanche ; `--` avant la destination ;
  chaque argument distant passe par `shlex.quote` ; noms de fichiers distants revalidés.
- Logs = données hostiles : caractères de contrôle / ANSI / bidi neutralisés au parsing ; dans la page, JSON inerte
  et DOM construit en `textContent` (jamais `innerHTML`) ; CSP `default-src 'none'` à nonce ; valeurs échappées dans
  les commandes proposées, règle de blocage seulement pour une IP valide.
- UI locale : `127.0.0.1` seulement, `Host` vérifié (anti DNS-rebinding), relecture en `POST` avec cookie
  `SameSite=Strict`, jeton CSRF HMAC et contrôle d'`Origin`.
- Export : aucun chemin local ni utilisateur SSH, aucune ressource externe.

## Installation, désinstallation

`./install.sh` installe `~/.local/bin/logpeek` (sans sudo, relançable ; `LOGPEEK_PREFIX=/opt/x ./install.sh` pour un
autre préfixe). `logpeek uninstall` (ou `--uninstall`) demande confirmation `o/N` (`-y` pour l'ignorer) et ne
supprime que ce qu'a créé `install.sh`.

## Tests

```sh
python3 -m unittest discover -s tests
python3 tests/fixtures/gen_demo.py /tmp/demo && ./bin/logpeek /tmp/demo/web1 /tmp/demo/web2 /tmp/demo/web3
```

La suite comprend un test d'intégration avec un vrai OpenSSH (`sshd` éphémère sur 127.0.0.1, ignoré s'il est absent)
et un test de charge mémoire (250 000 lignes sous `tracemalloc`). La fixture simule 3 nœuds, 8 vhosts et trois
incidents (scan, crawler, brute-force `wp-login` + panne d'amont en 502/504), avec uniquement des adresses et
domaines réservés à la documentation.
