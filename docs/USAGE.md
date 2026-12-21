# logpeek : guide d'utilisation

## Sans argument : l'écran d'accueil

```sh
logpeek            # ouvre http://127.0.0.1:PORT/ : 3 cartes, aucun flag à connaître
logpeek --demo     # même UI, directement sur l'incident démo (aussi : --demo --cli, --demo --json)
```

| Carte | Ce qu'elle fait |
| --- | --- |
| **1 · Tester avec une démo** | génère sur le poste ~9 500 lignes fictives (3 vhosts `*.example.com`, IP de documentation) : trafic humain, Googlebot, aperçus `facebookexternalhit`, sondes `/.env`, puis de 14:05 à 14:25 un orage `meta-externalagent` qui fait tomber `boutique.example.com` en 502/499. Parcours : vhost → Meta → 5xx → `c` (règle copiée). Aucun log réel lu. |
| **2 · Fichier ou dossier** | glisser-déposer (ou parcourir) des `.log` / `.gz` / `.txt`, 256 Mo au plus par dépôt, copiés en 0600 dans un dossier privé supprimé à la sortie ; ou un chemin local (fichier ou dossier, `--glob` par défaut), **complété avec `Tab` comme dans un shell**. |
| **3 · Serveur SSH (lecture seule)** | `user@serveur:/var/log/nginx/access.log*` (dernier segment avec `*` = motif) ; 1 à 8 sources séparées par des espaces. Mêmes protections qu'en CLI : `nice`/`ionice`, 5 Mo/s, décompression locale, rien d'installé. |

Clavier : `1` `2` `3` (touches physiques, sans `⇧` en AZERTY) choisissent la carte, `↵` lance la démo. Une erreur
de lecture revient sur l'accueil avec une phrase en français. Depuis l'analyse, `← Accueil` (ou `Quitter la démo`)
ramène aux 3 cartes. Les options de la ligne de commande (`--last`, `--max-bytes`, `--rate-limit`…) s'appliquent
aussi aux chargements depuis l'accueil ; au-delà de `--max-bytes` estimés, la lecture est refusée (jamais de
question bloquante sur le terminal).

**Chemin local, façon shell** : la liste suit la frappe (dossiers d'abord, puis `.log`, rotations, `.gz`, `.txt` et
`*access*`, 30 au plus). `Tab` écrit le préfixe commun ; s'il n'ajoute rien, il sélectionne la première ligne, et le
`Tab` suivant la valide. `↑` `↓` puis `↵` choisissent, `Esc` ferme la liste (`Tab` passe alors au bouton). `~`, chemins
relatifs et casse approximative (`nginx` pour `Nginx`) sont acceptés ; les fichiers cachés n'apparaissent qu'après un
`.`. Champ vide : `/var/log/nginx/` et consorts, s'ils existent.

**Récents** : les 5 dernières sources ouvertes (chemins et hôtes) se relancent en un clic. La liste vit dans le
`localStorage` du navigateur, jamais dans un export ; « Oublier » l'efface. Pour la retrouver d'un lancement à
l'autre, l'UI écoute sur un port fixe (`7464`, ou un port aléatoire s'il est pris).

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
| `--format REGEX` | regex à groupes nommés `ip`, `time`, `status`, `request` (ou `method` + `path`), optionnels `vhost`, `ua`, `rt` et `urt` (latence totale et upstream, en secondes) |
| `--glob '*access*.log*'` | fichiers retenus dans un dossier |
| `--factor 3` | seuil de pic en × médiane |
| `--cli` · `--json` · `--export F` · `--no-open` · `--port N` | sorties |
| `--export-mask-ip` | export : IP tronquées en /24 (IPv4) et /48 (IPv6) |
| `--no-facets` | sans moteur de filtres SQLite : UI sur le rapport seul (vhost et classes de codes) |
| `--warn-mb 200` | pre-flight : avertit et demande `o/N` au-delà de 200 Mo sur disque ou 1,5 Go décompressés estimés |
| `--max-bytes 10G` | plafond dur (estimé décompressé) quand logpeek tourne sans terminal et sans `--yes` |
| `--max-lines N` | arrête la lecture après N lignes au total (analyse partielle, signalée sur stderr) |
| `--rate-limit 5M` | débit max d'une lecture SSH, en octets/s (`0` = illimité) |
| `-y` · `--yes` | ne pas demander confirmation au pre-flight |

Codes de sortie : `0` calme (et sortie de l'écran d'accueil) · `1` pic · `2` pic critique (attaque, 5xx) ·
`3` sources illisibles · `4` lecture annulée (pre-flight) · `64` usage. Les erreurs d'usage sont en français, en une
ligne, avec `logpeek -h` et `logpeek --demo` en rappel (pas de mur d'usage).

SSH passe par le binaire `ssh` du poste : alias, agent, `ProxyJump` et ports de `~/.ssh/config` s'appliquent tels
quels (`BatchMode=yes` : clé ou agent requis).

## Formats

| Format | Exemple de 1er champ |
| --- | --- |
| `combined` / `common` | `203.0.113.5 - - [19/Dec/2026:14:02:11 +0100] "GET / HTTP/1.1" 200 …` |
| `vhost_combined` | `blog.example.com:443 203.0.113.5 - - [...]` (Apache `%v:%p`, Nginx `$host`) |
| `json` | Nginx `escape=json`, Traefik (`ClientHost`, `DownstreamStatus`…), Caddy (`request.remote_ip`…) |

Sans vhost dans la ligne, il est déduit du nom de fichier (`boutique.example.com.access.log`).

**Latence, si elle est loggée.** Rien à configurer : logpeek la reconnaît après l'User-Agent d'un `combined` étendu
(`rt=$request_time urt="$upstream_response_time"`, ou les deux valeurs nues), dans le JSON Nginx (`request_time`,
`upstream_response_time`), Caddy (`duration`) et Traefik (`Duration`, `OriginDuration`, ou `12ms` en fin de ligne CLF).
Une 5e carte affiche alors p95, p50 et p95 du backend, recalculés à chaque filtre ; un p95 ≥ 1 s et ×3 devient un
verdict (« backend » ou « clients lents / réseau »). Sans ces champs : ni carte, ni colonne, ni 0. Les percentiles
viennent d'un histogramme (±12 %). `%D` d'Apache est un entier sans unité : passer par `--format` après conversion.

```nginx
log_format timed '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
                 '"$http_referer" "$http_user_agent" rt=$request_time urt="$upstream_response_time"';
```

## Dans la page : 2 secondes, 3 clics

Écran d'analyse (les 5 facettes tiennent en 1280×800, sans scroll) :

```
logpeek  DÉMO · 3 sites · toute la période · 9 488 requêtes   Quitter la démo  ↻ Relire  Copier le post-mortem  Exporter
▲ CAUSE crawl Meta · meta-externalagent ×999+ · 94 % → EFFETS 5xx 45 % · 1/3 vhosts                    [Isoler ↵]
  ◆ UA déclaré · non vérifié · 100 % du trafic de la fenêtre · 1 698 réponses 5xx   (▲ 4 sondes · 1 IP)
Filtrer… (/)  [14:05–14:25 ×] [+ vhost: boutique.example.com ×] [− classe: bot-search ×]       Effacer ⇧Esc
VOLUME · valeur · % du total · ×baseline   DÉBIT   ERREURS   ORIGINES
TIMELINE [● Pic 1][Tout]   silhouette fantôme = trafic total, devant = trafic filtré (2xx 3xx 4xx 5xx)
VHOSTS · BOTS & UA (classe › famille › agent) · CODES HTTP          (3 cartes)
PAGES LES PLUS APPELÉES · paramètres regroupés   IP [IP | /24·/64 | /16·/48]  whois   (2 cartes, jamais de trou)
ACTION : [Copier la règle c] Bloquer meta-externalagent (Nginx 444) · ▾ détails   zgrep Ctrl+⇧L   Actions Ctrl+K
```

Zéro bloc vide : une facette sans ligne n'est pas affichée, une comparaison impossible n'affiche rien (jamais
`—`), le jargon (format de log, RDNS/ASN, bande passante non loggée) passe au survol. Une seule action principale
(orange) par écran.

- **Verdict** `CAUSE → EFFETS` calculé contre une baseline explicite (« ×14 vs 40 min avant » : même durée juste
  avant la sélection, hors pics ; à défaut la médiane de la fenêtre). Le pire pic est pré-sélectionné (chip de période).
  Scénarios : crawl storm, flood L7 (mono-source), brute-force d'authentification, panne backend, scanner
  (un **200 sur `/.env`, `/.git`…** passe en tête, `✕`), latence, boucle de redirections.
- **Sondes** : pastille `▲ N sondes · N IP` sous le verdict, absente s'il n'y en a pas. Un clic = `+ sondes: toutes`.
  Voir [Sondes et brute-force](#sondes-et-brute-force).
- **Copier le post-mortem** : voir [Post-mortem](#post-mortem-markdown).
- **Chips** : `+` inclure (fond mauve), `−` exclure (bordure orange pointillée), chip gris = période. Plusieurs valeurs d'une
  même dimension : **OU** ; dimensions différentes : **ET** ; exclusions : **ET NON**. Clic sur `+`/`−` : inverser ;
  `×` : retirer. Résultat vide : le dernier chip est désigné, `Esc` le retire. L'état vit dans le fragment d'URL
  (lien partageable).
- **4 KPI** recalculés à chaque filtre : valeur · % du total de la même fenêtre · ×baseline du même filtre. Clic sur
  `5xx` → `+ code: 5xx` ; clic sur Origines → bots seuls, `Alt+clic` → humains seuls. 5e carte Latence si
  les logs la portent. Ce qui n'est pas loggé est signalé au survol, jamais affiché à 0.
- **Timeline** : glisser = plage, clic sur un pic = pic entier, double-clic = tout. Ligne de lecture fixe dessous.
- **Facettes** : chaque facette est calculée avec tous les filtres **sauf le sien**. Tri par ×baseline (ce qui a
  changé d'abord), 5 lignes puis `+ N autres` ; le fond de la ligne montre sa part. Clic sur la ligne = inclure ; bouton `−` (au survol ou au focus) ou `Alt+clic` =
  exclure. Codes : 3xx en gris (`--muted`), 4xx orange, 5xx rouge `--crit`, forme en plus de la couleur.
- **Qui possède cette IP ?** Le bouton `whois` d'une ligne IP (ou `w`) affiche l'organisation, le pays, la plage et
  l'ASN s'il est publié, sans toucher aux filtres. Voir [Whois](#whois-à-la-demande).
- **Action** : la mitigation suit le filtre actif ; `▾ détails` ouvre les onglets, la commande de test et le
  retour arrière.

### Clavier (AZERTY sans Vim, souris équivalente)

| Intention | Clavier | Souris |
| --- | --- | --- |
| Rechercher / ajouter un filtre (toutes dimensions) | `/` | clic sur la barre |
| Inclure la ligne focalisée · sinon isoler le verdict | `↵` | clic |
| Exclure | `-` ou `Alt+↵` | bouton `−`, `Alt+clic` |
| Se déplacer | `↑↓` dans une facette, `←→` entre facettes, `Tab` | — |
| Qui possède l'IP focalisée ? | `w` | `whois` |
| Inverser le chip focalisé | `i` | clic sur `+`/`−` |
| Reculer d'une couche | `Esc` : bulle whois → panneau → vider la recherche → quitter la recherche → dernier chip | `×` |
| Tout effacer · annuler | `⇧Esc` (`⌘Esc` macOS) · `Ctrl+Z` (`⌘Z`) | Effacer |
| Pic N · tout | `1`–`9` · `0` (touches physiques : pas de `⇧` en AZERTY) | pilules `Pic N` |
| Copier la mitigation · `zgrep` · post-mortem Markdown | `c` · `Ctrl+⇧L` · `Ctrl+⇧M` | Copier |
| Relire les logs · commande d'échantillon (10 lignes) | `r` · `l` | ↻ |
| Toutes les actions et l'aide | `Ctrl+K` (`⌘K`) | Actions |

Les touches seules sont inactives pendant la saisie. Aucune navigation `hjkl`, pas de `?`, pas d'`AltGr`.

## Filtres dynamiques (moteur `FacetStore`)

En UI locale (et pour `--export`), chaque lot de lignes part en T vers l'agrégateur du rapport et vers une base
SQLite **sur disque** : faits au grain minute, dictionnaire des valeurs (id = hash 63 bits), rollups au grain des
barres d'affichage (`r`), à l'heure par IP (`rip`) et par URI (`ruri`), index composites. Un seul thread écrit, la
file est bornée (contre-pression).

- **Emplacement** : `${XDG_CACHE_HOME:-~/.cache}/logpeek/run-<pid>-<hex>/` (0700, base 0600). **Jamais `/tmp`**
  (tmpfs = RAM) : un `XDG_CACHE_HOME` sous `/tmp`, `/dev/shm` ou `/run` est ignoré ; `SQLITE_TMPDIR` pointe sur ce
  répertoire. Supprimé à la sortie (`Ctrl+C`, `SIGTERM`, `SIGHUP`) ; les répertoires laissés par un `kill -9` sont
  balayés au lancement suivant.
- **Disque** : refus (l'UI reste sur le rapport) si l'espace libre est inférieur à 2 × l'estimation
  (1,6 × le volume décompressé) ; base plafonnée à 4 Go, au-delà la vue est marquée tronquée.
- **Pendant la construction** (index, rollups : quelques secondes), l'UI affiche le rapport et bascule seule.
- **API locale** `GET /api/query?vhost=…&cls=bot-ai&no_cls=bot-search&status=5xx&ip=203.0.113.0/24&uri=…&from=…&to=…&q=…`
  (préfixe `no_` = exclure ; valeurs multiples = OU) et `GET /api/values?facet=vhost&prefix=sh` (autocomplétion).
  Budget de 1,5 s par requête (au-delà : réponse partielle, « affinez »), cache des 64 dernières vues.
- Classification spéciale : un UA « navigateur » identique vu depuis plus de 500 IP **dans une même minute** passe en
  `human-suspicious` (sur toute la fenêtre, une version courante de Chrome dépasserait ce seuil).

Mesures (`python3 tests/fixtures/bench_facets.py`, 1 M lignes sur 24 h, ~65 k IP, 20 vhosts, VM 4 vCPU chargée) :
processus entier ≈ 135 Mo au pic (dont ≈ 25 Mo pour le rapport), base ≈ 320 Mo sur disque, ingestion ≈ 22 s et
construction ≈ 17 s (les deux en parallèle de l'UI) ; une vue complète `/api/query` (≈ 15 requêtes SQL) prend
50 à 170 ms dès qu'une plage, un vhost ou un code est filtré, p50 250 ms et p95 600 ms toutes vues confondues (vues
sur 24 h sans plage comprises). La vue d'accueil et la fenêtre entière sont pré-calculées à la fin de la construction.
Cas adversarial (`--adversarial`, ~700 k IPv6 distinctes) : les rollups IP sont abandonnés et les vues les plus
larges atteignent le budget de 1,5 s (réponse partielle, « affinez »).

## Bots : taxonomie et vérité

Classification par **User-Agent déclaré** (`logpeek/data/ua-taxonomy.json`, versionné et daté ; surcharge locale
`${XDG_CONFIG_HOME:-~/.config}/logpeek/ua-taxonomy.json`, évaluée en premier), en 14 classes : `empty` · `scanner` ·
`bot-ai` · `bot-social` · `bot-search` · `bot-seo` · `bot-monitor` · `bot-feed` · `script` · `script-headless` ·
`bot-unknown` · `human` · `human-suspicious` · `unknown`, affichées `classe › famille › agent`.

- Meta : une famille, deux classes. `meta-externalagent` (`bot-ai`, respecte `robots.txt`) → bloqué en 444 ;
  `facebookexternalhit`, `facebookcatalog`, `Facebot` (`bot-social`, ignorent `robots.txt` : aperçus de liens) →
  **ralentis** (`limit_req` 429), jamais bloqués par défaut.
- Aucun ASN ni plage IP n'est embarqué : chaque famille porte le badge **« UA déclaré · non vérifié (RDNS/ASN) »**.
  Googlebot, bingbot, Applebot et la supervision ne reçoivent jamais de blocage par UA : l'action proposée est un
  contrôle rDNS, puis un blocage des IP observées si le spoof est confirmé.

## Sondes et brute-force

Une **sonde** est une requête vers un chemin qu'un scanner teste sur n'importe quel serveur (`logpeek/probes.py`) :

| Genre (`probe=`) | Exemples | Compté |
| --- | --- | --- |
| `secret` | `/.env`, `/.git/`, `/.aws/`, `/.ssh/`, `*.sql`, `*.bak`, `/backup*.zip` | toujours |
| `exploit` | `/vendor/phpunit`, `/actuator`, `../` (chemin ou paramètre), `/cgi-bin/`, `${jndi:` | toujours |
| `auth` | `/wp-login.php`, `/xmlrpc.php`, `/phpmyadmin` | **seulement si refusé** (code ≥ 400) |

Le WordPress ou le phpMyAdmin légitime d'un client répond 200 ou 302 : il n'est jamais signalé. `/actuator/health`,
`/actuator/prometheus` et `/server-status?auto` (supervision) sont exclus. Un 2xx sur un secret passe en verdict
critique : à vérifier avec `curl`, une application qui répond 200 à toute URL produit le même code. Un `../` en paramètre est signalé
par `?file=../*`, sans conserver le chemin visé.

**Brute-force** : une même IP qui envoie au moins 30 `POST` d'authentification à 10/min ou plus, mesuré sur ses minutes
**actives** (une rafale de 5 min ne se dilue pas dans une fenêtre de 24 h). Pour une connexion ordinaire (`/login`,
`/api/auth`…), seules les réponses ≥ 400 comptent.

L'action « Fermer les chemins sondés » ne contient que des motifs constants, choisis d'après les chemins vus ; elle ne
ferme jamais `wp-login.php` (ralenti à 10/min par IP) ni `/.well-known/`. En terminal, `--cli` ajoute une ligne « N sondes »
et `--json` un objet `probes`, tous deux absents s'il n'y en a pas.

## Post-mortem Markdown

« Copier le post-mortem » (barre du haut, `Ctrl+⇧M` ou `Ctrl+K`) copie un résumé de **la vue affichée** : période et fuseau,
cause → effets, filtres, chiffres, top sites / bots / codes / pages / IP, sondes, puis la mitigation proposée avec sa
vérification, son test et son retour arrière. Listes simples (pas de tableau : Slack et Jira ne les rendent pas). Toute
valeur issue des logs est en `code` : ni lien, ni image, ni mention injectable dans un ticket. Avec
`--export-mask-ip`, les IP y sont tronquées aussi. Marche également dans un rapport exporté.

## Whois à la demande

**Aucune requête ne part tant que personne ne clique.** Un clic envoie une seule IP, en HTTPS, au registre officiel
(RDAP d'ARIN, qui redirige vers RIPE, APNIC, LACNIC ou AFRINIC) : ni service tiers, ni nom de site, ni ligne de log.

- IP privées, loopback, CGNAT, lien local, réservées et documentation : « Réseau privé / local » ou « Adresse de
  documentation », immédiatement et sans réseau.
- 2,5 s au total (DNS et redirections compris), 128 Ko au plus, redirections limitées aux registres connus. Hors ligne
  ou sans réponse : « Indisponible », réessai possible après 30 s.
- Une IP déjà vue n'est pas redemandée (cache en mémoire, 512 entrées, jamais écrit ni exporté).
- L'ASN n'apparaît que si le registre le publie (rare hors ARIN). Le titulaire d'une plage n'est pas une preuve
  d'identité : pour un bot, l'action « Vérifier » (rDNS) reste la référence.
- Grain `/24·/64` : la première adresse du réseau est interrogée ; pas de bouton en `/16·/48` (plusieurs titulaires).
- `--demo` : réponses fictives, sans réseau. Export HTML : pas de bouton (`connect-src 'none'`).

## Pages : paramètres regroupés

Au parsing : paramètres de tracking retirés (`fbclid`, `gclid`, `utm_*`, `msclkid`, `_ga`, `igshid`, `srsltid`…),
clés de query conservées et triées, valeurs masquées (`/shop/?filter_color=red&fbclid=…` → `/shop/?filter_color=*`),
segments variables remplacés par `{n}`, `{uuid}`, `{hex}`. La valeur brute n'est jamais stockée ; seule une empreinte
sert à compter les variantes d'un motif.

## Mitigations

Générées depuis le filtre actif, en trois niveaux (observer → ralentir → bloquer), avec commande de test, retour
arrière et `nginx -t && systemctl reload nginx` : onglets Vérifier (`zgrep`), Nginx (`map` → 444, `limit_req` → 429,
`deny`), `robots.txt` (« effet en heures, ne stoppe pas l'incident »), Apache, Caddy, Traefik, fail2ban, nft (set
avec expiration d'1 h). Valeurs neutralisées : motif d'UA réduit à `[A-Za-z0-9_-]` (autres caractères → `.`),
arguments shell via `shlex.quote`, IP/CIDR validés. Jamais de règle sur `/.well-known/acme-challenge/`, jamais d'ASN.

## Export

`--export rapport.html` (ou le bouton Exporter, qui reprend les filtres affichés) : fichier autonome avec la vue
figée et un **cube `[barre, vhost, classe, famille, classe HTTP, n]` ≤ 2 Mo**, filtré dans le navigateur
(vhost, classe, famille, classe de code, période) ; les tops IP/URI sont un instantané de la vue exportée. Aucune
ligne brute, aucune requête réseau (`connect-src 'none'`). `--export-mask-ip` tronque les IP.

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
- Accueil : `POST /load` (démo, chemin, SSH) = mêmes défenses que la relecture, source SSH revalidée par la même
  liste blanche qu'en CLI, chemin local limité aux fichiers réguliers et dossiers. `POST /upload` : cookie
  `SameSite=Strict` + jeton CSRF en en-tête + `X-Logpeek: 1` + `Sec-Fetch-Site` + `Origin`,
  `application/octet-stream` seulement, nom en liste blanche (`.log`, `.gz`, `.txt`, `.log.N`, sans `/`),
  256 Mo au plus par dépôt (413), fichiers créés en `O_EXCL` 0600 dans un dossier 0700 supprimé à la sortie.
- `GET /api/query` / `/api/values` : cookie de session `SameSite=Strict` exigé, `Sec-Fetch-Site` ∈ {same-origin,
  none}, en-tête `X-Logpeek: 1` obligatoire (une page tierce ne peut pas le poser sans préflight CORS ; aucun en-tête
  CORS n'est servi) ; query string ≤ 4 Ko (413), paramètres validés par liste blanche (400). Côté SQLite : valeurs
  toujours en paramètres `?`, noms de colonnes codés en dur, connexion de lecture `mode=ro` + `query_only` +
  `set_authorizer` (lecture et fonctions d'agrégat seulement : ni écriture, ni `ATTACH`, ni `load_extension`).
- `GET /api/complete` et `/api/whois` : mêmes contrôles que `/api/query`, un seul paramètre accepté. Le premier liste
  un seul dossier par appel (noms seulement, sans shell ni lecture de contenu) ; le second n'accepte qu'une adresse IP
  stricte et ne contacte que les registres listés dans `whois.py`.
- Export : aucun chemin local ni utilisateur SSH, aucune ressource externe.

## Installation, désinstallation

`./install.sh` installe `~/.local/bin/logpeek` (sans sudo, relançable ; `LOGPEEK_PREFIX=/opt/x ./install.sh` pour un
autre préfixe). `logpeek uninstall` (ou `--uninstall`) demande confirmation `o/N` (`-y` pour l'ignorer) et ne
supprime que ce qu'a créé `install.sh`, plus `~/.cache/logpeek` et `~/.local` s'ils sont vides.

## Tests

```sh
python3 -m unittest discover -s tests
logpeek --demo --cli                              # incident démo intégré, en terminal
python3 tests/fixtures/gen_demo.py /tmp/demo && ./bin/logpeek /tmp/demo/web1 /tmp/demo/web2 /tmp/demo/web3
```

La suite comprend un test d'intégration avec un vrai OpenSSH (`sshd` éphémère sur 127.0.0.1, ignoré s'il est absent),
un test de charge mémoire (250 000 lignes sous `tracemalloc`), les filtres croisés comparés à une évaluation de
référence en Python pur (avec et sans rollups), la sécurité de l'API (Host, cookie, `Sec-Fetch-Site`, `X-Logpeek`,
fuzz sans erreur 500), l'autocomplétion et le whois (registre simulé : aucun test ne sort du poste), un parcours
complet dans un vrai Chromium (ignoré s'il est absent ; `LOGPEEK_CHROME` choisit le binaire, `LOGPEEK_SHOTS=dossier`
écrit les captures), le cycle de vie de la base (`~/.cache`, `SIGTERM`, `kill -9`), le verrou `set_authorizer`, la
taxonomie (60 UA), les sondes, le brute-force et la latence (y compris leur absence totale quand il n'y a rien à
montrer), le post-mortem copié depuis des logs hostiles, les mitigations (UA hostiles, moteurs de recherche jamais bloqués) et l'UI (zéro vert, zéro Vim).
`python3 tests/fixtures/bench_facets.py [lignes]` mesure le moteur de filtres. La fixture simule 3 nœuds, 8 vhosts et trois
incidents (scan, crawler, brute-force `wp-login` + panne d'amont en 502/504), avec uniquement des adresses et
domaines réservés à la documentation.
