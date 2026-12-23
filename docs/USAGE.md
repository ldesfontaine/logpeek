# logpeek : guide d'utilisation

## Sans argument : l'écran d'accueil

```sh
logpeek            # ouvre http://127.0.0.1:PORT/ : un champ, tes sources récentes, une démo
logpeek --demo     # même UI, directement sur l'incident démo (aussi : --demo --cli, --demo --json)
```

**Un seul champ** pour les trois formes : fichier (`access.log.2.gz`), dossier (`/var/log/nginx/`) ou serveur
(`web1:/var/log/nginx/`, `user@serveur:/var/log/nginx/access.log*`, 8 serveurs au plus séparés par des espaces). Un
fichier existant l'emporte sur la lecture « serveur ». Mêmes protections SSH qu'en CLI : `nice`/`ionice`, 5 Mo/s,
décompression locale, rien d'installé.

| Clavier | Effet |
| --- | --- |
| `↵` sur champ vide | ouvre la ligne présélectionnée : la source la plus récente, ou la démo au premier lancement |
| `↑` `↓` | parcourt les récents et la démo, ou les suggestions |
| `Tab` | complète le chemin comme un shell ; s'il n'ajoute rien, choisit la première suggestion |
| `Esc` | ferme la complétion et rend la liste (`Tab` redevient alors natif) |

- **Complétion** : dès la frappe, à la place de la liste. Dossiers d'abord, puis `.log`, rotations, `.gz`, `.txt` et
  `*access*`, 30 au plus. `~`, chemins relatifs et casse approximative sont acceptés ; les fichiers cachés n'apparaissent
  qu'après un `.`.
- **Dépôt** : des `.log` / `.gz` / `.txt` lâchés n'importe où dans la fenêtre, 256 Mo au plus, copiés en 0600 dans un
  dossier privé supprimé à la sortie.
- **Récents** : les 5 dernières sources ouvertes avec succès, datées, dans le `localStorage` du navigateur, jamais dans un
  export ; « Oublier » les efface. D'où un port fixe d'un lancement à l'autre (`7464`, ou aléatoire s'il est pris).
- **Démo** : ~9 500 lignes fictives générées sur le poste (3 vhosts `*.example.com`, IP de documentation). De 14:05 à
  14:25, un orage `meta-externalagent` fait tomber `boutique.example.com` en 502/499. Aucun log réel lu.

Une erreur de lecture s'affiche sous le champ et laisse la saisie en place. Depuis l'analyse, le logo ou « Accueil »
ramène ici. Les options de la ligne de commande (`--last`, `--max-bytes`, `--rate-limit`…) s'appliquent aussi ; au-delà
de `--max-bytes` estimés, la lecture est refusée (jamais de question bloquante sur le terminal).

**Arrêt.** Ferme l'onglet : une dizaine de secondes plus tard, logpeek s'arrête, libère son port, efface ses fichiers
temporaires (envois, démo, base de filtres) et rend le terminal, avec le même code de sortie qu'après Ctrl+C. Recharger,
envoyer un fichier, attendre une analyse, filtrer, exporter ou garder un deuxième onglet ne l'arrête pas. Si aucune page
ne s'est ouverte, ou sans JavaScript, il attend Ctrl+C. Compte aussi comme fermé : aller sur une autre page dans le même
onglet, ou un onglet que le navigateur décharge pour gagner de la mémoire. Avec `-` (stdin), les lignes ne sont gardées
nulle part : une fois arrêté, il faut les renvoyer.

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
(`access.log`, `.1`, `.2.gz`…), 64 au plus par source. Dès qu'un fichier commence avant la fenêtre, les plus anciens de
la même rotation sont sautés ; `node1.log` et `node2.log` sont indépendants, donc lus tous les deux. Un dossier sans
aucun `*access*.log*` est relu avec `*.log*`, journaux d'erreurs exceptés.

## Options

| Option | Rôle |
| --- | --- |
| `--last 24h` · `--since 2026-12-19T14:00` · `--all` | fenêtre analysée (`--last` part de la dernière ligne lue) |
| `--format-name combined\|vhost_combined\|json\|vhost_node\|secours` | forcer un format (sinon détection auto) |
| `--format REGEX` | regex à groupes nommés `ip`, `time`, `status`, `request` (ou `method` + `path`), optionnels `vhost`, `ua`, `size` (octets), `rt` et `urt` (latence totale et upstream, en secondes) |
| `--glob '*access*.log*'` | fichiers retenus dans un dossier |
| `--factor 3` | seuil de pic en × médiane |
| `--cli` · `--json` · `--export F` · `--no-open` · `--port N` | sorties |
| `--check` | contrôle de lecture : format, lignes lues et ignorées, motifs des rejets, bloc « À regarder » avec des noms remplacés (site A, IP 1), mémoire, durée ; **aucun contenu des logs**. Porte sur tout le fichier et écrit la période ; l'interface, elle, lit 24 h par défaut et le dit |
| `--export-mask-ip` | export : IP tronquées en /24 (IPv4) et /48 (IPv6) |
| `--no-facets` | sans moteur de filtres SQLite : UI sur le rapport seul (vhost et classes de codes) |
| `--warn-mb 200` | pre-flight : avertit et demande `o/N` au-delà de 200 Mo sur disque ou 1,5 Go décompressés estimés |
| `--max-bytes 10G` | plafond dur (estimé décompressé) quand logpeek tourne sans terminal et sans `--yes` |
| `--max-lines N` | arrête la lecture après N lignes au total (analyse partielle, signalée sur stderr) |
| `--rate-limit 5M` | débit max d'une lecture SSH, en octets/s (`0` = illimité) |
| `-y` · `--yes` | ne pas demander confirmation au pre-flight |

Codes de sortie : `0` aucun pic (et sortie de l'écran d'accueil) · `1` pic · `2` pic critique (attaque, 5xx) ·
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
| `vhost_node` | `node1 www.example.com - 203.0.113.10 - "example.com"- [22/Dec/2026:08:18:06 +0100] "GET / HTTP/1.1" StatusCode:200 7356 "serve_time: 609477" "-" "UA"` |

**Détection**, fichier par fichier : chaque format est essayé sur 200 lignes non vides, celui qui en reconnaît le plus est
gardé. Si rien n'est reconnu, les 200 suivantes sont essayées, jusqu'à la fin du fichier. Une ligne illisible est comptée,
jamais bloquante ; le format et le nombre de lignes ignorées sont en haut de la page, les motifs au survol.

**`vhost_node`** : le nœud vient de la ligne (4 fichiers d'un dossier = 4 nœuds, filtrables), le site est le vhost,
`serve_time` passe de microsecondes en millisecondes. Un code `-` est gardé en « sans code », hors erreurs. Le host demandé
et l'utilisateur authentifié (`-`, `""` ou un nom, collé au host) ne sont ni conservés ni affichés ; les commandes à copier
les remplacent par `-` avant de compter.

**Format inconnu** : quand aucun format ne convient, logpeek repère la date entre crochets, la requête entre guillemets et
le code qui la suit ; il affiche « détection approximative ». Sans ces trois champs, la ligne est ignorée. Ce qui est
incertain reste vide : une IP n'est lue que si la ligne n'en porte qu'une, et ni l'User-Agent, ni le site, ni aucune durée
ne sont devinés. Pas de règle fail2ban dans ce mode.

**Rien de reconnu** : les formats essayés et la première ligne refusée s'affichent, à l'écran et avec `--cli` seulement ;
jamais dans `--export`, `--json` ni `--check`.

**Ajouter un format** : un fichier dans `logpeek/formats/` (nom, parseur, colonnes), une entrée dans `KNOWN`, ses tests.

Sans vhost dans la ligne, il est déduit du nom de fichier (`boutique.example.com.access.log`).

**Latence, si elle est loggée** (toujours pour `vhost_node`). Rien à configurer : logpeek la reconnaît après l'User-Agent d'un `combined` étendu
(`rt=$request_time urt="$upstream_response_time"`, ou les deux valeurs nues), dans le JSON Nginx (`request_time`,
`upstream_response_time`), Caddy (`duration`) et Traefik (`Duration`, `OriginDuration`, ou `12ms` en fin de ligne CLF).
Un bloc « Les plus lents » classe alors les sites et les pages (comptées par site) par p95, avec médiane et nombre de
requêtes, à partir de 20 requêtes. Un 5e chiffre affiche le p95 et celui du backend (p50 et p99 au survol), recalculés à chaque filtre.
Sans ces champs : ni chiffre, ni colonne, ni tri, ni alerte de durée, ni 0. Les percentiles viennent d'un histogramme :
approchés à ±12 %. `%D` d'Apache est un entier sans unité : passer par `--format` après conversion.

```nginx
log_format timed '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
                 '"$http_referer" "$http_user_agent" rt=$request_time urt="$upstream_response_time"';
```

## Dans la page : 2 secondes, 3 clics

Les 5 facettes tiennent en 1280×800 et 1366×768, sans scroll, avec une alerte ; chaque alerte de plus prend une ligne :

```
logpeek  Démo, données fictives  3 sites, 9 488 requêtes, 19 déc. 08:00–16:59   Relire  Copier le post-mortem  Exporter
✕ boutique.example.com répond souvent en erreur                    À regarder  Sur tout le fichier, 19 déc. 08:00–16:59
✕ boutique.example.com   répond souvent en erreur   29 % de 5xx   1 703 sur 5 949 requêtes
Filtrer…  /        [14:05 à 14:25 ×] [+ vhost: boutique.example.com ×] [− classe: bot-search ×]      Effacer ⇧Esc
Vue : un crawl Meta met boutique.example.com en erreur.  meta-externalagent envoie 94 % (3 592 sur 3 810)…  Isoler ↵
45 % de 5xx                   215 req/min            3 810 req               199 IP
1 698 sur 3 810 req, 499…     au pic, médiane 200    ×17 vs 80 min avant     25 réseaux, 95 % bots (3 630 req)
timeline pleine largeur : trafic total en fond, trafic filtré devant        Pic 1, 215 req/min ▐███▌
Bots et agents  req part avant     Codes  req part avant     Vhosts [Chercher un site]  req ↓ 5xx p95 avant
Pages, absentes avant                          req part     IP /24 /16             req part
Bloquer meta-externalagent  Nginx, réponse 444        Commande zgrep Ctrl ⇧ L   Actions Ctrl K   [Copier la règle c]
```

Zéro bloc vide : une facette sans ligne n'est pas affichée, une comparaison impossible n'affiche rien (jamais `—`). Le
fuseau et le seuil de pic sont au survol du contexte ; le format et les lignes ignorées sont écrits à côté. Une seule action principale (orange).

- **Titre et « À regarder »** : les alertes de tous les logs chargés. Voir [À regarder](#à-regarder).
- **Cause de la vue** : sous les filtres, une phrase sans gravité dit ce qui explique la vue affichée, contre une baseline
  explicite (même durée juste avant la sélection, hors pics ; à défaut la médiane de la fenêtre) : force brute, crawl, rafale sur une page (100 requêtes au moins), sondes. « Isoler » (`↵`)
  ajoute son filtre. « Met X en erreur » exige au moins 1 % de 5xx dans la vue. Le pire pic est présélectionné.
- **Sondes** : « N sondes depuis N IP » sur la même ligne, absent s'il n'y en a pas. Un clic = `+ sondes: toutes`.
  Voir [Sondes et brute-force](#sondes-et-brute-force).
- **Copier le post-mortem** : voir [Post-mortem](#post-mortem-markdown).
- **Chips** : `+` inclure (fond mauve), `−` exclure (bordure orange pointillée), chip gris = période. Plusieurs valeurs d'une
  même dimension : **OU** ; dimensions différentes : **ET** ; exclusions : **ET NON**. Clic sur `+`/`−` : inverser ;
  `×` : retirer. Résultat vide : le dernier chip est désigné, `Esc` le retire. L'état vit dans le fragment d'URL
  (lien partageable).
- **Pourcentages** : toujours avec leur nombre de requêtes, à côté ou dans la colonne `req` de la même ligne. Entiers à partir de
  10 %, avec une décimale à moins d'un point d'un seuil, et davantage si l'arrondi tombait pile dessus (30,5 %, pas 30 %).
- **Débit** : pic et médiane portent sur les mêmes barres, celles de la période affichée ; sous 10 req/min, une décimale.
- **4 chiffres** recalculés à chaque filtre, le plus urgent d'abord : les erreurs dès qu'elles dépassent un seuil du bloc, sinon le débit. Clic sur
  les erreurs → `+ code: 5xx` ; clic sur les IP → bots seuls, `Alt+clic` → humains seuls. Le volume porte la comparaison
  (« ×17 vs 80 min avant ») ; les autres rapports sont au survol. 5e chiffre, la latence, si les logs la portent.
- **Timeline** : glisser = plage, clic sur un pic nommé = pic entier (second clic : tout), double-clic = tout. Au survol,
  heure, débit et part de chaque classe remplacent l'axe. Le trait gris sous l'axe est la période de référence.
- **Facettes** : chaque facette est calculée avec tous les filtres **sauf le sien**. Tri par écart (ce qui a changé
  d'abord), 5 lignes puis « N autres » ; le fond montre la part. Colonne `avant` : ×N, `absent`, ou `≈ absent` (×1000 et
  plus), en orange dès ×10 ; si toutes les lignes affichées étaient absentes, le titre le dit une fois. Clic sur la ligne
  = inclure ; `−` (au survol ou au focus) ou `Alt+clic` = exclure. `/produit/12` et `/produit/98` comptent pour une page.
- **Vhosts** : tous les sites de la vue, avec leurs requêtes, leur part de 5xx et leur p95 (à partir de 20 durées). Le champ
  « Chercher un site » filtre la liste pendant la frappe, sans toucher aux filtres ; un clic sur `req`, `5xx` ou `p95` trie du
  plus grand au plus petit. « Voir les N sites » déroule tout, par 100. Au clavier : `Ctrl+K` puis « Chercher un site » ou
  « Trier les sites par… », `↓` ou `↵` va du champ à la liste, `↑` revient au champ, `Esc` vide la recherche.
- **Nœuds** et **Les plus lents** apparaissent en dessous si les logs portent au moins deux nœuds, ou des durées. Un clic
  sur une page lente filtre son site et son adresse.
- **Qui possède cette IP ?** « whois » au survol d'une ligne IP (ou `w`) déplie sous la ligne l'organisation, le pays, la
  plage et l'ASN s'il est publié, sans toucher aux filtres. Voir [Whois](#whois-à-la-demande).
- **Action** : la mitigation suit le filtre actif ; un clic sur son nom ouvre les onglets, la commande de test et le
  retour arrière. Une copie réussie s'affiche sur le bouton (« Copié »).

### À regarder

Cinq lignes au plus : le site, le problème, le chiffre et le nombre de requêtes. Le titre de la page reprend la première ;
si rien ne dépasse un seuil, il dit « Rien de critique ». Au-delà de cinq, le nombre d'alertes non affichées est écrit.

| Gravité | Règle | Minimum | Filtre appliqué au clic |
| --- | --- | --- | --- |
| Critique | fichier sensible servi (`/.env`, `/.git/config`, sauvegarde…) en 200 ou 206 | 1 réponse | site + ces chemins + 200, 206 |
| Critique | fichier au nom ambigu (`*.key`, `*.pem`…) servi à une IP qui sonde | 1 réponse | site + ces fichiers + 200, 206 |
| Critique | 5xx ≥ 5 % des requêtes d'un site | 10 erreurs | site + 5xx |
| Critique | p95 ≥ 5 s | 20 requêtes avec une durée | site |
| À surveiller | fichier au nom ambigu servi (`*.key`, `*.pem`, `*.p12`, `.env.example`…) | 1 réponse | site + ces fichiers + 200, 206 |
| À surveiller | 5xx ≥ 1 % | 5 erreurs | site + 5xx |
| À surveiller | temps médian ≥ 1 s | 20 requêtes avec une durée | site |
| À surveiller | une IP fait plus de 30 % des requêtes d'un site | 200 requêtes sur le site | site + IP |
| À surveiller | 50 réponses 401, 403 ou 404 à une même IP, tous sites confondus | | IP + 401, 403, 404 |

- **Seuils** : tous dans `logpeek/thresholds.py`, à relire au lancement suivant.
- **Période** : écrite à côté du titre. L'interface lit les dernières 24 h par défaut ; si des lignes ou des fichiers plus anciens
  existent, le bloc le dit (« Non contrôlé : 2 879 lignes plus anciennes ») et « Contrôler tout le fichier » relit tout. « Rien
  de critique » sans précision veut dire que tout a été lu ; sinon il est suivi de sa limite (« sur les dernières 24 h »,
  « sur les lignes lues » dès 1 % de lignes illisibles). L'année n'est écrite que si la période en touche plusieurs.
- **Portée** : tous les logs chargés. Le bloc ne change pas quand on filtre, et l'écran le dit. Un clic **remplace** les
  filtres et la période en cours, pour que la vue montre les chiffres de l'alerte ; second clic : tout ; `Ctrl+Z` : retour.
- **Nom sûr, rouge** : `.env`, `.git/config`, `.aws`…, sauvegardes, exports SQL, clés au nom sans ambiguïté (`id_rsa`,
  `id_ed25519`, `privkey.pem`, `private.key`, `server.key`) et leurs copies (`.old`, `.gz`…). Une ligne par site, avec le chemin
  le plus servi, le nombre d'autres chemins et de réponses.
- **Nom ambigu, orange « à vérifier »** : `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.ppk`, `*.jks`, `*.keystore`, et les modèles
  (`.env.example`, `.env.dist`). Une clé privée porte ces noms, une traduction (`fr.key`), une présentation (`demo.key.zip`) ou un
  certificat (`server.pem`) aussi. La ligne donne le nombre de réponses et les deux indices du log :
  - **visiteurs** : reçu par une IP qui sonde, le fichier passe en **rouge**. « Qui sonde » : 5 demandes de fichiers secrets
    ou de failles connues (genres `secret` et `exploit`), ou 50 réponses 401, 403, 404. Un nom ambigu ou une porte
    d'administration refusés ne comptent pas dans les 5 ;
  - **taille** : une clé fait quelques Ko. Si toutes les réponses dépassent 100 Ko, ou si 20 IP différentes **qui ne sondent
    pas** ont reçu le fichier, la ligne passe après les autres orange. Des robots, si nombreux soient-ils, ne rendent pas un
    fichier public. Une taille absente du log est écrite, jamais devinée ; un 206 n'en donne qu'un morceau. Un format qui ne
    la lit pas (repérage par la forme, `--format` sans groupe `size`) écrit « taille non lue par ce format ».

  Deux indices contraires s'annulent : un fichier trop gros pour une clé, reçu par une IP qui sonde, reste orange. Aucun
  indice ne supprime l'alerte. Le chemin cité est le plus suspect du site ; la ligne donne le total des IP et combien sondent.
- **Jamais une clé privée** : un nom qui se dit public (`*.pub`, `*-pub.pem`, `public.key`, `gpg.key`) ou certificat (`cert.pem`,
  `fullchain.pem`, `ca.pem`). Les listes d'exclusion (`.gitignore`…) non plus.
- **Adresses encodées** : point, lettres, chiffres et barre oblique sont décodés en une seule passe, comme par un serveur :
  `/%2eenv` et `/a%2f.env` désignent `.env`, `/%252f.env` et `/%2%66.env` non. L'adresse affichée garde `%2f` : deux pages qui n'en
  diffèrent que par lui restent séparées. Une API y met ses identifiants : un nom reconnu seulement grâce à `%2f`
  (`/files/config%2f.env.example`) est ambigu, sauf s'il finit exactement par un nom sûr (`/a%2f.env`).
- **Un constat, pas une preuve** : un site qui renvoie sa page d'accueil pour toute adresse répond aussi 200. Comparer avec `curl`,
  et si le fichier est réel, le retirer puis révoquer ses secrets. Un `HEAD` n'envoie pas de contenu : jamais compté comme servi.
- **Ordre** : le rouge avant l'orange, puis l'ordre du tableau, puis le plus de fichiers servis ou de 5xx, le temps le plus long, le plus de
  requêtes de l'IP ou le plus de 401, 403, 404. À égalité : le plus de requêtes, puis le nom.
- **Plus de cinq alertes** : le rouge se sert d'abord et ne cède jamais une ligne à l'orange. À gravité égale, chaque règle
  reçoit une ligne, puis une deuxième au plus (`MAX_PER_RULE`) tant qu'une autre attend ; la place qui reste va aux alertes
  écartées, dans l'ordre. L'affichage reste trié du plus grave au moins grave, et `--check` montre les mêmes lignes.
- **Une ligne par site et par mesure** : un site rouge pour ses 5xx n'a pas de seconde ligne orange pour les mêmes 5xx. Le p95
  et la médiane sont une seule mesure, le temps : la médiane est alors écrite à côté du p95.
- **Jamais une alerte** : un 301, un 302 ou un 304 à lui seul ; une ligne sans code, sans durée ou sans IP lisible.
- **Exactitude** : 1 s et 5 s sont des bornes de l'histogramme des durées, donc le dépassement d'un seuil est exact à la
  milliseconde ; seule la valeur affichée (« ≈ ») est approchée à ±12 %.
- **Derrière un CDN ou un proxy** qui n'est pas remplacé par l'IP du client dans les logs, la règle « une IP » désigne ce
  proxy sur chaque site, et « une IP qui sonde » aussi : un nom ambigu y passe plus facilement en rouge.
- Le bloc demande la base de filtres : avec `--no-facets`, la page écrit « Sites non contrôlés ». `--cli` et `--json` gardent le
  seul constat de pic (« Lecture partielle » au lieu de « Calme » dès 1 % de lignes illisibles), et `--cli` cite les fichiers servis.

### Clavier (AZERTY sans Vim, souris équivalente)

| Intention | Clavier | Souris |
| --- | --- | --- |
| Rechercher / ajouter un filtre (toutes dimensions) | `/` | clic sur la barre |
| Inclure la ligne focalisée · sinon isoler la cause de la vue | `↵` | clic |
| Exclure | `-` ou `Alt+↵` | bouton `−`, `Alt+clic` |
| Se déplacer | `↑↓` dans une facette, `←→` entre facettes, `Tab` | — |
| Qui possède l'IP focalisée ? | `w` | `whois` |
| Inverser le chip focalisé | `i` | clic sur `+`/`−` |
| Reculer d'une couche | `Esc` : whois → panneau → vider la recherche → quitter la recherche → dernier chip | `×` |
| Tout effacer · annuler | `⇧Esc` (`⌘Esc` macOS) · `Ctrl+Z` (`⌘Z`) | Effacer |
| Pic N · tout | `1`–`9` · `0` (touches physiques : pas de `⇧` en AZERTY) | nom du pic sur la timeline |
| Copier la mitigation · `zgrep` · post-mortem Markdown | `c` · `Ctrl+⇧L` · `Ctrl+⇧M` | Copier |
| Relire les logs · commande d'échantillon (10 lignes) | `r` · `l` | ↻ |
| Toutes les actions et l'aide | `Ctrl+K` (`⌘K`) | Actions |

Les touches seules sont inactives pendant la saisie. Aucune navigation `hjkl`, pas de `?`, pas d'`AltGr`.

## Filtres dynamiques (moteur `FacetStore`)

En UI locale (et pour `--export`), chaque lot de lignes part en T vers l'agrégateur du rapport et vers une base
SQLite **sur disque** : faits au grain minute, dictionnaire des valeurs (id = hash 63 bits), rollups au grain des
barres d'affichage (`r`), à l'heure par IP (`rip`) et par URI (`ruri`), par site et IP (`rsip`), durées par heure et par site (`rlh`), index composites. Un seul thread écrit, la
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
| `secret` | `/.env`, `/.git/`, `/.aws/`, `/.ssh/`, `*.sql`, `*.bak`, `/backup*.zip`, `/id_rsa`, `privkey.pem` | toujours |
| `exploit` | `/vendor/phpunit`, `/actuator`, `../` (chemin ou paramètre), `/cgi-bin/`, `${jndi:` | toujours |
| `auth` | `/wp-login.php`, `/xmlrpc.php`, `/phpmyadmin` | **seulement si refusé** (code ≥ 400) |
| `doubt` | `*.key`, `*.pem`, `*.p12`, `.env.example` (nom ambigu) | **seulement si refusé** ; le filtre, lui, montre aussi les autres codes |

Le WordPress ou le phpMyAdmin légitime d'un client répond 200 ou 302 : il n'est jamais signalé. `/actuator/health`,
`/actuator/prometheus` et `/server-status?auto` (supervision) sont exclus. Un fichier sensible servi (200 ou
206) est une alerte critique, voir [À regarder](#à-regarder) ; `probe=leak` filtre ces chemins, servis ou non, et `probe=doubt` les noms ambigus. Un `../` en paramètre est signalé
par `?file=../*`, sans conserver le chemin visé.

**Brute-force** : une même IP qui envoie au moins 30 `POST` d'authentification à 10/min ou plus, mesuré sur ses minutes
**actives** (une rafale de 5 min ne se dilue pas dans une fenêtre de 24 h). Pour une connexion ordinaire (`/login`,
`/api/auth`…), seules les réponses ≥ 400 comptent.

L'action « Fermer les chemins sondés » ne contient que des motifs constants, choisis d'après les chemins vus ; elle ne
ferme jamais `wp-login.php` (ralenti à 10/min par IP) ni `/.well-known/`. En terminal, `--cli` ajoute une ligne « N sondes »
et `--json` un objet `probes`, tous deux absents s'il n'y en a pas.

## Post-mortem Markdown

« Copier le post-mortem » (barre du haut, `Ctrl+⇧M` ou `Ctrl+K`) copie un résumé de **la vue affichée** : période et fuseau,
cause → effets, filtres, alertes du bloc « À regarder », chiffres, top sites / bots / codes / pages / IP, sondes, puis la mitigation proposée avec sa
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
- Grain `/24` (IPv6 `/64`) : la première adresse du réseau est interrogée ; pas de bouton en `/16` (IPv6 `/48`) (plusieurs titulaires).
- `--demo` : réponses fictives, sans réseau. Export HTML : pas de bouton (`connect-src 'none'`).

## Pages : paramètres regroupés

Au parsing : paramètres de tracking retirés (`fbclid`, `gclid`, `utm_*`, `msclkid`, `_ga`, `igshid`, `srsltid`…),
clés de query conservées et triées, valeurs masquées (`/shop/?filter_color=red&fbclid=…` → `/shop/?filter_color=*`),
segments variables remplacés par `{n}`, `{uuid}`, `{hex}`, lettres, chiffres et `-._~` encodés rendus tels quels (`/%2e` = `/.`). La valeur brute n'est jamais stockée ; seule une empreinte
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
  `SameSite=Strict`, jeton CSRF HMAC et contrôle d'`Origin`. Chaque onglet garde une WebSocket muette vers cette seule
  page (session et origine exigées, 32 au plus) : elle dit à logpeek s'il est encore ouvert.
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
- Export : aucun chemin local ni utilisateur SSH, aucune ressource externe. Les polices (Bricolage Grotesque, DM Sans,
  JetBrains Mono, licence OFL dans `logpeek/fonts/`) sont intégrées en `data:`, d'où `font-src data:` dans la CSP.

## Installation, mise à jour, désinstallation

`./install.sh` installe `~/.local/bin/logpeek` (sans sudo, relançable ; `LOGPEEK_PREFIX=/opt/x ./install.sh` pour un
autre préfixe). Chaque version est un dossier complet de `share/logpeek/versions/` ; `bin/logpeek` en désigne une et
change en une seule opération.

`logpeek update` télécharge `main` du dépôt public en HTTPS vérifié, essaie la nouvelle version sur un petit log fictif
(terminal, JSON, `.gz`, `--check`, démo, accueil, page locale et export, tout sur 127.0.0.1) puis bascule. Ratée ou
coupée, elle laisse la version en place.

**Limite de l'essai** : il ne lance aucun navigateur. Il vérifie que le script de chaque page est présent et autorisé
par la CSP, pas qu'il fonctionne : une erreur de syntaxe ou d'exécution dans le JavaScript passe. Les tests Chromium
(`tests/test_e2e.py`) la voient ; les lancer avant chaque push sur `main`.

`--check` n'installe rien ; `--force` installe `main` même si la version installée est plus récente, a divergé ou est
inconnue. Depuis un clone git, rien n'est modifié : `git pull`. Une installation antérieure à cette commande se met à
niveau en relançant `./install.sh`. Sur un système de fichiers sans verrous : `LOGPEEK_NO_LOCK=1`.
Un fichier ou un dossier local nommé `update` se lit avec `logpeek ./update`.

`logpeek uninstall` (ou `--uninstall`) demande confirmation `o/N` (`-y` pour l'ignorer) et ne supprime que ce
qu'ont créé `install.sh` et `logpeek update`, plus `~/.cache/logpeek` et `~/.local` s'ils sont vides.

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
taxonomie (60 UA), chaque règle du bloc « À regarder » aux bornes de son seuil, les sondes, le brute-force et la latence (y compris leur absence totale quand il n'y a rien à
montrer), le post-mortem copié depuis des logs hostiles, les mitigations (UA hostiles, moteurs de recherche jamais bloqués) et l'UI (zéro vert, zéro Vim).
`python3 tests/fixtures/bench_facets.py [lignes]` mesure le moteur de filtres ; `python3 tests/fixtures/gen_vhost_node.py
DOSSIER 90 4 vhost_node 194` écrit 4 fichiers `vhost_node` fictifs de 90 Mo et 194 sites, à lire avec `logpeek DOSSIER --check`. La fixture `gen_demo.py` simule 3 nœuds, 8 vhosts et trois
incidents (scan, crawler, brute-force `wp-login` + panne d'amont en 502/504), avec uniquement des adresses et
domaines réservés à la documentation.
