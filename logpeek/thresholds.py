"""Seuils du bloc « À regarder » : le seul fichier à modifier pour les régler, puis relancer logpeek.

Parts entre 0 et 1, durées en millisecondes. « Au moins » veut dire que la valeur du seuil déclenche déjà. Les règles
qui s'en servent sont dans ``watch.py`` ; les bornes de l'histogramme des durées suivent toutes seules (``latency.py``).
"""

# --- Critique (rouge)
LEAK_MIN = 1  # réponses d'un site sur des fichiers qui ne devraient jamais être servis (/.env, /.git/…) ou au nom ambigu, au moins
LEAK_CODES = (200, 206)  # … avec un de ces codes : le serveur a envoyé un contenu, entier ou partiel
ERR_CRIT_SHARE = 0.05  # part de 5xx dans les requêtes d'un site, au moins
ERR_CRIT_MIN = 10  # … et nombre de 5xx, au moins
P95_CRIT_MS = 5000  # p95 d'un site, au moins
P95_MIN = 20  # … et nombre de requêtes avec une durée, au moins

# --- Nom ambigu servi (*.key, *.pem, *.p12…) : orange, sauf si le visiteur sonde ; rien n'est jamais tu
KEY_MAX_BYTES = 100_000  # taille de réponse au-delà de laquelle ce n'est plus une clé (quelques Ko) : passe après les autres orange
KEY_PUBLIC_IPS = 20  # IP différentes, qui ne sondent pas, ont reçu le fichier, au moins : un fichier public ; même effet
KEY_PROBES = 5  # demandes de fichiers secrets ou de failles (/.env, /.git/, /vendor/phpunit…) d'une IP, au moins : « elle sonde », comme avec SCAN_MIN refus ; passe en rouge

# --- À surveiller (orange)
ERR_WARN_SHARE = 0.01  # part de 5xx dans les requêtes d'un site, au moins
ERR_WARN_MIN = 5  # … et nombre de 5xx, au moins
MEDIAN_WARN_MS = 1000  # temps médian d'un site, au moins
MEDIAN_MIN = 20  # … et nombre de requêtes avec une durée, au moins
IP_SHARE = 0.30  # part d'une seule IP dans les requêtes d'un site : il faut la dépasser
IP_SITE_MIN = 200  # … et nombre de requêtes du site, toutes IP confondues, au moins
SCAN_CODES = (401, 403, 404)  # réponses d'une même IP comptées ensemble, tous sites confondus
SCAN_MIN = 50  # … au moins

# --- Lecture
UNREADABLE_SHARE = 0.01  # part de lignes illisibles, au moins, à partir de laquelle un fichier n'est plus dit « contrôlé »

# --- Affichage
MAX_LINES = 5  # lignes du bloc ; au-delà, le nombre d'alertes non affichées est écrit
MAX_PER_RULE = 2  # lignes d'une même règle tant qu'une autre règle de même gravité attend sa place
