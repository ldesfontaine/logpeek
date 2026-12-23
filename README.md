<img src="assets/logo.png" alt="Logo logpeek" width="96" height="96">

# logpeek

Access logs **Nginx / Apache / Traefik / Caddy** : en 2 secondes, ce qui brûle ; en 3 clics, le coupable isolé et
la règle de mitigation copiée. Lecture seule, sûr en prod.

![logpeek sur l'incident démo : ce qu'il faut regarder, timeline, facettes cliquables, règle à copier](docs/preview.png)

```sh
git clone https://github.com/ldesfontaine/logpeek && cd logpeek && ./install.sh
logpeek            # UI locale : un chemin (complété avec Tab) ou serveur:/chemin
logpeek --demo     # incident démo (orage de bots Meta → 502), sans toucher à la prod
```

En haut de page, **À regarder** : 5 lignes au plus, du plus grave au moins grave, un clic applique le filtre. Les seuils sont
dans un seul fichier, `logpeek/thresholds.py`. Tous les sites se cherchent et se trient par requêtes, 5xx ou p95.

Des sondes `/.env`, `/.git/`, `/wp-login.php` ou `../` dans les logs ? Une ligne les compte, un clic les isole ; sans
sonde, rien ne s'affiche. **Copier le post-mortem** résume la vue en Markdown (cause, effets, tops, mitigation), prêt à
coller dans Linear, Jira ou Slack. La latence apparaît seule si les logs portent `request_time`.

Une IP suspecte ? `whois` dit à qui elle appartient, sur clic seulement : rien d'autre ne quitte le poste.

Python 3.10+, bibliothèque standard uniquement ; Linux et macOS. En SSH : `nice`/`ionice`, 5 Mo/s, rien
d'installé à distance. Scripts : `logpeek web1:/var/log/nginx/ --cli` · `--json` · `--export rapport.html`.

`logpeek update` installe la dernière version de `main` (HTTPS, essayée avant d'être mise en service : une version
cassée est refusée) ; `logpeek update --check` dit seulement s'il y a du nouveau. Une installation d'avant cette
commande se met à niveau une fois par `git pull && ./install.sh`. Un fichier ou un dossier nommé `update` se lit avec
`logpeek ./update`. Désinstaller : `logpeek uninstall`.

Options, clavier, filtres, bots, mitigations, sécurité, tests : **[docs/USAGE.md](docs/USAGE.md)**. Licence MIT.
