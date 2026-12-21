<img src="assets/logo.png" alt="Logo logpeek" width="96" height="96">

# logpeek

Access logs **Nginx / Apache / Traefik / Caddy** : en 2 secondes, ce qui brûle ; en 3 clics, le coupable isolé et
la règle de mitigation copiée. Lecture seule, sûr en prod.

![logpeek sur l'incident démo : verdict, KPI, timeline, facettes cliquables et propriétaire d'une IP](docs/preview.png)

```sh
git clone https://github.com/ldesfontaine/logpeek && cd logpeek && ./install.sh
logpeek            # UI locale : démo, chemin complété avec Tab, ou serveur SSH
logpeek --demo     # incident démo (orage de bots Meta → 502), sans toucher à la prod
```

Des sondes `/.env`, `/.git/`, `/wp-login.php` ou `../` dans les logs ? Une pastille les compte, un clic les isole ; sans
sonde, rien ne s'affiche. **Copier le post-mortem** résume la vue en Markdown (cause, effets, tops, mitigation), prêt à
coller dans Linear, Jira ou Slack. La latence apparaît seule si les logs portent `request_time`.

Une IP suspecte ? `whois` dit à qui elle appartient, sur clic seulement : rien d'autre ne quitte le poste.

Python 3.10+, bibliothèque standard uniquement ; Linux et macOS. En SSH : `nice`/`ionice`, 5 Mo/s, rien
d'installé à distance. Scripts : `logpeek web1:/var/log/nginx/ --cli` · `--json` · `--export rapport.html`.
Désinstaller : `logpeek uninstall`.

Options, clavier, filtres, bots, mitigations, sécurité, tests : **[docs/USAGE.md](docs/USAGE.md)**. Licence MIT.
