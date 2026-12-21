# logpeek

Access logs **Nginx / Apache / Traefik / Caddy** : en 2 secondes, ce qui brûle ; en 3 clics, le coupable isolé et
la règle de mitigation copiée. Lecture seule, sûr en prod.

![logpeek sur l'incident démo : verdict, filtres en chips, KPI, timeline à silhouette fantôme, facettes](docs/preview.png)

```sh
git clone https://github.com/ldesfontaine/logpeek && cd logpeek && ./install.sh
logpeek            # UI locale : démo, fichier/dossier ou serveur SSH, en 1 clic
logpeek --demo     # incident démo (orage de bots Meta → 502), sans toucher à la prod
```

Python 3.10+, bibliothèque standard uniquement ; Linux et macOS. En SSH : `nice`/`ionice`, 5 Mo/s, rien
d'installé à distance. Scripts : `logpeek web1:/var/log/nginx/ --cli` · `--json` · `--export rapport.html`.
Désinstaller : `logpeek uninstall`.

Options, clavier, filtres, bots, mitigations, sécurité, tests : **[docs/USAGE.md](docs/USAGE.md)**. Licence MIT.
