# logpeek

Analyse visuelle d'access logs **Nginx / Apache / Traefik / Caddy** : en 2 secondes, ce qui brûle ; en 3 clics,
le coupable isolé et la règle de mitigation copiée.

![logpeek : verdict, filtres en chips, KPI, timeline à silhouette fantôme et facettes](docs/preview.png)

- Verdict « CAUSE → EFFETS », filtres croisés en chips `+` / `−`, timeline à silhouette fantôme, facettes
  Vhosts · Bots & UA · Codes · URI · IP, règle Nginx / Apache / Caddy / Traefik / fail2ban / nft prête à copier (`c`).
- Bots classés par User-Agent (14 classes, `meta-externalagent` ≠ `facebookexternalhit`), toujours marqués
  « UA déclaré · non vérifié ».
- Python 3.10+, bibliothèque standard uniquement (SQLite inclus) ; Linux et macOS. **Lecture seule**, sûr en prod :
  RAM bornée, en SSH `nice`/`ionice` et débit plafonné, rien d'installé à distance.

## Installation

```sh
git clone https://github.com/ldesfontaine/logpeek && cd logpeek && ./install.sh
```

## Exemples

```sh
logpeek web1:/var/log/nginx/ web2:/var/log/nginx/ # SSH, 2 nœuds, UI locale sur 127.0.0.1
logpeek ./access.log --last 6h --cli              # fichier local, sortie terminal
logpeek ./logs/ --all --export rapport.html       # rapport HTML autonome (cube figé ≤ 2 Mo)
```

Clavier : `/` filtrer · clic ou `↵` inclure · `−` ou `Alt+clic` exclure · `Esc` reculer · `1`–`9` pics ·
`c` copier la mitigation · `Ctrl+K` (`⌘K`) toutes les actions.

## Désinstallation

```sh
logpeek uninstall        # confirmation o/N, -y pour l'ignorer
```

## Documentation

UI et clavier, filtres dynamiques, taxonomie des bots, mitigations, options, garde-fous RAM / disque / serveur SSH,
sécurité, codes de sortie et tests : **[docs/USAGE.md](docs/USAGE.md)**.

Licence MIT.
