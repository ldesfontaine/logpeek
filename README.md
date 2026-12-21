# logpeek

Analyse visuelle d'access logs **Nginx / Apache / Traefik / Caddy** : timeline, pics détectés et **diff « pic vs avant »**
(IP, vhost, URL, User-Agent, codes), avec pour chaque constat la commande de vérification prête à copier.

![logpeek : verdict, timeline et diff du pic sélectionné](docs/preview.png)

- Python 3.10+, bibliothèque standard uniquement ; Linux et macOS.
- **Lecture seule** et **sûr en prod** : RAM bornée (lecture en flux), avertissement avant les gros volumes,
  en SSH `nice`/`ionice`, débit plafonné et un seul `cat` à la fois par serveur. Rien n'est installé à distance.

## Installation

```sh
git clone https://github.com/ldesfontaine/logpeek && cd logpeek && ./install.sh
```

## Exemples

```sh
logpeek ./access.log --last 6h --cli              # fichier local, sortie terminal
logpeek ./logs/ --all --export rapport.html       # dossier avec rotations .gz, rapport HTML autonome
logpeek web1:/var/log/nginx/ web2:/var/log/nginx/ # SSH, 2 nœuds, UI locale sur 127.0.0.1
```

Gros volume ? logpeek mesure les fichiers avant de lire et demande `o/N` au-delà de `--warn-mb`
(`-y` pour ne pas demander).

## Désinstallation

```sh
logpeek uninstall        # confirmation o/N, -y pour l'ignorer
```

## Documentation

Options, formats de logs, garde-fous RAM / serveur SSH, sécurité, codes de sortie et tests :
**[docs/USAGE.md](docs/USAGE.md)**.

Licence MIT.
