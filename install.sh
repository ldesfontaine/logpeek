#!/bin/sh
# Installe logpeek dans ~/.local (Linux et macOS) : sans sudo, sans pip, relançable sans risque.
#   ./install.sh                 → ~/.local/bin/logpeek
#   LOGPEEK_PREFIX=/opt/x ./install.sh   → /opt/x/bin/logpeek
set -eu

SRC_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
PREFIX=${LOGPEEK_PREFIX:-"$HOME/.local"}
SHARE="$PREFIX/share/logpeek"
BIN="$PREFIX/bin"

# Chemin d'une commande réellement utilisable. Sur macOS, /usr/bin/git et /usr/bin/python3 ne sont que
# des relais : sans les outils Xcode, les lancer ouvre une fenêtre d'installation. xcode-select -p, non.
usable() {
    found=$(command -v "$1" 2>/dev/null) || return 1
    if [ "$found" = "/usr/bin/$1" ] && [ "$(uname -s)" = Darwin ]; then
        tools=$(xcode-select -p 2>/dev/null) || return 1
        [ -x "$tools/usr/bin/$1" ] || return 1
    fi
    printf '%s\n' "$found"
}

if ! PYTHON=$(usable python3); then
    echo "logpeek : python3 introuvable (Python 3.10+ requis)." >&2
    exit 1
fi
if ! "$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
    echo "logpeek : Python 3.10+ requis (version actuelle : $("$PYTHON" -V 2>&1))." >&2
    exit 1
fi
if [ ! -f "$SRC_DIR/bin/logpeek" ] || [ ! -d "$SRC_DIR/logpeek" ]; then
    echo "logpeek : lance ce script depuis le dossier de logpeek." >&2
    exit 1
fi
if [ "$SRC_DIR" = "$SHARE" ]; then
    echo "logpeek : ce dossier est celui de l'installation, aucune copie requise." >&2
    exit 0
fi

# Copie dans un nouveau dossier de version, démarrage d'essai, puis bascule de $BIN/logpeek en une opération.
# Même code que « logpeek update » (logpeek/layout.py) : verrou, nettoyage, ancienne disposition.
# C'est lui qui affiche le résultat, dans l'encodage du terminal ; les messages de ce script restent en ASCII.
GIT=$(usable git) || GIT=
"$PYTHON" -I -B -c 'import sys
sys.path.insert(0, sys.argv[1])
from logpeek.layout import install
sys.exit(install(*sys.argv[1:]))' "$SRC_DIR" "$PREFIX" "$GIT"
