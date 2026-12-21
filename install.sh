#!/bin/sh
# Installe logpeek dans ~/.local (Linux et macOS) : sans sudo, sans pip, relançable sans risque.
#   ./install.sh                         → ~/.local/bin/logpeek
#   LOGPEEK_PREFIX=/opt/x ./install.sh   → /opt/x/bin/logpeek
set -eu

SRC_DIR=$(cd "$(dirname "$0")" && pwd)
PREFIX=${LOGPEEK_PREFIX:-"$HOME/.local"}
SHARE="$PREFIX/share/logpeek"
BIN="$PREFIX/bin"

if ! command -v python3 >/dev/null 2>&1; then
    echo "logpeek : python3 introuvable (Python 3.10+ requis)." >&2
    exit 1
fi
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
    echo "logpeek : Python 3.10+ requis (trouvé : $(python3 -V 2>&1))." >&2
    exit 1
fi
if [ ! -f "$SRC_DIR/bin/logpeek" ] || [ ! -d "$SRC_DIR/logpeek" ]; then
    echo "logpeek : lance ce script depuis le dépôt logpeek." >&2
    exit 1
fi
if [ "$SRC_DIR" = "$SHARE" ]; then
    echo "logpeek : déjà installé ici, rien à faire." >&2
    exit 0
fi

mkdir -p "$SHARE" "$BIN"
rm -rf "$SHARE/logpeek" "$SHARE/bin"
cp -R "$SRC_DIR/logpeek" "$SHARE/logpeek"
find "$SHARE/logpeek" -name '__pycache__' -type d -prune -exec rm -rf {} +
mkdir -p "$SHARE/bin"
cp "$SRC_DIR/bin/logpeek" "$SHARE/bin/logpeek"
chmod 755 "$SHARE/bin/logpeek"
ln -sf "$SHARE/bin/logpeek" "$BIN/logpeek"

echo "logpeek installé : $BIN/logpeek ($("$BIN/logpeek" --version))"
case ":$PATH:" in
    *":$BIN:"*) ;;
    *)
        echo "Attention : $BIN n'est pas dans ton PATH. Ajoute cette ligne à ~/.zshrc (macOS) ou ~/.bashrc (Linux) :"
        echo "    export PATH=\"$BIN:\$PATH\""
        ;;
esac
