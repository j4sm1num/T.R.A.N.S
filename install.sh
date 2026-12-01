#!/bin/sh
# Generic installer (Linux and other Unix). macOS: install-macos.sh, Windows: install.cmd
set -e

if [ "$(uname -s)" = "Darwin" ]; then
    exec "$(dirname "$0")/install-macos.sh" "$@"
fi

PREFIX="${PREFIX:-/usr/local}"
BIN="$PREFIX/bin/trans"

if [ "${1:-}" = "--uninstall" ]; then
    sudo rm -f "$BIN"
    echo "removed $BIN"
    exit 0
fi

cd "$(dirname "$0")"
cargo build --release
sudo install -d "$PREFIX/bin"
sudo install -m 755 target/release/trans "$BIN"
echo "installed $BIN"
echo "run: sudo trans <target> [-p ports]   (trans --help for all options)"
