#!/bin/sh
# Installs trans on macOS.
#
#   ./install-macos.sh               build and install to /usr/local/bin
#   PREFIX=$HOME/.local ./install-macos.sh
#   ./install-macos.sh --uninstall
set -eu

PREFIX="${PREFIX:-/usr/local}"
BIN_DIR="$PREFIX/bin"
BIN="$BIN_DIR/trans"

say() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# Nearest existing directory of a path is writable by us?
writable() {
    d="$1"
    while [ ! -e "$d" ]; do d=$(dirname "$d"); done
    [ -w "$d" ]
}

# Use sudo only when the target directory isn't writable.
as_needed() {
    if writable "$BIN_DIR"; then
        "$@"
    else
        sudo "$@"
    fi
}

[ "$(uname -s)" = "Darwin" ] || die "this script is for macOS, use ./install.sh on Linux"

if [ "${1:-}" = "--uninstall" ]; then
    if [ -e "$BIN" ]; then
        as_needed rm -f "$BIN"
        say "removed $BIN"
    else
        say "$BIN is not installed"
    fi
    exit 0
fi

# Xcode Command Line Tools provide the linker Rust needs.
if ! xcode-select -p >/dev/null 2>&1; then
    say "Xcode Command Line Tools are required, starting the installer..."
    xcode-select --install || true
    die "finish the Command Line Tools installation, then run this script again"
fi

# Rust toolchain
if ! command -v cargo >/dev/null 2>&1 && [ -x "$HOME/.cargo/bin/cargo" ]; then
    PATH="$HOME/.cargo/bin:$PATH"
fi
if ! command -v cargo >/dev/null 2>&1; then
    printf 'Rust is not installed. Install it now via rustup (https://rustup.rs)? [y/N] '
    read -r answer
    case "$answer" in
        y|Y|yes|YES) ;;
        *) die "Rust is required: https://rustup.rs" ;;
    esac
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    PATH="$HOME/.cargo/bin:$PATH"
fi

cd "$(dirname "$0")"
say "building release binary ($(cargo --version))"
cargo build --release

say "installing to $BIN"
as_needed install -d "$BIN_DIR"
as_needed install -m 755 target/release/trans "$BIN"

case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) say "note: $BIN_DIR is not in PATH, add it to ~/.zshrc: export PATH=\"$BIN_DIR:\$PATH\"" ;;
esac

say "installed $("$BIN" --version)"
echo
echo "SYN/UDP/FIN... probes need root:  sudo trans <target>"
echo "connect probes work without root: trans <target> -m connect"
echo "all options:                      trans --help"
