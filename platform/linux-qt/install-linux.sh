#!/usr/bin/env bash
# Builds the Rust core + Qt6 GUI and installs MifareLinuxTool on Linux.
#
#   ./install-linux.sh            install to /usr/local (needs sudo for install)
#   PREFIX=$HOME/.local ./install-linux.sh   per-user install (no sudo)
#
# The udev rules are only installed for system prefixes (/usr, /usr/local).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PREFIX="${PREFIX:-/usr/local}"
BUILD_DIR="${BUILD_DIR:-$HERE/build}"
JOBS="${JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"

cmake -S "$HERE" -B "$BUILD_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$PREFIX"
cmake --build "$BUILD_DIR" --parallel "$JOBS"

SUDO=""
if [ ! -w "$PREFIX" ]; then
    SUDO="sudo"
fi

if [ "$PREFIX" = "/usr/local" ] || [ "$PREFIX" = "/usr" ]; then
    $SUDO cmake --install "$BUILD_DIR"
    $SUDO udevadm control --reload 2>/dev/null || true
    $SUDO udevadm trigger --subsystem-match=usb --subsystem-match=tty 2>/dev/null || true
    if command -v update-desktop-database >/dev/null 2>&1; then
        $SUDO update-desktop-database "$PREFIX/share/applications" 2>/dev/null || true
    fi
else
    # Per-user install: skip the udev rule (needs root) and refresh caches.
    cmake --install "$BUILD_DIR" --component Unspecified 2>/dev/null || cmake --install "$BUILD_DIR"
    rm -f "$PREFIX/lib/udev/rules.d/99-mifarelinuxtool.rules" 2>/dev/null || true
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "$PREFIX/share/applications" 2>/dev/null || true
    fi
    echo
    echo "Installed to $PREFIX/bin/mifarelinuxtool and $PREFIX/bin/mifarelinuxtool-gui."
    echo "Make sure $PREFIX/bin is on PATH."
    echo "Reader permissions: install assets/99-mifarelinuxtool.rules as root:"
    echo "  sudo cp \"$ROOT/assets/99-mifarelinuxtool.rules\" /etc/udev/rules.d/"
    echo "  sudo udevadm control --reload && sudo udevadm trigger"
fi

echo "Done. Run 'mifarelinuxtool' (GUI) or 'mifarelinuxtool --help' (CLI)."
