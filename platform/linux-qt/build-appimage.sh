#!/usr/bin/env bash
# Builds a self-contained x86_64 AppImage of the Qt6 GUI + CLI + Rust core.
#
#   ./platform/linux-qt/build-appimage.sh
#
# Output: dist/MifareRustTool-linux-x86_64.AppImage
#
# Requirements: CMake, Ninja, Qt6 Widgets development files, Rust toolchain,
# curl, and the ability to download the linuxdeploy/AppImage tools. The tools
# are cached in platform/linux-qt/build/appimage-tools.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$HERE/build}"
APPDIR="${APPDIR:-$BUILD_DIR/AppDir}"
TOOLS_DIR="${LINUXDEPLOY_TOOLS_DIR:-$BUILD_DIR/appimage-tools}"
OUTPUT_DIR="${OUTPUT_DIR:-$ROOT/dist}"
OUTPUT="$OUTPUT_DIR/MifareRustTool-linux-x86_64.AppImage"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"

export ARCH=x86_64
export APPIMAGE_EXTRACT_AND_RUN=1
# The strip binary bundled with linuxdeploy can be older than the host
# binutils and fails on newer ELF sections such as .relr.dyn. The release
# binaries are already stripped by Cargo, so skip linuxdeploy's strip pass.
export NO_STRIP=1
# Bundle the Qt platform themes and widget styles available on the build
# host (KDE Plasma/Breeze, GTK, etc.). Without these Qt falls back to the
# generic Fusion style inside the AppImage instead of matching a native build.
export DEPLOY_PLATFORM_THEMES=1

if [ "$(uname -m)" != "x86_64" ]; then
    echo "AppImage packaging currently expects an x86_64 host (got $(uname -m))." >&2
    exit 1
fi

LINUXDEPLOY="$TOOLS_DIR/linuxdeploy-x86_64.AppImage"
LINUXDEPLOY_QT="$TOOLS_DIR/linuxdeploy-plugin-qt-x86_64.AppImage"
APPIMAGETOOL="$TOOLS_DIR/appimagetool-x86_64.AppImage"

download_tool() {
    local dest="$1" url="$2"
    if [ ! -x "$dest" ]; then
        echo "==> Downloading $(basename "$dest")"
        curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors -o "$dest" "$url"
        chmod +x "$dest"
    fi
}

mkdir -p "$TOOLS_DIR"
download_tool "$LINUXDEPLOY" \
    "https://github.com/linuxdeploy/linuxdeploy/releases/download/continuous/linuxdeploy-x86_64.AppImage"
download_tool "$LINUXDEPLOY_QT" \
    "https://github.com/linuxdeploy/linuxdeploy-plugin-qt/releases/download/continuous/linuxdeploy-plugin-qt-x86_64.AppImage"
download_tool "$APPIMAGETOOL" \
    "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage"
ln -sfn "$(basename "$LINUXDEPLOY_QT")" "$TOOLS_DIR/linuxdeploy-plugin-qt"

echo "==> Configuring and building the Qt6 GUI + Rust core"
cmake -S "$HERE" -B "$BUILD_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build "$BUILD_DIR" --parallel "$JOBS"

echo "==> Staging AppDir"
rm -rf "$APPDIR"
DESTDIR="$APPDIR" cmake --install "$BUILD_DIR" --prefix /usr
# udev rules cannot be loaded from a read-only AppImage mount. Keep the file
# out of the AppImage; users who need direct USB access without pcscd can
# install assets/99-mifarerusttool.rules manually.
rm -rf "$APPDIR/usr/lib/udev"

GUI="$APPDIR/usr/bin/mifarerusttool-gui"
DESKTOP="$APPDIR/usr/share/applications/mifarerusttool.desktop"
ICON="$APPDIR/usr/share/icons/hicolor/256x256/apps/mifarerusttool.png"
for path in "$GUI" "$APPDIR/usr/bin/mifarerusttool" "$DESKTOP" "$ICON"; do
    test -e "$path" || { echo "Missing staged file: $path" >&2; exit 1; }
done

# AppRun with no arguments starts the GUI (the CLI delegates to the sibling
# GUI binary); arguments such as --version, list-devices or identify run the
# CLI inside the same AppImage.
cat > "$APPDIR/AppRun" <<'EOF'
#!/bin/sh
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$HERE/usr/bin/mifarerusttool" "$@"
EOF
chmod +x "$APPDIR/AppRun"

echo "==> Bundling Qt6 runtime and plugins with linuxdeploy"
export PATH="$TOOLS_DIR:$PATH"
export QMAKE="${QMAKE:-$(command -v qmake6 || command -v qmake || true)}"
if [ -z "$QMAKE" ]; then
    echo "qmake6/qmake not found; install Qt6 development tools first." >&2
    exit 1
fi
"$LINUXDEPLOY" \
    --appdir "$APPDIR" \
    --executable "$GUI" \
    --desktop-file "$DESKTOP" \
    --icon-file "$ICON" \
    --plugin qt

echo "==> Generating AppImage"
mkdir -p "$OUTPUT_DIR"
rm -f "$OUTPUT"
"$APPIMAGETOOL" "$APPDIR" "$OUTPUT"

echo "Built $OUTPUT"
