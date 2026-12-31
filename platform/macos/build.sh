#!/usr/bin/env bash
# Builds MifareRustTool.app (SwiftUI front-end + Rust static library) on macOS.
#
#   ./build.sh                    release build in platform/macos/build/MifareRustTool.app
#   YAMT_SIMULATOR=1 ./build.sh   QA build with the test simulator compiled in
#
# Requirements: Xcode command line tools (swiftc), Rust toolchain, CMake not needed.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$HERE/build}"
APP="$BUILD_DIR/MifareRustTool.app"

ARCH="${YAMT_ARCH:-$(uname -m)}"
case "$ARCH" in
    arm64)  TARGET="aarch64-apple-darwin" ; MACOS_ARCH="arm64" ;;
    x86_64) TARGET="x86_64-apple-darwin"  ; MACOS_ARCH="x86_64" ;;
    *)      echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

CARGO_ARGS=(build --release --manifest-path "$ROOT/Cargo.toml" --target "$TARGET")
if [ "${YAMT_SIMULATOR:-0}" = "1" ]; then
    # Keep simulator-enabled QA builds out of the release target directory.
    CARGO_TARGET_DIR="$BUILD_DIR/cargo-sim"
    CARGO_ARGS+=(--features simulator --target-dir "$CARGO_TARGET_DIR")
    STATIC_LIB="$CARGO_TARGET_DIR/$TARGET/release/libyamt.a"
else
    STATIC_LIB="$ROOT/target/$TARGET/release/libyamt.a"
fi

echo "==> Building Rust core ($TARGET)"
cargo "${CARGO_ARGS[@]}"

echo "==> Assembling app bundle"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$HERE/Info.plist" "$APP/Contents/Info.plist"
printf 'APPL????' > "$APP/Contents/PkgInfo"
cp "$ROOT/assets/logo.png" "$APP/Contents/Resources/logo.png"

# Optional app icon (.icns) from the shared PNG.
if command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
    ICONSET="$BUILD_DIR/AppIcon.iconset"
    rm -rf "$ICONSET"
    mkdir -p "$ICONSET"
    for size in 16 32 128 256 512; do
        sips -z "$size" "$size" "$ROOT/assets/logo.png" --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
        double=$((size * 2))
        sips -z "$double" "$double" "$ROOT/assets/logo.png" --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
    done
    iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns" >/dev/null 2>&1 || true
fi

echo "==> Compiling SwiftUI front-end"
xcrun swiftc -O -swift-version 5 -parse-as-library \
    -target "${MACOS_ARCH}-apple-macos13.0" \
    -import-objc-header "$HERE/Yamt-Bridging-Header.h" \
    -Xcc "-I$ROOT/include" \
    -framework AppKit -framework SwiftUI \
    -framework IOKit -framework CoreFoundation -framework Security \
    -framework PCSC \
    "$HERE"/Sources/*.swift "$STATIC_LIB" \
    -liconv -lobjc -o "$APP/Contents/MacOS/MifareRustTool"

echo "==> Ad-hoc code signing"
codesign --force --deep --sign - "$APP" >/dev/null 2>&1 || echo "warning: ad-hoc codesign failed" >&2

echo "Built $APP"
