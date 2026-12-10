#!/usr/bin/env bash
# Builds the Linux release files from already compiled release binaries:
#   keepassxc-rust_<v>_amd64.deb        Debian 10+, Ubuntu 20.04+, Mint
#   keepassxc-rust-<v>-1.x86_64.rpm     Fedora, RHEL/Rocky/Alma 8+, openSUSE
#   KeePassXC-Rust-<v>-x86_64.AppImage  portable, any distribution
#   keepassxc-rust-<v>-linux-x86_64.tar.gz  portable archive
#
# Usage (from rust/):  packaging/linux/build-packages.sh <output-dir>
# Needs: cargo-deb, cargo-generate-rpm, curl, sha256sum.
set -euo pipefail

OUT="${1:?output directory}"
cd "$(dirname "$0")/../.."
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
BIN=target/release
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

for b in keepassxc-rust kpx; do
    [ -x "$BIN/$b" ] || { echo "missing $BIN/$b: run cargo build --release -p kpx-gui -p kpx-cli" >&2; exit 1; }
done

echo "== .deb"
cargo deb -p kpx-gui --no-build --no-strip --output "$OUT/keepassxc-rust_${VERSION}_amd64.deb"

echo "== .rpm"
cargo generate-rpm -p crates/kpx-gui -o "$OUT/keepassxc-rust-${VERSION}-1.x86_64.rpm"

echo "== tar.gz"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
P="$STAGE/keepassxc-rust-$VERSION"
mkdir -p "$P"
cp "$BIN/keepassxc-rust" "$BIN/kpx" README.md ../LICENSE.GPL-3 "$P/"
tar -C "$STAGE" -czf "$OUT/keepassxc-rust-${VERSION}-linux-x86_64.tar.gz" "keepassxc-rust-$VERSION"

echo "== AppImage"
# Pinned tool, verified by checksum (supply-chain protection).
TOOL_URL="https://github.com/AppImage/appimagetool/releases/download/1.9.0/appimagetool-x86_64.AppImage"
TOOL_SHA256="46fdd785094c7f6e545b61afcfb0f3d98d8eab243f644b4b17698c01d06083d1"
TOOL="$STAGE/appimagetool"
for attempt in 1 2 3 4 5 6; do
    curl -fsSL -o "$TOOL" "$TOOL_URL" && break
    [ "$attempt" = 6 ] && { echo "appimagetool download failed" >&2; exit 1; }
    sleep $((attempt * 5))
done
echo "$TOOL_SHA256  $TOOL" | sha256sum -c -
chmod +x "$TOOL"
APPDIR="$STAGE/KeePassXC-Rust.AppDir"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/applications" "$APPDIR/usr/share/icons/hicolor/256x256/apps"
cp "$BIN/keepassxc-rust" "$BIN/kpx" "$APPDIR/usr/bin/"
cp packaging/linux/keepassxc-rust.desktop "$APPDIR/usr/share/applications/"
cp packaging/linux/keepassxc-rust.desktop "$APPDIR/"
cp crates/kpx-gui/ui/icon.png "$APPDIR/usr/share/icons/hicolor/256x256/apps/keepassxc-rust.png"
cp crates/kpx-gui/ui/icon.png "$APPDIR/keepassxc-rust.png"
cat > "$APPDIR/AppRun" <<'EOF'
#!/bin/sh
# `KeePassXC-Rust.AppImage` starts the GUI; `KeePassXC-Rust.AppImage kpx ...` runs the CLI.
HERE="$(dirname "$(readlink -f "$0")")"
if [ "${1:-}" = "kpx" ]; then shift; exec "$HERE/usr/bin/kpx" "$@"; fi
exec "$HERE/usr/bin/keepassxc-rust" "$@"
EOF
chmod +x "$APPDIR/AppRun"
APPIMAGE_EXTRACT_AND_RUN=1 ARCH=x86_64 "$TOOL" --no-appstream "$APPDIR" "$OUT/KeePassXC-Rust-${VERSION}-x86_64.AppImage"

echo "== done"
ls -l "$OUT"
