#!/bin/sh
# Builds clipsync_<version>_amd64.deb from the release binary:  scripts/package-linux.sh [path-to-clipsync-agent] [out-dir]
set -eu
BIN="${1:-agent/target/release/clipsync-agent}"
OUT="${2:-build/linux}"
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' agent/Cargo.toml | head -1)
ROOT="$OUT/pkg"
rm -rf "$OUT"; mkdir -p "$ROOT/DEBIAN" "$ROOT/usr/bin" "$ROOT/usr/share/applications"
install -m 755 "$BIN" "$ROOT/usr/bin/clipsync-agent"
cat > "$ROOT/usr/share/applications/clipsync.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=ClipSync
Comment=Your clipboard on every device
Exec=clipsync-agent %u
Icon=edit-paste
Terminal=false
Categories=Utility;
MimeType=x-scheme-handler/clipsync;
DESK
cat > "$ROOT/DEBIAN/control" <<CTL
Package: clipsync
Version: $VERSION
Section: utils
Priority: optional
Architecture: amd64
Maintainer: ClipSync <noreply@clipboard.joinlab.uz>
Depends: libgtk-3-0, libayatana-appindicator3-1 | libappindicator3-1, libxdo3, xclip | wl-clipboard, zenity | kdialog
Description: ClipSync, your clipboard on every device
 Tray app that keeps your clipboard in sync with your other devices, end-to-end encrypted.
 Start it from the application menu, then choose "Sign in with browser" in the tray menu.
CTL
cat > "$ROOT/DEBIAN/postinst" <<'POST'
#!/bin/sh
set -e
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true
exit 0
POST
chmod 755 "$ROOT/DEBIAN/postinst"
DEB="$OUT/clipsync_${VERSION}_amd64.deb"
dpkg-deb -Zxz --build --root-owner-group "$ROOT" "$DEB" >/dev/null
rm -rf "$ROOT"
echo "$DEB"
