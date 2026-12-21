#!/bin/sh
# Builds ClipSync.app and ClipSync.dmg from the release binary:  scripts/package-macos.sh [path-to-clipsync-agent] [out-dir]
set -eu
BIN="${1:-agent/target/release/clipsync-agent}"
OUT="${2:-build/macos}"
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' agent/Cargo.toml | head -1)
APP="$OUT/ClipSync.app"
rm -rf "$OUT"; mkdir -p "$APP/Contents/MacOS"
cp "$BIN" "$APP/Contents/MacOS/clipsync-agent"
cat > "$APP/Contents/Info.plist" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>ClipSync</string>
<key>CFBundleDisplayName</key><string>ClipSync</string>
<key>CFBundleIdentifier</key><string>uz.joinlab.clipsync.agent</string>
<key>CFBundleExecutable</key><string>clipsync-agent</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$VERSION</string>
<key>CFBundleVersion</key><string>$VERSION</string>
<key>LSMinimumSystemVersion</key><string>12.0</string>
<key>LSUIElement</key><true/>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PL
codesign --force --deep -s - "$APP"
STAGE="$OUT/dmg"; mkdir -p "$STAGE"; cp -R "$APP" "$STAGE/"; ln -s /Applications "$STAGE/Applications"
hdiutil create -quiet -volname ClipSync -srcfolder "$STAGE" -ov -format UDZO "$OUT/ClipSync.dmg"
rm -rf "$STAGE"
echo "$OUT/ClipSync.dmg"
