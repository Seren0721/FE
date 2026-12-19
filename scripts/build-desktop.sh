#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "[1/3] Building GUI frontend bundle (apps/gui/dist)..."
./apps/gui/node_modules/.bin/tsc -p apps/gui/tsconfig.json --noEmit
./apps/gui/node_modules/.bin/vite build apps/gui

echo "[2/3] Building Tauri v2 native desktop binary (custom-protocol embedded)..."
if [ -n "${CI:-}" ]; then
  cargo build --release --manifest-path apps/gui/src-tauri/Cargo.toml
else
  cargo build --release --offline --manifest-path apps/gui/src-tauri/Cargo.toml
fi

APP_DIR="$ROOT/dist/FE.app"
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp apps/gui/src-tauri/target/release/fe-gui "$APP_DIR/Contents/MacOS/FE"
chmod +x "$APP_DIR/Contents/MacOS/FE"
cp apps/gui/src-tauri/icons/icon.icns "$APP_DIR/Contents/Resources/icon.icns"

cat > "$APP_DIR/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_CN</string>
  <key>CFBundleDisplayName</key>
  <string>FE</string>
  <key>CFBundleExecutable</key>
  <string>FE</string>
  <key>CFBundleIconFile</key>
  <string>icon.icns</string>
  <key>CFBundleIdentifier</key>
  <string>dev.fe.workbench</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>FE</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.1</string>
  <key>CFBundleVersion</key>
  <string>0.1.1</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>CFBundleDocumentTypes</key>
  <array>
    <dict>
      <key>CFBundleTypeExtensions</key>
      <array>
        <string>apk</string>
        <string>apks</string>
        <string>xapk</string>
        <string>apkm</string>
        <string>aab</string>
        <string>dex</string>
        <string>jar</string>
        <string>aar</string>
      </array>
      <key>CFBundleTypeName</key>
      <string>Android Package</string>
      <key>CFBundleTypeRole</key>
      <string>Viewer</string>
    </dict>
  </array>
</dict>
</plist>
EOF

echo "[3/3] Ad-hoc signing macOS bundle..."
codesign --force --deep --sign - "$APP_DIR" 2>/dev/null || true

echo "Done: $APP_DIR"
du -sh "$APP_DIR"
