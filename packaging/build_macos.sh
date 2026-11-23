#!/usr/bin/env bash
# Build SecureComm.app + SecureComm.dmg for macOS.
# Run from the project root:  ./packaging/build_macos.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PY="${PYTHON:-.venv/bin/python}"
APP="dist/SecureComm.app"
DMG="dist/SecureComm.dmg"
ENT="packaging/SecureComm.entitlements"

echo "==> Building .app with PyInstaller"
"$PY" -m PyInstaller --noconfirm --distpath dist --workpath build \
    packaging/SecureComm.spec

echo "==> Stripping extended attributes"
xattr -cr "$APP"

echo "==> Ad-hoc signing with entitlements (microphone)"
# No hardened runtime (--options runtime): an ad-hoc bundle with hardened
# runtime can refuse to load its unsigned bundled dylibs. The mic prompt is
# driven by NSMicrophoneUsageDescription in Info.plist, which TCC honors for
# any app regardless of hardened runtime.
codesign --force --deep --entitlements "$ENT" -s - "$APP"
codesign --verify --verbose "$APP"

echo "==> Verifying microphone usage description is present"
/usr/libexec/PlistBuddy -c "Print :NSMicrophoneUsageDescription" \
    "$APP/Contents/Info.plist"

echo "==> Building .dmg"
STAGE="$(mktemp -d)"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
rm -f "$DMG"
hdiutil create -volname "SecureComm" -srcfolder "$STAGE" -ov -format UDZO "$DMG"
rm -rf "$STAGE"

echo "==> Done: $DMG"
du -h "$DMG" | cut -f1
