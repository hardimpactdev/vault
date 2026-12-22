#!/bin/bash
# Test-only independent native window. Never installed; no accounts or network.
set -euo pipefail
cd "$(dirname "$0")/.."
fixture="$PWD/.build-vm-mac/ChromeFocusPeer.app"
mkdir -p "$fixture/Contents/MacOS"
/usr/libexec/PlistBuddy -c 'Clear dict' "$fixture/Contents/Info.plist"
/usr/libexec/PlistBuddy -c 'Add :CFBundleIdentifier string com.nckrtl.fixture.chrome-focus-peer' "$fixture/Contents/Info.plist"
/usr/libexec/PlistBuddy -c 'Add :CFBundleExecutable string ChromeFocusPeer' "$fixture/Contents/Info.plist"
/usr/libexec/PlistBuddy -c 'Add :CFBundlePackageType string APPL' "$fixture/Contents/Info.plist"
xcrun swiftc -parse-as-library Scripts/Fixtures/ChromeFocusPeer.swift -o "$fixture/Contents/MacOS/ChromeFocusPeer"
codesign --force --sign - "$fixture"
