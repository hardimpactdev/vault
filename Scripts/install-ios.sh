#!/bin/bash
# Run on the Mac paired with the device, not in the build VM; never build, pair devices, or sign in here.
set -euo pipefail
if [[ "$(hostname -s)" == "${VAULT_BUILD_VM:-build-vm}" ]]; then
    echo "Run this on the paired Mac, not the build VM." >&2; exit 1
fi
if [[ $# != 2 ]]; then
    echo "Usage: Scripts/install-ios.sh <device-name-or-UDID> /path/to/VM-build/Vault.app" >&2; exit 2
fi
[[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$2/Info.plist")" == com.nckrtl.vault ]]
[[ "$(/usr/libexec/PlistBuddy -c 'Print :DTPlatformName' "$2/Info.plist")" == iphoneos ]]
codesign --verify --deep --strict "$2"
codesign --verify -R '=anchor apple generic and certificate leaf[subject.OU] = "9SVJ4SYB9B"' "$2"
xcrun devicectl device install app --device "$1" "$2"
