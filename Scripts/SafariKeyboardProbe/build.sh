#!/bin/zsh
set -eu
repo_dir="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$repo_dir/.build-probes"
source "$repo_dir/Scripts/vm-build-cleanup.sh"
trap 'vm_build_cleanup "$?"' EXIT
probe_dir="$(mktemp -d "$repo_dir/.build-probes/keyboard.XXXXXX")"
mkdir -p "$probe_dir/Probe.app"
cp "$repo_dir/Scripts/SafariKeyboardProbe/bootstrap.js" "$probe_dir/Probe.app/"
cp "$repo_dir/ChromeExtension/inline.js" "$probe_dir/Probe.app/"
python3 - "$probe_dir/Probe.app/Info.plist" <<'PY'
import plistlib, sys
with open(sys.argv[1], 'wb') as f:
    plistlib.dump({'CFBundleIdentifier': 'com.nckrtl.vault-picker-probe',
        'CFBundleExecutable': 'Probe', 'CFBundleName': 'Picker Probe',
        'CFBundlePackageType': 'APPL', 'CFBundleVersion': '1',
        'CFBundleShortVersionString': '1.0', 'LSRequiresIPhoneOS': True,
        'UILaunchScreen': {}, 'UIApplicationSceneManifest': {
            'UIApplicationSupportsMultipleScenes': False, 'UISceneConfigurations': {}}}, f)
PY
xcrun --sdk iphonesimulator swiftc -sdk "$(xcrun --sdk iphonesimulator --show-sdk-path)" \
    -target arm64-apple-ios26.2-simulator "$repo_dir/Scripts/SafariKeyboardProbe/main.swift" \
    -o "$probe_dir/Probe.app/Probe"
printf '%s\n' "$probe_dir/Probe.app"
