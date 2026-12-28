#!/bin/bash
# Fixture tests only. All output stays in this VM; no deployment.
set -euo pipefail
cd "$(dirname "$0")/.."
phone=${VAULT_PHONE_SIMULATOR:?Set VAULT_PHONE_SIMULATOR to your temporary iPhone UDID}
ipad=${VAULT_IPAD_SIMULATOR:?Set VAULT_IPAD_SIMULATOR to your temporary iPad UDID}
parent=${VAULT_EVIDENCE:-$PWD/.build-vm-evidence}
devices=$(python3 - "$phone" "$ipad" <<'PYTHON'
import json
import subprocess
import sys

phone, ipad = (value.upper() for value in sys.argv[1:])
if phone == ipad:
    sys.exit("The iPhone and iPad simulators must have distinct UDIDs.")
devices = json.loads(subprocess.check_output(["xcrun", "simctl", "list", "devices", "-j"]))["devices"]
for family, udid in [("iPhone", phone), ("iPad", ipad)]:
    matches = [(runtime, device) for runtime, entries in devices.items() for device in entries
               if device["udid"].upper() == udid and device.get("isAvailable")]
    if len(matches) != 1:
        sys.exit(f"Expected one available {family} simulator for UDID {udid}.")
    runtime, device = matches[0]
    kind = device.get("deviceTypeIdentifier", "")
    if not kind.startswith("com.apple.CoreSimulator.SimDeviceType." + family + "-"):
        sys.exit(f"Expected an {family} simulator for {udid}, found {kind or 'unknown device type'}.")
    print(f"{family}: {device['name']} ({device['udid']}) — {runtime} — {kind}")
PYTHON
)
mkdir -p "$parent"
evidence=$(mktemp -d "$parent/run.XXXXXX")
printf 'Test evidence: %s\n' "$evidence"
printf '%s\n' "$devices" | tee "$evidence/simulators.txt"
source Scripts/vm-build-cleanup.sh
trap 'vm_build_cleanup "$?" "$PWD/.build-vm-core" "$PWD/.build-vm-mac" "$PWD/.build-vm-ios"' EXIT
Scripts/unlock-signing.sh
python3 Scripts/test-hardening.py > "$evidence/hardening-tests.log" 2>&1
python3 Scripts/test-app-groups.py > "$evidence/app-group-tests.log" 2>&1
Scripts/fetch-bitwarden-sdk.sh --verify
swift test --package-path Packages/VaultCore --scratch-path "$PWD/.build-vm-core" > "$evidence/core-tests.log" 2>&1
xcodegen generate
Scripts/build-chrome-focus-fixture.sh > "$evidence/chrome-focus-fixture-build.log" 2>&1
xcodebuild -project Vault.xcodeproj -scheme VaultMac -destination 'platform=macOS,arch=arm64' \
    -derivedDataPath .build-vm-mac -parallel-testing-enabled NO test > "$evidence/mac-tests.log" 2>&1
Scripts/test-ssh-agent.sh > "$evidence/rust-tests.log" 2>&1
python3 Scripts/test-ssh-forwarding.py "$evidence/forwarded-openssh" > "$evidence/forwarded-openssh.log" 2>&1
for pair in "iphone:$phone" "ipad:$ipad"; do
    label=${pair%%:*}; device=${pair#*:}
    action=test
    [[ "$label" != ipad ]] || action=test-without-building
    xcodebuild -project Vault.xcodeproj -scheme Vault -destination "platform=iOS Simulator,id=$device" \
        -derivedDataPath .build-vm-ios -parallel-testing-enabled NO \
        -skip-testing:VaultTests/VaultTests/testAppleCodeIndexRoundTripOnEmptySimulator \
        "$action" > "$evidence/$label-tests.log" 2>&1
done
node --test Tests/Chrome/*.test.mjs Tests/Safari/*.test.mjs > "$evidence/extensions-tests.log" 2>&1
printf 'Tests passed for %s\n' "$(git rev-parse HEAD)"
