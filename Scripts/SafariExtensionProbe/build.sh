#!/bin/zsh
set -eu
repo_dir="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$repo_dir/.build-probes"
source "$repo_dir/Scripts/vm-build-cleanup.sh"
trap 'vm_build_cleanup "$?"' EXIT
probe_dir="$(mktemp -d "$repo_dir/.build-probes/extension.XXXXXX")"
python3 "$repo_dir/Scripts/build-safari-resources.py"
mkdir -p "$probe_dir/Probe.app/Extension"
cp "$repo_dir/SafariExtension/Resources/"* "$probe_dir/Probe.app/Extension/"
python3 - "$probe_dir/Probe.app" "${1:-normal}" <<'PY'
import plistlib, sys
from pathlib import Path
app=Path(sys.argv[1])
with (app/'Info.plist').open('wb') as f:
    plistlib.dump({'CFBundleIdentifier':'com.nckrtl.vault-extension-probe',
        'CFBundleExecutable':'Probe','CFBundleName':'Extension Probe',
        'CFBundlePackageType':'APPL','CFBundleVersion':'1','CFBundleShortVersionString':'1.0',
        'LSRequiresIPhoneOS':True,'UILaunchScreen':{},'UIApplicationSceneManifest':{
            'UIApplicationSupportsMultipleScenes':False,'UISceneConfigurations':{}},
        'ProbePasswords':sys.argv[2] in ['passwords','passwords-navigation','passwords-update'],
        'ProbeNavigation':sys.argv[2]=='passwords-navigation',
        'ProbeUpdate':sys.argv[2]=='passwords-update',
        'ProbeSuggestions':sys.argv[2] in ['suggestions','suggestions-no-page-resize']},f)
if sys.argv[2]=='suggestions-no-page-resize':
    p=app/'Extension/picker.js'
    s=p.read_text().replace('parent.postMessage({action: "vault-picker-size", height}, "*");',
                          '// TEST ONLY: drop the page-message resize route')
    p.write_text(s)
if sys.argv[2]=='disconnect-twice':
    p=app/'Extension/background.js';s=p.read_text()
    s=s.replace('const sessions = new Map();','const sessions = new Map(); let testConnections = 0;')
    s=s.replace('api.runtime.onConnect.addListener(port => {', '''api.runtime.onConnect.addListener(port => {
      api.runtime.sendNativeMessage('probe', {action:'test-connect',count:++testConnections});
      if (testConnections <= 2) setTimeout(()=>port.disconnect(), 300);''')
    s=s.replace('port.onDisconnect.addListener(() => close(token));',
                'port.onDisconnect.addListener(() => {}); // TEST ONLY: simulate background loss without dismiss')
    p.write_text(s)
PY
xcrun --sdk iphonesimulator swiftc -sdk "$(xcrun --sdk iphonesimulator --show-sdk-path)" \
    -target arm64-apple-ios26.2-simulator "$repo_dir/Scripts/SafariExtensionProbe/main.swift" \
    -o "$probe_dir/Probe.app/Probe"
printf '%s\n' "$probe_dir/Probe.app"
