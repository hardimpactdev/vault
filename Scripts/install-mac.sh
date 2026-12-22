#!/bin/bash
# Run on the Mac that installs the build, not in the build VM. Install an already built and tested VM artifact; never rebuild it here.
set -euo pipefail
if [[ "$(hostname -s)" == "${VAULT_BUILD_VM:-build-vm}" ]]; then
    echo "Install on your own Mac, not the build VM." >&2; exit 1
fi
if [[ $# != 1 ]]; then
    echo "Usage: Scripts/install-mac.sh /path/to/VM-build/Vault.app" >&2; exit 2
fi
app="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
[[ "$app" != /Applications/Vault.app && -d "$app/Contents" ]] || { echo "Choose the transferred Mac build." >&2; exit 1; }
[[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app/Contents/Info.plist")" == com.nckrtl.vault.mac ]]
codesign --verify --deep --strict "$app"
codesign --verify -R '=anchor apple generic and certificate leaf[subject.OU] = "9SVJ4SYB9B"' "$app"
python3 "$(dirname "$0")/check-app-groups.py" "$app"
if [[ -d /Applications/Vault.app ]]; then
    python3 "$(dirname "$0")/check-install-compatibility.py" "$app" /Applications/Vault.app
    installed_requirement=$(codesign -d -r- /Applications/Vault.app 2>&1 | sed -n 's/^designated => //p')
    new_requirement=$(codesign -d -r- "$app" 2>&1 | sed -n 's/^designated => //p')
    if [[ -z "$new_requirement" || "$installed_requirement" != "$new_requirement" ]]; then
        echo "Signing requirement changed. Keep the existing installation." >&2; exit 1
    fi
fi
staged=$(mktemp -d /Applications/.vault-install.XXXXXX)
trap 'rm -rf "$staged"' EXIT
ditto "$app" "$staged/Vault.app"
codesign --verify --deep --strict "$staged/Vault.app"
main_process='^/Applications/Vault[.]app/Contents/MacOS/Vault($| )'
pids=$(pgrep -f "$main_process" || true)
if [[ -n "$pids" ]]; then kill -TERM $pids; fi
for _ in $(seq 1 20); do pgrep -f "$main_process" >/dev/null || break; sleep 0.5; done
if pgrep -f "$main_process" >/dev/null; then
    echo "Vault is still running. Quit it, then retry." >&2; exit 1
fi
backup=""
if [[ -e /Applications/Vault.app ]]; then
    backup_dir=$(mktemp -d "/Applications/.vault-backup.$(date +%Y%m%d-%H%M%S).XXXXXX")
    backup="$backup_dir/Vault.app"
    mv /Applications/Vault.app "$backup"
    echo "Backup: $backup"
fi
if ! mv "$staged/Vault.app" /Applications/Vault.app; then
    [[ -z "$backup" ]] || mv "$backup" /Applications/Vault.app
    exit 1
fi
open /Applications/Vault.app
echo "Installed the transferred VM build. No rebuild or data migration was run by this script."
