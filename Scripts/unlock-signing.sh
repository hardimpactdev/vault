#!/bin/bash
# Called by VM builds only. Do not log, echo, or trace the signing password.
set -euo pipefail
set +x
keychain="$HOME/Library/Keychains/signing.keychain-db"
if [[ "$(hostname -s)" == "${VAULT_BUILD_VM:-build-vm}" && -f "$keychain" ]]; then
    xcrun swift "$(dirname "$0")/unlock-signing.swift" "$keychain" < "$HOME/.config/signing/keychain-password"
fi
