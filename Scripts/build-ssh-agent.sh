#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
source "$root/Scripts/vm-build-cleanup.sh"
trap 'vm_build_cleanup "$?" "$root/Native/SSHAgent/target/release/build" "$root/Native/SSHAgent/target/release/incremental"' EXIT
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$PATH"
# Only the final bridge needs Vault's minimum. Host proc macros use their native target.
mac_target=${MACOSX_DEPLOYMENT_TARGET:-27.0}
unset MACOSX_DEPLOYMENT_TARGET
cargo rustc --locked --release --lib --manifest-path "$root/Native/SSHAgent/Cargo.toml" -- \
    -C link-arg=-Wl,-install_name,@rpath/libvault_ssh_bridge.dylib -C link-arg=-mmacosx-version-min="$mac_target"
