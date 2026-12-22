#!/bin/bash
# Public fixture tests. Copy the vendor workspace so its archived upstream lock
# stays unchanged; the production bridge uses Native/SSHAgent/Cargo.lock.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
work="${VAULT_SSH_TEST_DIR:-$PWD/.build-ssh-tests}"
mkdir -p "$work"
harness="$(mktemp -d "$work/harness.XXXXXX")"
trap 'rm -rf "$harness"' EXIT
rsync -a Vendor/BitwardenSshAgent/ "$harness/vendor/"
python3 - "$harness/vendor/Cargo.toml" "$PWD/Vendor/RustCryptoSshKey" <<'PY'
import json,sys
from pathlib import Path
p=Path(sys.argv[1]);p.write_text(p.read_text()+'\n[patch.crates-io]\nssh-key = { path = '+json.dumps(sys.argv[2])+' }\n')
PY
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/Native/SSHAgent/target}"
set --
[[ ${VAULT_CARGO_OFFLINE:-0} != 1 ]] || set -- --offline
cargo test "$@" --manifest-path "$harness/vendor/Cargo.toml" -p ssh_agent --lib
cargo test "$@" --locked --manifest-path Native/SSHAgent/Cargo.toml
