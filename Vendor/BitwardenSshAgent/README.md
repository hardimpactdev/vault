# Official Bitwarden SSH agent

Source: https://github.com/bitwarden/clients/tree/df9641824436b65207f393d35b8d07225129797b/apps/desktop/desktop_native

Pinned commit: `df9641824436b65207f393d35b8d07225129797b`.
Copied `ssh_agent/`, `secure_memory/`, native `Cargo.toml` and `Cargo.lock`.
The upstream GPL v3 license and repository license notice are included.
These paths are outside `bitwarden_license/`; the repository's default GPL v3
applies. Private use and modification are permitted. Distribution requires
GPL notices and corresponding source under the GPL's terms; the license gives
no general rights to Bitwarden trademarks. SDK licensing remains separate.

## Local integration changes

`../../Scripts/sdk-patches/ssh-agent-integration.patch` records the complete
changes against that snapshot: restrict the Cargo workspace to these two crates,
allow an explicit App Group socket path, reject unsafe/active existing socket
paths, expose key clearing while keeping the unlock listener running, and pass
the requesting connection (process name and peer pid) to list approvals.
Signature generation and encrypted memory code remain upstream code.
`../../Scripts/sdk-patches/ssh-agent-forwarding.patch` applies after that patch:
strict session-bind boolean and signature consumption, Ed25519 algorithm checks,
ECDSA verification through ssh-key's existing signature::Verifier, and permanent
sign/list denial on a connection after a failed/malformed bind. Forwarding remains
latched across valid rebinds. No final-destination constraint is claimed: this
snapshot does not compare the signed authentication payload's session ID against
the binding. The host fingerprint is not authorization for a final destination.

`../../Native/SSHAgent` adds a C ABI and bounded, expiring approval queue.
`../../Mac/MacSSHAgent.swift` connects it to Vault's SDK-decrypted in-memory keys,
Touch ID and lock lifecycle. Local requesting apps are approved once until lock, only for currently eligible
keys. Recognized forwarded signatures always get separate native request approval. Forwarded
unlock/sign requests never read or populate the per-app approval cache. Prompts
name the local forwarding app and first hop only; the remote command/destination
are unavailable. Classification requires cooperating session-bind metadata; a client
omitting it remains indistinguishable from local. Public two-hop OpenSSH/Git tests exercise the production C bridge.
Scripts/test-ssh-agent.sh tests a copy of this workspace (leaving its archived
upstream lock unchanged) with the same RustCrypto override. Production builds and
bridge tests use the locked Native/SSHAgent/Cargo.lock. The copied vendor test
harness permits normal Cargo fetch/resolve; VAULT_CARGO_OFFLINE=1 is an explicit
opt-in for a fully cached VM.

The `ssh-key` dependency also has one exact RustCrypto upstream correction.
See `../RustCryptoSshKey/VAULT-PROVENANCE.md`.

## Rebuild

Run `Scripts/build-ssh-agent.sh` from the project. Cargo uses the bridge's checked-in
lockfile and produces a dylib with install name `@rpath/libvault_ssh_bridge.dylib`.
XcodeGen embeds and signs that dylib with VaultMac. A dylib keeps this Rust runtime
separate from the official SDK's Rust runtime. `xcodegen generate` recreates the
project. No decrypted vault data is used during the build.

## Test fixture provenance

Ed25519 and ECDSA bridge fixtures come from public Bitwarden SDK import fixtures.
The RSA fixture comes from this snapshot's `ssh_agent/tests/common.rs`
(`TEST_RSA_PEM`). These are public test keys, never user keys.
