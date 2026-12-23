# Vault corresponding source

Vault is free software under the GNU General Public License, version 3
(GPL-3.0-only). You may copy, modify and redistribute it under the terms
in LICENSE. Vault comes without warranty, including any implied warranty
of merchantability or fitness for a particular purpose.

## How to get the source

For each download we offer the complete corresponding source at no
additional charge under GPLv3 section 6(d). Use the source download beside
the binary or the matching revision at https://github.com/hardimpactdev/vault.
Use the exact commit identified in the release record. For Apple builds
the record is BUILD.txt. Keep that record with the binary.

The source download must include Vault, the matching DesignKit source,
the dependencies and patches below, build scripts and the files needed
to generate, install and run the modified software. The locked Rust sources
must be available too, including the SDK's own locked dependencies. Private
signing credentials are excluded. If a repository requires access, provide
a complete source archive alongside the download with equivalent access.
A private repository link alone is insufficient. Keep the source available
for as long as you offer the binary. This is the network distribution
method. A physical distribution requires its own GPL section 6 arrangement.

## Revisions and modifications

- DesignKit at https://github.com/hardimpactdev/design-kit, commit
  `c2e3dcaa6cf89009e349b8576e4340761db3197a` for this build.
- https://github.com/bitwarden/sdk-swift at
  `3c96769f1cbd72485f87264d17c8787dd1cf762f` supplies Swift bindings.
- https://github.com/bitwarden/sdk-internal at
  `7d5b1010297d6f2352b55c3d2ff27352e37433cd` supplies the Rust SDK.
  Scripts/build-bitwarden-sdk.sh preserves the upstream iOS slices,
  applies Scripts/sdk-patches/web-client-data.patch for Mac, builds arm64
  and runs Scripts/install-web-bindings.py. Vendor/BitwardenSdk/Package.swift
  selects the combined library. See THIRD_PARTY_NOTICES.md for both ZIP pins.
- Vendor/BitwardenSshAgent includes the source from https://github.com/bitwarden/clients
  at `df9641824436b65207f393d35b8d07225129797b`. The changes in
  Scripts/sdk-patches/ssh-agent-integration.patch and ssh-agent-forwarding.patch
  are already applied, in that order.
- Native/SSHAgent/Cargo.lock pins the bridge dependencies. Its manifest
  selects Vendor/RustCryptoSshKey, ssh-key 0.6.7 with the upstream one-line
  change in Scripts/sdk-patches/ssh-rsa-upstream.patch already applied.
  See Vendor/RustCryptoSshKey/VAULT-PROVENANCE.md for the revision.

## Build from source

On a disposable Apple silicon Mac build machine, install Xcode 27.2 with
Metal and iOS 27.2 simulator runtimes, XcodeGen, Git, Python 3, Node.js,
Rust via rustup and the GitHub CLI. Put the matching source directories
side by side as vault and design-kit. Run the following in vault. Use
your own Apple signing team, identifiers, groups and provisioning profiles
for device installation. The public release checks enforce Vault's team.

```sh
Scripts/fetch-bitwarden-sdk.sh
python3 Scripts/build-safari-resources.py --check
Scripts/build-ssh-agent.sh
xcodegen generate
xcodebuild -project Vault.xcodeproj -scheme VaultMac -configuration Release \
  -derivedDataPath .build-mac -destination 'generic/platform=macOS' build
xcodebuild -project Vault.xcodeproj -scheme Vault -configuration Release \
  -derivedDataPath .build-ios -destination 'generic/platform=iOS' build
Scripts/build-release.sh chrome
```

The fetch script uses authenticated GitHub release access or verifies the
already supplied XCFramework. The manual workflow
`.github/workflows/publish-bitwarden-sdk.yml` publishes the combined ZIP and
its manifest from the pinned sdk-swift and sdk-internal revisions above.
The Apple CI job downloads the published ZIP and verifies its SHA-256 and
the unpacked files against the pins in the fetch script and
`Vendor/BitwardenSdk/SHA256SUMS`. After tests, it rebuilds the SDK only
when build inputs change or the comparison is unavailable.

To rebuild the combined SDK from source, run
`bash Scripts/build-bitwarden-sdk.sh` in place of the fetch command above.
To also compile the original iOS slices, run these commands from the
unmodified sdk-internal revision above, before applying the Mac patch.

```sh
rustup target add aarch64-apple-ios-sim aarch64-apple-ios x86_64-apple-ios
DEBUG_MODE=false bash crates/bitwarden-uniffi/swift/build.sh
```

The upstream output is crates/bitwarden-uniffi/swift/BitwardenFFI.xcframework.
For a custom build use that directory as the upstream input to the
combination step in Scripts/build-bitwarden-sdk.sh. Modified binaries
will need new checksums. See README.md for simulator tests, release
packaging and installation. Safari resources build with each Apple app.
