# Official Bitwarden SDK, with a native Mac binary

Swift bindings originate from `bitwarden/sdk-swift` commit
`3c96769f1cbd72485f87264d17c8787dd1cf762f`.
The upstream release contains iOS device/simulator libraries only. Those libraries
are retained unchanged. The additional macOS arm64 static library is compiled from
the matching `bitwarden/sdk-internal` commit
`7d5b1010297d6f2352b55c3d2ff27352e37433cd` with its pinned Rust toolchain and lockfile.
The local `Scripts/sdk-patches/web-client-data.patch` adds a `WebDefault` enum
variant. It asks the existing SDK passkey client to produce standard web client
data and its hash. No hashing, encryption or signing code is changed. Generated
Swift enum additions are guarded with `#if os(macOS)` so the original iOS ABI stays
unchanged. `Scripts/install-web-bindings.py` rejects other generated binding drift.

No commercial, dangerous-crypto-debug, or debug-capabilities features are enabled.
The official generated FFI headers are reused. No custom cryptography is added.

`Package.swift` is a local packaging change: it declares macOS support and points
to this combined XCFramework. Intel Macs are not included.

Rebuild from the project root with `bash Scripts/build-bitwarden-sdk.sh`.
This needs Xcode, Git, Rust/rustup, network access and several GB of disk space.
The script verifies the official release ZIP's SHA-256 before combining binaries.
Build sources and staging output are kept in `.sdk-build` (or `VAULT_SDK_BUILD_DIR`).
Vault requires macOS 27.0 or later. The build sets that minimum for target Rust,
C and C++ objects and checks every member of the macOS static archive.
Host build scripts and procedural macros keep their normal deployment target.
To check an archive without rebuilding, run
`bash Scripts/build-bitwarden-sdk.sh --verify-macos-archive <path-to-libbitwarden_uniffi.a>`.

The pinned archive meets the macOS 27.0 minimum in `project.yml`. Public
packaging checks both the pin and every object's deployment target.

Vault uses the GPL-3.0 license option. Included upstream license texts retain the
alternative SDK license terms; those terms are not relied on for Vaultwarden use.
Preserve upstream notices and satisfy GPL source/distribution obligations if
distributing builds. See the project README for the pinned release checksum.
