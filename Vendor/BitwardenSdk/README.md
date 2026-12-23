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

The manual workflow `.github/workflows/publish-bitwarden-sdk.yml` publishes
`BitwardenFFI.xcframework.zip` and `SHA256SUMS` from the pinned sdk-swift and
sdk-internal revisions above. For each new SDK release, maintainers set
`SHA256` in `Scripts/fetch-bitwarden-sdk.sh` to the ZIP digest in the job
summary and replace `Vendor/BitwardenSdk/SHA256SUMS` with the release manifest.

Run `bash Scripts/fetch-bitwarden-sdk.sh` to install the published XCFramework
or verify an existing copy. The Apple CI job always downloads the release from
`hardimpactdev/vault`, checks the ZIP digest and verifies every file against
the tracked manifest. A failed download or check stops the job. After tests,
CI rebuilds from source and checks the tracked bindings only when
`Scripts/sdk-inputs-changed.sh` detects a build input change or cannot
confirm that the inputs are unchanged.

Rebuild from the project root with `bash Scripts/build-bitwarden-sdk.sh`.
This needs Xcode, XcodeGen, Git, Python 3, Rust/rustup, network access and
several GB of disk space.
The script verifies the official release ZIP's SHA-256 before combining binaries.
Build sources and staging output are kept in `.sdk-build` (or `VAULT_SDK_BUILD_DIR`).
Vault requires macOS 27.0 or later. The build sets that minimum for target Rust,
C and C++ objects and checks every member of the macOS static archive.
Host build scripts and procedural macros keep their normal deployment target.
To check an archive without rebuilding, run
`bash Scripts/build-bitwarden-sdk.sh --verify-macos-archive <path-to-libbitwarden_uniffi.a>`.
The build also remaps source paths and rejects absolute build paths in the
Mac library. Rust ships precompiled `compiler_builtins` objects, so the compiler
flags cannot change their debug paths. `Scripts/remap-sdk-dwarf.py` remaps the
Rust build prefix in their DWARF sections only when the objects match the
toolchain copies byte for byte. The full archive is then scanned.
Run `bash Scripts/build-bitwarden-sdk.sh --verify-no-build-paths <archive>`
to repeat that check. The upstream iOS slices are verified by the ZIP digest.

The pinned archive meets the macOS 27.0 minimum in `project.yml`. Public
packaging checks both the pin and every object's deployment target.

Vault uses the GPL-3.0 license option. Included upstream license texts retain the
alternative SDK license terms; those terms are not relied on for Vaultwarden use.
Preserve upstream notices and satisfy GPL source/distribution obligations if
distributing builds. See the project README for the pinned release checksum.
