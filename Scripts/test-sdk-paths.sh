#!/bin/bash
# Exercise Cargo's target flag merging and the archive scanner without the SDK or network.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d "$HOME/.vault sdk paths.XXXXXX")"
trap 'rm -rf "$work"' EXIT
export CARGO_HOME="${CARGO_HOME:-$work/cargo home}"
source "$root/Scripts/sdk-build-paths.sh"
cd "$work"
mkdir .cargo src
cat > Cargo.toml <<'TOML'
[package]
name = "sdk-paths"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["staticlib"]
TOML
cat > .cargo/config.toml <<'TOML'
[target.'cfg(target_arch="aarch64")']
rustflags = ["--cfg", "aes_armv8"]
TOML
# Cargo normally gives rustc a relative source path. Force an absolute file!().
cat > src/lib.rs <<'RUST'
#![allow(unexpected_cfgs)]
#[cfg(not(aes_armv8))]
compile_error!("Cargo lost sdk-internal's aes_armv8 flag");
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/path.rs"));
RUST
echo '#[no_mangle] pub static SOURCE: &str = file!();' > src/path.rs
echo 'const char *source = __FILE__;' > path.c

export RUSTFLAGS=--cfg=bogus
for mode in remapped plain; do
    (
        if [[ $mode == remapped ]]; then
            configure_sdk_build_paths 27.0
        else
            unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS
            CFLAGS_aarch64_apple_darwin="-mmacosx-version-min=27.0"
            CXXFLAGS_aarch64_apple_darwin="$CFLAGS_aarch64_apple_darwin"
            # The same prefix in a runtime string must survive DWARF remapping
            # and still be rejected by the raw archive scanner.
            echo '#[no_mangle] pub static LEAK: &str = "/Users/runner/work/rust/rust/fixture";' >> src/lib.rs
        fi
        cargo build -v --offline --target aarch64-apple-darwin --target-dir "$mode"
        archive="$mode/aarch64-apple-darwin/debug/libsdk_paths.a"
        python3 "$root/Scripts/remap-sdk-dwarf.py" "$archive" "$mode"
        # Match the cc crate's whitespace splitting without shell glob expansion.
        read -r -a cflags <<< "$CFLAGS_aarch64_apple_darwin"
        read -r -a cxxflags <<< "$CXXFLAGS_aarch64_apple_darwin"
        xcrun clang -arch arm64 "${cflags[@]}" -c "$work/path.c" -o "$mode/path.o"
        xcrun clang++ -arch arm64 "${cxxflags[@]}" -x c++ -c "$work/path.c" -o "$mode/path-cxx.o"
        for file in "$archive" "$mode/path.o" "$mode/path-cxx.o"; do
            if [[ $mode == remapped ]]; then
                verify_no_build_paths "$file"
            elif verify_no_build_paths "$file" > scan.log 2>&1 || ! grep -Fq "$work/" scan.log; then
                cat scan.log >&2
                echo "Expected the scanner to find the original path in $file" >&2
                exit 1
            else
                if [[ $file == "$archive" ]]; then
                    grep -Fq '/Users/runner/work/rust/rust/fixture' scan.log
                fi
                echo "Rejected $file as expected"
            fi
        done
    )
done
