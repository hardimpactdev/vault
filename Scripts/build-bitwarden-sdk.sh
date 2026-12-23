#!/bin/bash
# Rebuild the official SDK package with an additional Apple Silicon macOS slice.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
source "$root/Scripts/vm-build-cleanup.sh"
work="${VAULT_SDK_BUILD_DIR:-$root/.sdk-build}"
source "$root/Scripts/sdk-build-paths.sh"
if [[ ${1:-} == --verify-no-build-paths ]]; then
    verify_no_build_paths "$2"
    exit
fi
swift_pin=3c96769f1cbd72485f87264d17c8787dd1cf762f
rust_pin=7d5b1010297d6f2352b55c3d2ff27352e37433cd
upstream_sha256=fc89ab9f4734abebeb2cadf32f5277042ca6aab5268282f82c58166a7177cf90
# Read the macOS minimum (27.0) from the project for rebuilds and public packaging.
mac_target=$(xcodegen dump --spec "$root/project.yml" --type json |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["options"]["deploymentTarget"]["macOS"])')

# Check the full member list (including duplicate names). Reading the archive
# directly avoids silently overwriting objects with the same name on extraction.
verify_macos_archive() {
    python3 - "$1" "$mac_target" <<'PYTHON'
import collections
import re
import subprocess
import sys

archive, target = sys.argv[1:]
def version(value):
    if not re.fullmatch(r"\d+(?:\.\d+){0,2}", value):
        sys.exit(f"Invalid deployment target {value!r}")
    parts = [int(part) for part in value.split(".")]
    return tuple(parts + [0] * (3 - len(parts)))

names = subprocess.check_output(["xcrun", "ar", "-t", archive], text=True).splitlines()
members = collections.Counter(name for name in names if name not in ("__.SYMDEF", "__.SYMDEF SORTED"))
loads = subprocess.check_output(["xcrun", "otool", "-l", archive], text=True)
objects = re.split(r"^" + re.escape(archive) + r"\((.+)\):$", loads, flags=re.M)
if not members or collections.Counter(objects[1::2]) != members:
    sys.exit("Could not inspect every member of the macOS SDK archive")
bad = []
for name, commands in zip(objects[1::2], objects[2::2]):
    minimums = []
    for command in re.split(r"^Load command \d+$", commands, flags=re.M):
        if "cmd LC_BUILD_VERSION" in command:
            if not re.search(r"^\s*platform\s+(1|MACOS|macos)\s*$", command, re.M):
                sys.exit(f"{name}: expected a macOS object")
            minimums.extend(re.findall(r"^\s*minos\s+(\S+)", command, re.M))
        elif "cmd LC_VERSION_MIN_MACOSX" in command:
            minimums.extend(re.findall(r"^\s*version\s+(\S+)", command, re.M))
    if len(minimums) != 1:
        sys.exit(f"{name}: missing or ambiguous macOS deployment target")
    if version(minimums[0]) > version(target):
        bad.append(f"{name} requires macOS {minimums[0]}")
if bad:
    sys.exit(f"{len(bad)} SDK objects exceed macOS {target}:\n" + "\n".join(bad))
print(f"Verified {sum(members.values())} SDK objects for macOS {target}")
PYTHON
}

if [[ ${1:-} == --verify-macos-archive ]]; then
    verify_macos_archive "$2"
    exit
fi
mkdir -p "$work"
for repo in sdk-swift sdk-internal; do
    if [[ ! -d "$work/$repo/.git" ]]; then
        git clone "https://github.com/bitwarden/$repo.git" "$work/$repo"
    fi
done
git -C "$work/sdk-swift" checkout --detach "$swift_pin"
git -C "$work/sdk-internal" checkout --detach "$rust_pin"
curl --fail --location --output "$work/official.zip" \
    https://github.com/bitwarden/sdk-swift/releases/download/v4.0.0-8652-7d5b101/BitwardenFFI-4.0.0-7d5b101.xcframework.zip
echo "$upstream_sha256  $work/official.zip" | shasum -a 256 -c -
stage="$(mktemp -d "$work/stage.XXXXXX")"
trap 'task_status=$?; rm -rf "$stage"; vm_build_cleanup "$task_status" "$work/sdk-internal/target"' EXIT
ditto -x -k "$work/official.zip" "$stage"
(
    cd "$work/sdk-internal"
    patch="$root/Scripts/sdk-patches/web-client-data.patch"
    if git apply --check "$patch"; then git apply "$patch"; else git apply --reverse --check "$patch"; fi
    rustup target add aarch64-apple-darwin
    # Keep host build scripts and proc macros on the host default. Cargo only
    # supplies --target for target crates when invoked with an explicit target.
    unset MACOSX_DEPLOYMENT_TARGET
    cat > "$stage/target-rustc" <<'WRAPPER'
#!/bin/bash
case " $* " in
    *" --target aarch64-apple-darwin "*|*" --target=aarch64-apple-darwin "*)
        export MACOSX_DEPLOYMENT_TARGET="$VAULT_SDK_MAC_TARGET" ;;
esac
exec "$@"
WRAPPER
    chmod +x "$stage/target-rustc"
    configure_sdk_build_paths "$mac_target"
    # No commercial or dangerous debug features are enabled.
    VAULT_SDK_MAC_TARGET="$mac_target" RUSTC_WRAPPER="$stage/target-rustc" \
        cargo build --locked --release -p bitwarden-uniffi --target aarch64-apple-darwin
    archive=target/aarch64-apple-darwin/release/libbitwarden_uniffi.a
    python3 "$root/Scripts/remap-sdk-dwarf.py" "$archive" "$stage"
    verify_macos_archive "$archive"
    verify_no_build_paths "$archive"
    cargo run --locked -p uniffi-bindgen -- generate target/aarch64-apple-darwin/release/libbitwarden_uniffi.dylib \
      --language swift --no-format --out-dir "$stage/web-bindings"
)
upstream="$stage/BitwardenFFI.xcframework"
xcodebuild -create-xcframework \
    -library "$upstream/ios-arm64/libbitwarden_uniffi.a" -headers "$upstream/ios-arm64/Headers" \
    -library "$upstream/ios-arm64_x86_64-simulator/libbitwarden_uniffi.a" -headers "$upstream/ios-arm64_x86_64-simulator/Headers" \
    -library "$work/sdk-internal/target/aarch64-apple-darwin/release/libbitwarden_uniffi.a" -headers "$upstream/ios-arm64/Headers" \
    -output "$stage/combined/BitwardenFFI.xcframework"
destination="$root/Vendor/BitwardenSdk"
mkdir -p "$destination"
ditto "$work/sdk-swift/Sources" "$destination/Sources"
python3 "$root/Scripts/install-web-bindings.py" "$stage/web-bindings" "$destination/Sources/BitwardenSdk"
ditto "$stage/combined/BitwardenFFI.xcframework" "$destination/BitwardenFFI.xcframework"
for license in LICENSE LICENSE_GPL.txt LICENSE_SDK.txt; do
    cp "$work/sdk-internal/$license" "$destination/$license"
done
echo "SDK package rebuilt at $destination. Run xcodegen generate and both platform tests."
