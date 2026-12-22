#!/usr/bin/env bash
# Downloads the Bitwarden SDK XCFramework that Git does not hold (its libraries are 240–475 MB).
# The zip is a release asset on hardimpactdev/vault; the SHA-256 below pins the exact build described in
# Vendor/BitwardenSdk/README.md.
# NOTE: this asset is not yet published in this repository. Until it is, build the SDK yourself with
#   bash Scripts/build-bitwarden-sdk.sh
# To publish a rebuilt SDK, build it with path remapping (for example
#   RUSTFLAGS="--remap-path-prefix=$HOME=~ --remap-path-prefix=$PWD=." ) so no local build paths
# are embedded, zip it with
#   ditto -c -k --keepParent Vendor/BitwardenSdk/BitwardenFFI.xcframework BitwardenFFI.xcframework.zip
# upload it to a new release, and update TAG, SHA256 and Vendor/BitwardenSdk/SHA256SUMS from the pinned zip.
set -euo pipefail

TAG="bitwarden-sdk-7d5b101"
ASSET="BitwardenFFI.xcframework.zip"
SHA256="3b07bf303979ee7d1f060e14db73c5287773bc805c08909ad5d60f316a8d19fb"

root="$(cd "$(dirname "$0")/.." && pwd)"
target="$root/Vendor/BitwardenSdk"

verify() {
    python3 - "$1" "$target/SHA256SUMS" <<'PYTHON'
import hashlib, os, sys
from pathlib import Path
base, manifest = map(Path, sys.argv[1:])
framework = base / "BitwardenFFI.xcframework"
if framework.is_symlink() or not framework.is_dir():
    sys.exit("Missing or linked BitwardenFFI.xcframework")
def failure(error):
    raise error
entries = []
for root, dirs, files in os.walk(framework, onerror=failure):
    for name in dirs + files:
        path = Path(root) / name
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            sys.exit(f"Unexpected SDK entry: {path}")
    for name in files:
        path = Path(root) / name
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        entries.append((str(path.relative_to(base)), digest.hexdigest()))
actual = "".join(f"{digest}  {path}\n" for path, digest in sorted(entries))
if not entries or actual != manifest.read_text():
    sys.exit("SDK manifest mismatch. Use --force to restore the pinned XCFramework.")
print(f"Verified BitwardenFFI.xcframework ({len(entries)} files).")
PYTHON
}

case "${1:-}" in
    --verify) verify "$target"; exit ;;
    --force) ;;
    "") if [[ -e "$target/BitwardenFFI.xcframework" || -L "$target/BitwardenFFI.xcframework" ]]; then
            verify "$target"; exit
        fi ;;
    *) echo "Usage: $0 [--verify|--force]" >&2; exit 2 ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

gh release download "$TAG" --repo hardimpactdev/vault --pattern "$ASSET" --dir "$work" || {
    echo "Could not download $ASSET ($TAG). Build the SDK with: bash Scripts/build-bitwarden-sdk.sh" >&2
    exit 1
}
echo "$SHA256  $work/$ASSET" | shasum -a 256 --check --status || {
    echo "Checksum mismatch for $ASSET; not installing it." >&2
    exit 1
}

ditto -x -k "$work/$ASSET" "$work/sdk"
verify "$work/sdk"
rm -rf "$target/BitwardenFFI.xcframework"
mv "$work/sdk/BitwardenFFI.xcframework" "$target/"
verify "$target"
echo "Installed BitwardenFFI.xcframework ($TAG)."
