#!/usr/bin/env bash
# Downloads the Bitwarden SDK XCFramework that Git does not hold (its libraries are 240–475 MB).
# .github/workflows/publish-bitwarden-sdk.yml publishes the zip and SHA256SUMS
# from the pinned sdk-swift and sdk-internal revisions in Scripts/build-bitwarden-sdk.sh.
# For each new SDK release, update SHA256 below from the job summary and replace
# Vendor/BitwardenSdk/SHA256SUMS with the release manifest.
set -euo pipefail

TAG="bitwarden-sdk-7d5b101"
ASSET="BitwardenFFI.xcframework.zip"
SHA256="89f0f59e50581c6c9a080b68cb75d2f42686ecfcbf6e96a6a26b89e9939cdd53"

root="$(cd "$(dirname "$0")/.." && pwd)"
target="$root/Vendor/BitwardenSdk"

manifest() {
    python3 - "$@" <<'PYTHON'
import hashlib, os, sys
from pathlib import Path
base = Path(sys.argv[1])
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
if not entries:
    sys.exit("Empty BitwardenFFI.xcframework")
if len(sys.argv) == 2:
    sys.stdout.write(actual)
    sys.exit(0)
if actual != Path(sys.argv[2]).read_text():
    sys.exit("SDK manifest mismatch. Use --force to restore the pinned XCFramework.")
print(f"Verified BitwardenFFI.xcframework ({len(entries)} files).")
PYTHON
}

verify() {
    manifest "$1" "$target/SHA256SUMS"
}

case "${1:-}" in
    --manifest) manifest "${2:?Expected a directory containing BitwardenFFI.xcframework}"; exit ;;
    --verify) verify "$target"; exit ;;
    --force) ;;
    "") if [[ -e "$target/BitwardenFFI.xcframework" || -L "$target/BitwardenFFI.xcframework" ]]; then
            verify "$target"; exit
        fi ;;
    *) echo "Usage: $0 [--verify|--force|--manifest <dir>]" >&2; exit 2 ;;
esac

# Without a template, macOS mktemp ignores TMPDIR.
work="$(mktemp -d "${TMPDIR:-/tmp}/vault-sdk.XXXXXX")"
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
