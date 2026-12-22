# Source after setting root and work. Keep the more specific paths last:
# rustc uses the last matching prefix.
sdk_build_paths=("$HOME" "$root" "$work" "${CARGO_HOME:-$HOME/.cargo}" "${RUSTUP_HOME:-$HOME/.rustup}")

configure_sdk_build_paths() {
    local replacements=('~' /vault /build /cargo /rustup)
    local i mapping rustflags="" cflags="-mmacosx-version-min=$1"
    for i in "${!sdk_build_paths[@]}"; do
        mapping="${sdk_build_paths[i]}=${replacements[i]}"
        rustflags="${rustflags:+$rustflags }--remap-path-prefix=$mapping"
        cflags+=" -ffile-prefix-map=$mapping"
    done

    # Global overrides suppress both target flags and sdk-internal's aes_armv8 cfg.
    unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
    export CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS="$rustflags"
    export CFLAGS_aarch64_apple_darwin="$cflags"
    export CXXFLAGS_aarch64_apple_darwin="$cflags"
}

verify_no_build_paths() {
    python3 - "$1" "${sdk_build_paths[@]}" <<'PYTHON'
import os
from pathlib import Path
import re
import sys

archive = Path(sys.argv[1])
prefixes = {b"/Users/", b"/home/", b"/Volumes/", b"/var/folders/", b"/private/var/folders/"}
for path in sys.argv[2:]:
    prefixes.update((os.fsencode(path), os.fsencode(Path(path).resolve())))

data = archive.read_bytes()
pattern = re.compile(b"|".join(map(re.escape, sorted(prefixes, key=len, reverse=True))))
count = 0
examples = {}
for match in pattern.finditer(data):
    count += 1
    if len(examples) < 20:
        # Rust strings need not be NUL-terminated. Limit each diagnostic, not the scan.
        suffix = re.match(rb"[ -~]{0,256}", data[match.end():match.end() + 256]).group()
        examples[match.group() + suffix] = None
if count:
    print(f"Found {count} absolute build paths in {archive.name}:", file=sys.stderr)
    for example in examples:
        print(os.fsdecode(example), file=sys.stderr)
    sys.exit(1)
print(f"Verified no absolute build paths in {archive.name}")
PYTHON
}
