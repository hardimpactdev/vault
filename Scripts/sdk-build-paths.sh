# Source after setting root and work. Keep the more specific paths last:
# rustc uses the last matching prefix.
sdk_build_paths=("$HOME" "$root" "$work" "${CARGO_HOME:-$HOME/.cargo}" "${RUSTUP_HOME:-$HOME/.rustup}")

# Call in the build subshell so any response files live exactly as long as Cargo.
configure_sdk_build_paths() {
    local replacements=('~' /vault /build /cargo /rustup)
    local i mapping rustflags=() cflags=() needs_response=false
    for i in "${!sdk_build_paths[@]}"; do
        mapping="${sdk_build_paths[i]}=${replacements[i]}"
        if [[ $mapping =~ [[:space:]] ]]; then needs_response=true; fi
        rustflags+=("--remap-path-prefix=$mapping")
        cflags+=("-ffile-prefix-map=$mapping")
    done

    # Cargo and cc split target flag variables on whitespace without unquoting.
    # Use a space-free response file name even when HOME, TMPDIR or work has spaces.
    # rustc takes one argument per line, whereas Clang expects shell escaping.
    if [[ $needs_response == true ]]; then
        sdk_flags_dir=$(mktemp -d /tmp/vault-sdk-flags.XXXXXX)
        trap 'rm -rf "$sdk_flags_dir"' EXIT
        printf '%s\n' "${rustflags[@]}" > "$sdk_flags_dir/rust"
        printf '%q\n' "${cflags[@]}" > "$sdk_flags_dir/clang"
        rustflags=("@$sdk_flags_dir/rust")
        cflags=("@$sdk_flags_dir/clang")
    fi

    # Global overrides suppress both target flags and sdk-internal's aes_armv8 cfg.
    unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
    export CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS="${rustflags[*]}"
    export CFLAGS_aarch64_apple_darwin="-mmacosx-version-min=$1 ${cflags[*]}"
    export CXXFLAGS_aarch64_apple_darwin="$CFLAGS_aarch64_apple_darwin"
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
