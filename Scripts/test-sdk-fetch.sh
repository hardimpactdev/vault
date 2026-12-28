#!/bin/bash
# Exercise the release download and CI guards offline, with a disposable SDK and Git history.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
# Without a template, macOS mktemp ignores TMPDIR.
work="$(mktemp -d "${TMPDIR:-/tmp}/vault-sdk-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT

fail() {
    echo "$*" >&2
    exit 1
}

expect_failure() {
    local message=$1
    shift
    if "$@" > "$work/output" 2>&1; then
        fail "Unexpected success: $*"
    fi
    if ! grep -Fq "$message" "$work/output"; then
        cat "$work/output" >&2
        fail "Expected '$message' from $*"
    fi
}

framework=BitwardenFFI.xcframework
vendor=Vendor/BitwardenSdk
library="$framework/macos-arm64/libbitwarden_uniffi.a"
mkdir -p "$work/bin" "$work/source/$framework/macos-arm64" "$work/repo/Scripts" "$work/repo/$vendor"
echo fixture > "$work/source/$library"
echo plist > "$work/source/$framework/Info.plist"
export FIXTURE_ZIP="$work/$framework.zip"
export PATH="$work/bin:$PATH"
cat > "$work/bin/gh" <<'STUB'
#!/bin/bash
set -euo pipefail
[[ $# == 9 && $1 == release && $2 == download && $3 == bitwarden-sdk-* ]]
[[ $4 == --repo && $5 == hardimpactdev/vault ]]
[[ $6 == --pattern && $7 == BitwardenFFI.xcframework.zip && $8 == --dir ]]
cp "$FIXTURE_ZIP" "$9/$7"
STUB
chmod +x "$work/bin/gh"

cd "$work/repo"
fetch=Scripts/fetch-bitwarden-sdk.sh
cp "$root/Scripts/test-ci.sh" Scripts/
pin_fixture() {
    local checksum
    checksum=$(shasum -a 256 "$FIXTURE_ZIP" | awk '{print $1}')
    sed "s/^SHA256=.*/SHA256=\"$checksum\"/" "$root/$fetch" > "$fetch"
}

ditto -c -k --keepParent "$work/source/$framework" "$FIXTURE_ZIP"
pin_fixture
bash "$fetch" --manifest "$work/source" > "$vendor/SHA256SUMS"
expect_failure "Missing or linked BitwardenFFI.xcframework" bash Scripts/test-ci.sh
bash "$fetch" --force
cmp "$work/source/$library" "$vendor/$library"
bash "$fetch" --verify
rm "$FIXTURE_ZIP"
bash "$fetch"
expect_failure "Could not download" bash "$fetch" --force
bash "$fetch" --verify

# Reject the same altered archive first at the ZIP pin, then at the file manifest.
echo tampered > "$work/source/$library"
ditto -c -k --keepParent "$work/source/$framework" "$FIXTURE_ZIP"
expect_failure "Checksum mismatch" bash "$fetch" --force
bash "$fetch" --verify
pin_fixture
expect_failure "SDK manifest mismatch" bash "$fetch" --force
bash "$fetch" --verify
echo altered > "$vendor/$library"
expect_failure "SDK manifest mismatch" bash "$fetch" --verify
expect_failure "SDK manifest mismatch" bash Scripts/test-ci.sh
[[ ! -e Vault.xcodeproj && ! -e .build-ci ]] || fail "CI started before SDK verification"
echo "SDK download, checksum, manifest and CI guard checks passed."

# Compare adjacent commits so each path must trigger the detector on its own.
mkdir "$work/history"
cd "$work/history"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git init -q
git config user.name "SDK Fixture"
git config user.email "fixture@example.invalid"
git commit -q --allow-empty -m "Initial commit"

expect_change() {
    local expected=$1 base=$2 head=$3 actual
    actual=$(bash "$root/Scripts/sdk-inputs-changed.sh" "$base" "$head")
    [[ $actual == "$expected" ]] || fail "Expected $expected for $base..$head, got $actual"
}

commit_change() {
    local path=$1 expected=$2 base
    base=$(git rev-parse HEAD)
    mkdir -p "$(dirname "$path")"
    echo change >> "$path"
    git add -- "$path"
    git commit -qm "Change $path"
    expect_change "$expected" "$base" "$(git rev-parse HEAD)"
    echo "$path: $expected"
}

for input in \
    Scripts/build-bitwarden-sdk.sh \
    Scripts/vm-build-cleanup.sh \
    Scripts/sdk-build-paths.sh \
    Scripts/remap-sdk-dwarf.py \
    Scripts/install-web-bindings.py \
    Scripts/sdk-patches/web-client-data.patch \
    Vendor/BitwardenSdk/SHA256SUMS \
    Vendor/BitwardenSdk/Sources/BitwardenSdk/Binding.swift \
    project.yml \
    Scripts/sdk-inputs-changed.sh \
    .github/workflows/ci.yml
do
    commit_change "$input" true
done
commit_change Mac/Example.swift false
commit_change Tests/ExampleTests.swift false
expect_change true "" HEAD
expect_change true 0000000000000000000000000000000000000000 HEAD
expect_change true unknown-base HEAD
expect_change true HEAD HEAD^
echo "SDK input detection checks passed."
