#!/bin/bash
# Export locally. Only an explicit --notarize sends a Mac ZIP to Apple.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
    echo 'Usage: Scripts/build-release.sh [--internal-dev] mac|ios
       Scripts/build-release.sh mac --notarize [--notary-profile NAME |
           --asc-key-path FILE --asc-key-id ID --asc-issuer UUID]
       Scripts/build-release.sh chrome
API key defaults: ASC_KEY_PATH, ASC_KEY_ID, ASC_ISSUER.' >&2
    exit 2
}

if [[ $# == 1 && $1 == chrome ]]; then
    node --test Tests/Chrome/*.test.mjs
    exec python3 Scripts/package-chrome.py
fi

mode=public
platform=
notarize=no
profile=
key_path=${ASC_KEY_PATH:-}
key_id=${ASC_KEY_ID:-}
issuer=${ASC_ISSUER:-}
options=" "
while (( $# )); do
    [[ "$options" != *" $1 "* ]] || usage
    options+="$1 "
    case "$1" in
        mac|ios) [[ -z "$platform" ]] || usage; platform=$1 ;;
        --internal-dev) mode=internal-dev ;;
        --notarize) notarize=yes ;;
        --notary-profile|--asc-key-path|--asc-key-id|--asc-issuer)
            [[ -n ${2:-} && $2 != -* ]] || usage
            case "$1" in
                --notary-profile) profile=$2 ;;
                --asc-key-path) key_path=$2 ;;
                --asc-key-id) key_id=$2 ;;
                --asc-issuer) issuer=$2 ;;
            esac
            shift ;;
        *) usage ;;
    esac
    shift
done
[[ -n "$platform" ]] || usage
checker=(python3 Scripts/check-release.py)
if [[ "$mode" == internal-dev ]]; then
    checker+=(--internal-dev)
fi
if [[ "$notarize" == yes ]]; then
    [[ "$platform" == mac && "$mode" == public ]] || usage
    if [[ -n "$profile" ]]; then
        [[ "$options" != *" --asc-"* ]] || usage
        auth=(--keychain-profile "$profile")
    else
        [[ -f "$key_path" && -r "$key_path" && "$key_id" =~ ^[A-Z0-9]{10}$ &&
           "$issuer" =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]] || usage
        auth=(--key "$key_path" --key-id "$key_id" --issuer "$issuer")
    fi
elif [[ -n "$profile" || "$options" == *" --asc-"* ]]; then
    usage
fi
if [[ "$platform" == mac ]]; then
    if [[ "$mode" == public ]]; then
        Scripts/fetch-bitwarden-sdk.sh --verify
        # The verifier reads options.deploymentTarget.macOS from project.yml.
        bash Scripts/build-bitwarden-sdk.sh --verify-macos-archive \
            Vendor/BitwardenSdk/BitwardenFFI.xcframework/macos-arm64/libbitwarden_uniffi.a
    else
        echo 'Internal-dev only. Skipping the public macOS SDK deployment target check.'
    fi
fi
commit=$(git rev-parse HEAD)
design_commit=$(git -C ../design-kit rev-parse HEAD)
if [[ -n "$(git status --porcelain)" || -n "$(git -C ../design-kit status --porcelain)" ]]; then
    echo 'Commit Vault and DesignKit changes before packaging a tested build.' >&2; exit 1
fi

source Scripts/vm-build-cleanup.sh
# Each run has fresh evidence. Never leave an earlier archive next to a failed check.
parent="$PWD/.build-delivery/$commit/$mode/$platform"
mkdir -p "$parent"
out=$(mktemp -d "$parent/run.XXXXXX")
work=$(mktemp -d "$out/.package.XXXXXX")
cleanup() {
    local result=$?
    rm -rf "$work"
    vm_build_cleanup "$result" "$PWD/.build-vm-mac" "$PWD/.build-vm-ios" "$PWD/.build-vm-device"
}
trap cleanup EXIT
echo "Packaging $mode for $platform. Evidence: $out"
Scripts/unlock-signing.sh
VAULT_EVIDENCE="$out/tests" Scripts/test-vm.sh
Scripts/fetch-bitwarden-sdk.sh --verify
xcodegen generate
if [[ "$platform" == mac ]]; then
    scheme=VaultMac; destination='platform=macOS,arch=arm64'; product=Release; derived=.build-vm-mac
    method=developer-id
else
    scheme=Vault; destination='generic/platform=iOS'; product=Release-iphoneos; derived=.build-vm-device
    method='app-store-connect'
fi
build=(xcodebuild -project Vault.xcodeproj -scheme "$scheme" -configuration Release
       -destination "$destination" -derivedDataPath "$derived")
if [[ "$mode" == internal-dev ]]; then
    echo 'Internal-dev only. NOT approved for public distribution.'
    "${build[@]}" CODE_SIGN_INJECT_BASE_ENTITLEMENTS=NO build > "$out/build.log" 2>&1
    package=Vault-internal-dev.zip
    ditto -c -k --keepParent "$derived/Build/Products/$product/Vault.app" "$work/$package"
else
    # Xcode can sign the archive for development. Distribution signing happens
    # at export, using installed identities and profiles only.
    archive="$work/Vault.xcarchive"
    "${build[@]}" -archivePath "$archive" archive > "$out/build.log" 2>&1
    plutil -create xml1 "$out/ExportOptions.plist"
    plutil -insert method -string "$method" "$out/ExportOptions.plist"
    plutil -insert destination -string export "$out/ExportOptions.plist"
    plutil -insert teamID -string 9SVJ4SYB9B "$out/ExportOptions.plist"
    xcodebuild -exportArchive -archivePath "$archive" -exportPath "$work/export" \
        -exportOptionsPlist "$out/ExportOptions.plist" >> "$out/build.log" 2>&1
    if [[ "$platform" == mac ]]; then
        package=Vault.zip
        ditto -c -k --keepParent "$work/export/Vault.app" "$work/$package"
    else
        package=Vault.ipa
        mv "$work/export/Vault.ipa" "$work/$package"
    fi
fi

# Always check the extracted ZIP or IPA, including all re-signed nested code.
check_package() {
    local unpacked="$work/$1" app
    ditto -x -k "$work/$package" "$unpacked"
    app="$unpacked/Vault.app"
    if [[ "$package" == Vault.ipa ]]; then
        app="$unpacked/Payload/Vault.app"
    fi
    "${checker[@]}" "$platform" "$app" 2>&1 | tee "$out/${2}signing.log"
    python3 Scripts/check-app-groups.py "$app" | tee "$out/${2}app-groups.log"
}

if [[ "$notarize" == yes ]]; then
    check_package submitted pre-
    submit_status=0
    xcrun notarytool submit "$work/Vault.zip" "${auth[@]}" --wait --output-format json \
        > "$out/submission.json" || submit_status=$?
    # A rejected submission may still have an ID and a diagnostic log.
    if [[ ! -s "$out/submission.json" ]]; then
        echo "Apple returned no submission data." >&2; exit 1
    fi
    submission=$(python3 -c 'import json, sys, uuid; print(uuid.UUID(json.load(sys.stdin)["id"]))' < "$out/submission.json")
    xcrun notarytool log "$submission" "${auth[@]}" > "$out/notarization.json"
    python3 -c 'import json, sys
if json.load(sys.stdin).get("status") != "Accepted":
    sys.exit("Apple rejected the submission. See notarization.json.")' < "$out/submission.json"
    if (( submit_status )); then exit "$submit_status"; fi
    app="$work/export/Vault.app"
    {
        xcrun stapler staple "$app"
        xcrun stapler validate "$app"
        spctl -a -vvv -t exec "$app"
    } > "$out/gatekeeper.log" 2>&1
    rm "$work/Vault.zip"
    ditto -c -k --keepParent "$app" "$work/Vault.zip"
fi
check_package unpacked ""
if [[ "$notarize" == yes ]]; then
    xcrun stapler validate "$work/unpacked/Vault.app" >> "$out/gatekeeper.log" 2>&1
fi
Scripts/fetch-bitwarden-sdk.sh --verify
if [[ "$(git rev-parse HEAD)" != "$commit" || "$(git -C ../design-kit rev-parse HEAD)" != "$design_commit" ||
      -n "$(git status --porcelain)" || -n "$(git -C ../design-kit status --porcelain)" ]]; then
    echo 'Source changed during validation. Commit it and rerun packaging.' >&2; exit 1
fi
(cd "$work" && shasum -a 256 "$package" > SHA256SUMS)
{
    printf 'Vault commit: %s\nDesignKit commit: %s\nPlatform: %s\nArtifact: %s\n' "$commit" "$design_commit" "$platform" "$package"
    cat "$out/signing.log" "$out/app-groups.log"
    if [[ "$notarize" == yes ]]; then
        printf 'Notarization accepted, stapled and verified. Submission: %s\n' "$submission"
    fi
    xcodebuild -version
    printf '\nTests: Mac, iPhone simulator, iPad simulator, Chrome and Safari fixtures passed.\n'
    printf 'Excluded: simulator Apple credential-store XPC round trip (known hang).\n'
    printf 'Physical-device acceptance and visual capture review remain separate.\n'
} > "$out/BUILD.txt"
cp "$work/SHA256SUMS" "$out/$package.sha256"
mv "$work/SHA256SUMS" "$work/$package" "$out/"
echo "$mode build ready for review: $out (not installed or transferred)"
