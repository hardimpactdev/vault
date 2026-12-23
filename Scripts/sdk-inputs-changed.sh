#!/bin/bash
# Only skip the rebuild if we can prove the inputs are unchanged.
set -euo pipefail
base=${1:-}
head=${2:-}

if [[ -z $base || $base =~ ^0+$ ]] || ! git merge-base --is-ancestor "$base" "$head" 2>/dev/null; then
    echo true
    exit 0
fi

cd "$(git rev-parse --show-toplevel)"
if git diff --quiet "$base" "$head" -- \
    Scripts/build-bitwarden-sdk.sh \
    Scripts/vm-build-cleanup.sh \
    Scripts/sdk-build-paths.sh \
    Scripts/remap-sdk-dwarf.py \
    Scripts/install-web-bindings.py \
    Scripts/sdk-patches/web-client-data.patch \
    Vendor/BitwardenSdk/ \
    project.yml \
    Scripts/sdk-inputs-changed.sh \
    .github/workflows/ci.yml
then
    echo false
else
    echo true
fi
