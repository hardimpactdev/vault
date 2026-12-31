#!/bin/bash
# Public fixtures only. CI tests the published SDK and rebuilds it after tests
# only when SDK build inputs change.
# Usage: test-ci.sh [--preflight] [--core] [--mac] [--ssh] [--ios]   (default: all)
set -euo pipefail
cd "$(dirname "$0")/.."

preflight=false core=false mac=false ssh=false ios=false
[[ $# -gt 0 ]] || set -- --preflight --core --mac --ssh --ios
for mode in "$@"; do
    case "$mode" in
        --preflight) preflight=true ;;
        --core) core=true ;;
        --mac) mac=true ;;
        --ssh) ssh=true ;;
        --ios) ios=true ;;
        *) echo "Usage: $0 [--preflight] [--core] [--mac] [--ssh] [--ios]" >&2; exit 2 ;;
    esac
done

# The hardening tests also inspect the pinned SDK and run XcodeGen.
if $preflight || $core || $mac || $ios; then
    bash Scripts/fetch-bitwarden-sdk.sh --verify
fi
if $preflight || $mac || $ios; then
    command -v xcodegen > /dev/null || brew install xcodegen
fi
export VAULT_UI_DEMO=1

# Self-hosted CI sets VAULT_CI_BUILD_DIR to a folder it deletes after the run.
build=${VAULT_CI_BUILD_DIR:-$PWD}
export VAULT_SSH_TEST_DIR=${VAULT_SSH_TEST_DIR:-$build/.build-ssh-tests}
mkdir -p "$build/.build-ci"
evidence=$(mktemp -d "$build/.build-ci/run.XXXXXX")

if $preflight; then
    python3 Scripts/test-hardening.py
    # This test runs a copy of this script and checks where it writes output.
    env -u VAULT_CI_BUILD_DIR bash Scripts/test-sdk-fetch.sh
    python3 Scripts/test-app-groups.py
fi

if $mac || $ios; then
    xcodegen generate
fi

# Keep verbose build and fixture output out of the way of XCTest failures in
# size-limited CI logs. Retain the full log alongside the other test evidence.
run_xcode_tests() {
    local log="$evidence/$1.log" status
    shift
    echo "Running Apple tests ($log)"
    xcodebuild "$@" > "$log" 2>&1 || {
        status=$?
        grep -E '(^|: )error: |^Test Case .* failed |^Failing tests:' "$log" || true
        tail -n 60 "$log"
        return "$status"
    }
    tail -n 15 "$log"
}

# Restricted Mac entitlements require profiles even for ad-hoc signing.
mac_skips=(
    -skip-testing:VaultMacTests/ChromeActivationTests # Requires switching the foreground app between Vault and a browser.
    -skip-testing:VaultMacTests/ChromePasskeyPanelTests # Requires WindowServer ownership across app switches.
    -skip-testing:VaultMacTests/ChromePasskeyCeremonyTests/testHiddenPanelNeedsANativeChoiceEvenOnceItShowsAndTakesFocus # Checks that the panel owns keyboard focus when signing.
    -skip-testing:VaultMacTests/ChromePasskeyCeremonyTests/testSoleMatchArmsVisibleTouchIDBeforeConfirmingAndSigning # Checks key-window ownership during active and passive requests.

    -skip-testing:VaultMacTests/AccessRequesterTests/testRunningSignedHostResolvesFromItsKernelAuditToken # Resolving the audit token requires a team-signed host.

    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testAccessChangeDuringRolloverCancelsBuiltInConnBeforeDelivery # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testAccountRevocationDuringIdentityCheckRejectsLateChallengeReply # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testBuiltInConnCodeWaitsForRolloverAndRechecksTheOffer # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testBuiltInConnNeedsItsGrantSignatureAndCapabilityForEachRelease # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testBuiltInConnReleasesEachFieldAndDatabaseWithoutAWindowOrIdleReset # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testBuiltInConnStillNeedsAnExactSiteAndAnEligibleItem # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testConsentAndPickerSurviveEquivalentSync # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testDatabaseReleaseRechecksItemAndReturnsOnlyOneApprovedSecret # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testDeadlinesAutomaticallyDismissPairingAndPickerWithoutAnyUserAction # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testDirectoryRequiresExactVaultPublisherAndForgetsItOnDisconnect # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testDisconnectSecondMessageRevocationLockAndStopInvalidatePendingRelease # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testEachMessageRequiresTheExactTeamIdentifierPairAndCategory # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testLockDuringIdentityCheckRejectsLateChallengeReply # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testLockedServerNeedsLocalGestureAndNeverRefreshesIdle # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testLockedVaultRefusesBuiltInConnOrUnlocksOnceAndReleases # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testOneShareBindsSignerGrantRequestAndConnectionWithoutResettingIdleLock # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testOtherAppsStillNeedShareOnceForEveryRelease # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testPairDenialCancelAndDisconnectDuringVerificationDoNotPersist # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testPairedAppStillNeedsThePickerAndShareOnce # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testPickerDisconnectLockRevisionExpiryAndAccessChangesCancelSelection # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testPickerRefusesStaleSelectionAndFinalDeliveryForLoginAndDatabase # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testPickerSurvivesUnrelatedCatalogAndFavoriteChanges # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testRegistrationSurvivesOnlyTheApprovingAccountAndOrdinaryLock # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testServerLinksCodesDatabaseHistoryAndThrottle # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testShareOnceAndFinalXPCSendRejectAnotherSessionsCommit # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testSnapshotCheckCancelsConsentAndAdoptionRequiresFreshApproval # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testStandardPickerRefusesLegacyModesAndReturnsOneApprovedFieldOnce # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testTypedMetadataAndPasskeyRequests # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testUnconfirmedWriteOrUnreadableMarkerCancelsShareOnce # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testVaultChangeDuringRolloverCancelsBuiltInConnBeforeDelivery # XPC requires a team-signed host.

    -skip-testing:VaultMacTests/ExternalBoundaryTests/testAcceptRecoversAfterTransientAndFatalFailure # The socket client verifies the Vault team signature on connect.
    -skip-testing:VaultMacTests/ExternalBoundaryTests/testSignedBundledBridgeRoundTripAndResignedCopyRejected # The bundled bridge must carry a trusted team signature.
    -skip-testing:VaultMacTests/LightweightPeerAuthTests/testPairingPinsOneKernelCategoryExcludingUnsignedAndAdHoc # Requires the signed Vault identifier before team validation.
    -skip-testing:VaultMacTests/LightweightPeerAuthTests/testSignedSelfAndClaimAreVerifiedOnlyWithDevelopmentOptIn # Requires the Vault development signature.
    -skip-testing:VaultMacTests/LightweightPeerAuthTests/testWrongTeamAndWrongIdentifierFailClosed # Requires the signed Vault identifier before team validation.
    -skip-testing:VaultMacTests/MacActivityTests/testAcceptCoversAuthenticationEvenWhenPeerIsRejected # The socket client verifies the server signature even for a rejected peer.
    -skip-testing:VaultMacTests/MacSDKTests/testMacProtectedKeychainRoundTrip # Requires the protected Mac Keychain group.
    -skip-testing:VaultMacTests/MacSessionBridgeTests/testSignedSandboxSocketAuthenticatesBothEndpoints # Both socket endpoints must have the Vault team signature.
    -skip-testing:VaultMacTests/MacSharedStorageTests/testLegacyKeychainMigrationAndDeletionWithPublicFixture # Migration requires both legacy and shared Keychain groups.
    -skip-testing:VaultMacTests/HostConfigurationTests/testProtectedKeychainUpdateRetainsSingleItem # Updating a protected item requires the shared Keychain group.
)

# The portable suites need no host app, simulator or signing.
test_core() {
    local log="$evidence/core.log" status
    echo "Running VaultCore tests ($log)"
    swift test --package-path Packages/VaultCore --scratch-path "$build/.build-ci-core" > "$log" 2>&1 || {
        status=$?
        grep -E '(^|: )error: |^Test Case .* failed ' "$log" || true
        tail -n 60 "$log"
        return "$status"
    }
    tail -n 5 "$log"
}

test_mac() {
    Scripts/build-chrome-focus-fixture.sh
    run_xcode_tests mac -project Vault.xcodeproj -scheme VaultMac -destination 'platform=macOS,arch=arm64' \
        -derivedDataPath "$build/.build-ci-mac" -parallel-testing-enabled NO \
        CODE_SIGNING_ALLOWED=NO "${mac_skips[@]}" test
}

# Runs in a subshell so the TMPDIR change stays here.
test_ssh() (
    Scripts/build-ssh-agent.sh
    # These tests bind Unix sockets in TMPDIR. Socket paths are limited to 104
    # bytes, so self-hosted CI provides a folder with a short path.
    if [[ -n ${VAULT_CI_SOCKET_DIR:-} ]]; then export TMPDIR=$VAULT_CI_SOCKET_DIR; fi
    Scripts/test-ssh-agent.sh
    python3 Scripts/test-ssh-forwarding.py "$evidence/forwarded-openssh"
)

# Print the UDID of an iPhone on the newest installed iOS, preferably an iPhone 18 Pro.
preinstalled_iphone() {
    xcrun simctl list devices available -j | python3 -c '
import json, re, sys
phones = []
for runtime, devices in json.load(sys.stdin)["devices"].items():
    version = re.search(r"\.iOS-([\d-]+)$", runtime)
    for device in devices if version else []:
        if device["name"].startswith("iPhone"):
            phones.append(([int(part) for part in version[1].split("-")],
                           device["name"] == "iPhone 18 Pro", device["udid"]))
if not phones:
    sys.exit("No available iPhone simulator is installed.")
print(max(phones)[2])
'
}

# Only a failure to install or launch the app is transient. Once a test has
# started, every failure counts.
is_simulator_launch_flake() {
    ! grep -Eq '^Test Case .* started' "$1" &&
        grep -Eq 'IXErrorDomain|FBSOpenApplicationServiceErrorDomain|Failed to install or launch the test runner|Test runner never began executing tests' "$1"
}

test_ios() {
    if [[ ${RUNNER_ENVIRONMENT:-} == github-hosted ]]; then
        phone=$(preinstalled_iphone)
    else
        phone=$(xcrun simctl create vault-ci 'iPhone 18 Pro')
        trap 'xcrun simctl delete "$phone"' EXIT
        # Lets the workflow delete the simulator if this script is killed.
        echo "$phone" > "$evidence/simulator"
    fi
    echo "Using iPhone simulator $phone"

    local xcode=(-project Vault.xcodeproj -scheme Vault -destination "platform=iOS Simulator,id=$phone"
        -derivedDataPath "$build/.build-ci-ios"
        CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual DEVELOPMENT_TEAM=)
    # The Apple credential index XPC call can hang on an empty simulator.
    local tests=("${xcode[@]}" -parallel-testing-enabled NO
        -skip-testing:VaultTests/VaultTests/testAppleCodeIndexRoundTripOnEmptySimulator test-without-building)
    run_xcode_tests iphone-build "${xcode[@]}" build-for-testing
    xcrun simctl bootstatus "$phone" -b
    local status=0
    run_xcode_tests iphone "${tests[@]}" || status=$?
    if [[ $status != 0 ]] && is_simulator_launch_flake "$evidence/iphone.log"; then
        echo "The simulator could not install or launch Vault. Restarting it and retrying once."
        xcrun simctl shutdown "$phone" || true
        xcrun simctl bootstatus "$phone" -b
        status=0
        run_xcode_tests iphone-retry "${tests[@]}" || status=$?
    fi
    return "$status"
}

# Do not put these calls in a condition: that would disable `set -e` inside them.
if $core; then test_core; fi
if $mac; then test_mac; fi
if $ssh; then test_ssh; fi
if $ios; then test_ios; fi
