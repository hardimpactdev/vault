#!/bin/bash
# Public fixtures only. The caller supplies the Bitwarden XCFramework.
set -euo pipefail
cd "$(dirname "$0")/.."
export VAULT_UI_DEMO=1

mkdir -p .build-ci
evidence=$(mktemp -d .build-ci/run.XXXXXX)
if [[ ${VAULT_CI_REBUILT_SDK:-0} == 1 ]]; then
    # The release preflight fixture checks SHA256SUMS before inspecting the archive.
    # Give it the rebuilt Mac library and generated plist hashes in an isolated copy.
    # Keep the upstream iOS and header pins, and never edit the release manifest.
    fixture="$evidence/hardening"
    mkdir "$fixture"
    git archive HEAD | tar -x -C "$fixture"
    cp -cR Vendor/BitwardenSdk/BitwardenFFI.xcframework "$fixture/Vendor/BitwardenSdk/"
    (
        cd "$fixture/Vendor/BitwardenSdk"
        {
            grep -vE '  BitwardenFFI\.xcframework/(Info\.plist|macos-arm64/libbitwarden_uniffi\.a)$' SHA256SUMS
            shasum -a 256 BitwardenFFI.xcframework/{Info.plist,macos-arm64/libbitwarden_uniffi.a}
        } | LC_ALL=C sort -k2 > SHA256SUMS.ci
        mv SHA256SUMS.ci SHA256SUMS
    )
    (cd "$fixture" && python3 Scripts/test-hardening.py)
else
    python3 Scripts/test-hardening.py
fi
python3 Scripts/test-app-groups.py
xcodegen generate
Scripts/build-chrome-focus-fixture.sh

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

    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testAccountRevocationDuringIdentityCheckRejectsLateChallengeReply # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testConsentAndPickerSurviveEquivalentSync # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testDatabaseReleaseRechecksItemAndReturnsOnlyOneApprovedSecret # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testDeadlinesAutomaticallyDismissPairingAndPickerWithoutAnyUserAction # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testDirectoryRequiresExactVaultPublisherAndForgetsItOnDisconnect # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testDisconnectSecondMessageRevocationLockAndStopInvalidatePendingRelease # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testEachMessageRequiresTheExactTeamIdentifierPairAndCategory # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testLockDuringIdentityCheckRejectsLateChallengeReply # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testLockedServerNeedsLocalGestureAndNeverRefreshesIdle # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testOneShareBindsSignerGrantRequestAndConnectionWithoutResettingIdleLock # XPC requires a team-signed host.
    -skip-testing:VaultMacTests/ConnectedAppsXPCTests/testPairDenialCancelAndDisconnectDuringVerificationDoNotPersist # XPC requires a team-signed host.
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

    -skip-testing:VaultMacTests/ExternalBoundaryTests/testAcceptRecoversAfterTransientAndFatalFailure # The socket client verifies the Vault team signature on connect.
    -skip-testing:VaultMacTests/ExternalBoundaryTests/testSignedBundledBridgeRoundTripAndResignedCopyRejected # The bundled bridge must carry a trusted team signature.
    -skip-testing:VaultMacTests/LightweightPeerAuthTests/testPairingPinsOneKernelCategoryExcludingUnsignedAndAdHoc # Requires the signed Vault identifier before team validation.
    -skip-testing:VaultMacTests/LightweightPeerAuthTests/testSignedSelfAndClaimAreVerifiedOnlyWithDevelopmentOptIn # Requires the Vault development signature.
    -skip-testing:VaultMacTests/LightweightPeerAuthTests/testWrongTeamAndWrongIdentifierFailClosed # Requires the signed Vault identifier before team validation.
    -skip-testing:VaultMacTests/MacActivityTests/testAcceptCoversAuthenticationEvenWhenPeerIsRejected # The socket client verifies the server signature even for a rejected peer.
    -skip-testing:VaultMacTests/MacSDKTests/testMacProtectedKeychainRoundTrip # Requires the protected Mac Keychain group.
    -skip-testing:VaultMacTests/MacSessionBridgeTests/testSignedSandboxSocketAuthenticatesBothEndpoints # Both socket endpoints must have the Vault team signature.
    -skip-testing:VaultMacTests/MacSharedStorageTests/testLegacyKeychainMigrationAndDeletionWithPublicFixture # Migration requires both legacy and shared Keychain groups.
    -skip-testing:VaultMacTests/SecurityRegressionTests/testProtectedKeychainUpdateRetainsSingleItem # Updating a protected item requires the shared Keychain group.
)
run_xcode_tests mac -project Vault.xcodeproj -scheme VaultMac -destination 'platform=macOS,arch=arm64' \
    -derivedDataPath .build-ci-mac -parallel-testing-enabled NO \
    CODE_SIGNING_ALLOWED=NO "${mac_skips[@]}" test

Scripts/test-ssh-agent.sh
python3 Scripts/test-ssh-forwarding.py "$evidence/forwarded-openssh"

phone=$(xcrun simctl create vault-ci 'iPhone 18 Pro')
trap 'xcrun simctl delete "$phone"' EXIT
# The Apple credential index XPC call can hang on an empty simulator.
run_xcode_tests iphone -project Vault.xcodeproj -scheme Vault -destination "platform=iOS Simulator,id=$phone" \
    -derivedDataPath .build-ci-ios -parallel-testing-enabled NO \
    CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual DEVELOPMENT_TEAM= \
    -skip-testing:VaultTests/VaultTests/testAppleCodeIndexRoundTripOnEmptySimulator test
