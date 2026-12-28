import XCTest
import AppKit
@testable import Vault
@testable import VaultCore

final class MacLockPolicyTests: XCTestCase {
    @MainActor func testSessionLockClearsOnlyOwnedClipboardAndNotifiesDesktop() {
        XCTAssertTrue(MacVaultCoordinator.isTestHost)
        let vault = isolatedVaultSession()
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false)
        let board = NSPasteboard.general
        defer { board.clearContents() }
        let locked = expectation(description: "Both lock paths notify once")
        locked.expectedFulfillmentCount = 2
        let observation = NotificationCenter.default.addObserver(forName: .vaultDidLock, object: nil, queue: .main) { _ in
            locked.fulfill()
        }
        defer { NotificationCenter.default.removeObserver(observation) }
        vault.isUnlocked = true
        MacClipboard.copy("public fixture")
        XCTAssertEqual(board.string(forType: .string), "public fixture")
        vault.lock()
        XCTAssertNil(board.string(forType: .string))
        vault.isUnlocked = true
        MacClipboard.copy("another fixture")
        board.clearContents()
        board.setString("other app", forType: .string)
        coordinator.lock()
        XCTAssertEqual(board.string(forType: .string), "other app")
        wait(for: [locked], timeout: 1)
    }

    @MainActor func testClosingRetainedWindowLocksSession() {
        let vault = isolatedVaultSession()
        vault.isUnlocked = true
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false)
        let window = NSWindow(contentRect: .zero, styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let observer = MacWindowCloseObserver.CloseView { coordinator.lock() }
        window.contentView = observer
        window.close()
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertFalse(coordinator.showPassword)
        XCTAssertTrue(coordinator.showsPassword, "No biometric/cache fixture retains password/recovery presentation")
        XCTAssertNotNil(window.contentView, "Lock must not depend on destroying the retained view")
    }
    @MainActor func testAppSessionPublishesCodeSuggestionsExceptInTestsAndDemo() async throws {
        // The installed app publishes, as on iOS, so Settings › Browsers can refresh them.
        XCTAssertTrue(MacVaultCoordinator.publishesCodeSuggestions(testHost: false, demo: false))
        XCTAssertFalse(MacVaultCoordinator.publishesCodeSuggestions(testHost: true, demo: false))
        XCTAssertFalse(MacVaultCoordinator.publishesCodeSuggestions(testHost: false, demo: true))
        // This test host must never write to the Mac's real suggestion store.
        let coordinator = MacVaultCoordinator(vault: isolatedVaultSession(), defaults: nil, browserLaunch: true, automaticSyncEnabled: false, desktopActivationEnabled: false)
        XCTAssertFalse(coordinator.vault.updatesAutoFillIndex)
        XCTAssertFalse(coordinator.vault.isUnlocked)

        // When enabled, refreshCodeSuggestions publishes and updates status; when disabled, it stays a no-op.
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let suite = "vault-index-test-" + UUID().uuidString
        let preferences = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let enabled = VaultSession(updatesAutoFillIndex: true, preferences: preferences, revokeSafariSession: {},
            recovery: VaultWriteRecovery(directory: directory), loadCache: { nil }, persistCache: { _ in }, refreshToken: { nil }, localPreferences: nil)
        var calls = 0
        enabled.codeSuggestionsEnabled = { true }
        enabled.replaceCodeSuggestions = { _ in calls += 1; return "Verification-code suggestions are up to date." }
        enabled.isUnlocked = true
        await enabled.refreshCodeSuggestions()
        XCTAssertEqual(calls, 1)
        XCTAssertEqual(enabled.autoFillIndexStatus, "Verification-code suggestions are up to date.")

        enabled.replaceCodeSuggestions = { _ in throw VaultError.message("Simulated failure") }
        await enabled.refreshCodeSuggestions()
        XCTAssertEqual(enabled.autoFillIndexStatus, "Code suggestions could not be refreshed. Try again in Settings.")

        let disabled = isolatedVaultSession()
        var disabledCalls = 0
        disabled.replaceCodeSuggestions = { _ in disabledCalls += 1; return "Should not run" }
        disabled.isUnlocked = true
        await disabled.refreshCodeSuggestions()
        XCTAssertEqual(disabledCalls, 0)
        XCTAssertEqual(disabled.autoFillIndexStatus, "Unlock Vault to refresh verification-code suggestions.")
    }
    @MainActor func testDesktopActivationClearsBrowserLaunchSuppression() {
        let vault = isolatedVaultSession()
        vault.cache = nil
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: true)
        coordinator.activate()
        XCTAssertTrue(coordinator.browserLaunchSuppressed)
        coordinator.desktopActivated()
        XCTAssertFalse(coordinator.browserLaunchSuppressed)
        XCTAssertFalse(vault.isUnlocked)
    }

    @MainActor func testTimeoutAppSwitchAndReopenStartTouchID() {
        for cause in ["timeout", "appSwitch", "close"] {
            let vault = isolatedVaultSession()
            vault.cache = VaultDemo.session().cache
            vault.biometricEnabled = true; vault.isUnlocked = true
            let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false,
                desktopActivationEnabled: true)
            let owner = coordinator.desktopUnlock
            owner.canAuthenticate = { _ in true }; owner.blocked = { false }; owner.record = { _ in }
            coordinator.activate(); owner.surfaceAppeared(); owner.visibilityChanged(true)
            if cause == "timeout" {
                coordinator.policy = .fiveMinutes
                coordinator.activity(now: .distantPast)
                coordinator.checkTimeout()
            } else if cause == "appSwitch" {
                coordinator.policy = .appSwitch
                coordinator.deactivate()
                XCTAssertNil(owner.approval)
                coordinator.activate()
            } else {
                let window = NSWindow(contentRect: .zero, styleMask: [.titled], backing: .buffered, defer: false)
                window.isReleasedWhenClosed = false
                window.contentView = MacWindowCloseObserver.CloseView { coordinator.lock() }
                window.close()
                owner.visibilityChanged(false)
                XCTAssertNil(owner.approval)
                coordinator.reopen(); owner.visibilityChanged(true)
            }
            XCTAssertFalse(vault.isUnlocked, cause)
            XCTAssertEqual(owner.approval?.mode, .biometric, cause)
            owner.cancel()
        }
    }

    func testTimedPoliciesExpireAtBoundaryOnly() {
        let start = Date(timeIntervalSince1970: 1_000)
        for (policy, seconds): (MacLockPolicy, TimeInterval) in [(.fiveMinutes, 300), (.fifteenMinutes, 900), (.oneHour, 3600)] {
            XCTAssertFalse(policy.hasExpired(lastActivity: start, now: start.addingTimeInterval(seconds - 0.01)))
            XCTAssertTrue(policy.hasExpired(lastActivity: start, now: start.addingTimeInterval(seconds)))
            XCTAssertFalse(policy.hasExpired(lastActivity: start.addingTimeInterval(seconds - 1), now: start.addingTimeInterval(seconds)))
        }
    }
    func testNonTimedPoliciesNeverExpireFromInactivity() {
        for policy in [MacLockPolicy.appSwitch, .explicitOnly] {
            XCTAssertNil(policy.timeout)
            XCTAssertFalse(policy.hasExpired(lastActivity: .distantPast, now: .distantFuture))
        }
    }
}
