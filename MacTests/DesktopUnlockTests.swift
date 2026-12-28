import XCTest
import AppKit
import SwiftUI
import LocalAuthenticationEmbeddedUI
@testable import Vault
@testable import VaultCore

@MainActor final class DesktopUnlockTests: XCTestCase {
    func testActivationBeforeSurfaceAndAttachmentDoesNotEvaluate() async throws {
        let owner = DesktopUnlock(vault: try fixture())
        var calls = 0
        owner.canAuthenticate = { _ in true }; owner.record = { _ in }
        owner.vault.biometricEnabled = true
        owner.authorize = { _, _, _ in calls += 1; return false }
        owner.activate(automatically: true)
        owner.activate(automatically: false)
        owner.visibilityChanged(false) // Native view's initial unshown window.
        XCTAssertNil(owner.approval)
        owner.surfaceAppeared(); XCTAssertNil(owner.approval)
        owner.visibilityChanged(true)
        let approval = try XCTUnwrap(owner.approval)
        XCTAssertEqual(approval.mode, .biometric); XCTAssertEqual(calls, 0)
        await Task.yield(); XCTAssertEqual(calls, 0)
        approval.attached(); approval.attached()
        try await wait { owner.approval !== approval }
        XCTAssertEqual(calls, 1); XCTAssertEqual(approval.result, false)
        XCTAssertEqual(owner.approval?.mode, .biometric, "A failure the user did not choose returns to Touch ID")
        XCTAssertFalse(owner.approval?.request.context === approval.request.context)
        owner.cancel(); owner.activate(automatically: false)
        XCTAssertEqual(owner.approval?.mode, .biometric)
        XCTAssertEqual(calls, 1, "Activation alone never evaluates before the control attaches")
        owner.cancel(); owner.vault.lock()
    }

    func testFallbackPasswordRetryAndConsumerDisappearanceDuringSDKCommit() async throws {
        let vault = try fixture(), owner = DesktopUnlock(vault: vault)
        var calls: [String?] = [], identities: [VaultUnlockRequest] = [], committedBeforeFinish = false, successes = 0
        owner.record = { if $0 == .allowed { successes += 1 } }
        owner.canAuthenticate = { _ in true }
        owner.authorize = { session, password, request in
            calls.append(password); identities.append(request)
            if password == nil { return false }
            return await session.unlock(password: password, request: request)
        }
        vault.unlockStateChanged = {
            guard vault.isUnlocked, vault.isUnlocking else { return }
            committedBeforeFinish = true
            XCTAssertTrue(vault.ownsUnlockedSession(identities.last!))
            // Model SwiftUI removing the locked child before the session's
            // refreshPendingChanges/updateCodeSuggestions awaits complete.
            owner.surfaceDisappeared()
            XCTAssertTrue(identities.last!.isValid)
        }
        show(owner, biometric: true)
        let first = try XCTUnwrap(owner.approval)
        first.attached(); try await wait { owner.approval !== first }
        XCTAssertEqual(owner.approval?.mode, .biometric)
        owner.requirePassword()
        let approval = try XCTUnwrap(owner.approval)
        XCTAssertEqual(approval.mode, .password)
        approval.password = "public-wrong"; approval.submitPassword()
        try await wait { !approval.working }
        XCTAssertNotNil(approval.error); XCTAssertEqual(approval.password, "")
        approval.password = TEST_PASSWORD; approval.submitPassword()
        try await wait { approval.result == true && !vault.busy && successes == 1 }
        XCTAssertTrue(committedBeforeFinish); XCTAssertTrue(vault.isUnlocked)
        XCTAssertEqual(calls.count, 3); XCTAssertNil(calls[0])
        XCTAssertFalse(identities[1] === identities[0]); XCTAssertTrue(identities[2] === identities[1])
        owner.cancel(); XCTAssertTrue(vault.isUnlocked, "Retiring a completed owner must not relock its session")
        vault.lock()
    }

    func testExternalSDKUnlockTransitionCancelsPendingDesktopWithoutRevokingExternalSession() async throws {
        let vault = try fixture(), coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false)
        let owner = coordinator.desktopUnlock
        var completion: CheckedContinuation<Bool, Never>?
        owner.record = { _ in }; owner.canAuthenticate = { _ in true }
        owner.authorize = { _, _, request in
            let result = await withCheckedContinuation { completion = $0 }
            return result && request.isValid
        }
        show(owner, biometric: true)
        let request = try XCTUnwrap(owner.approval?.request)
        owner.approval?.attached(); try await wait { completion != nil }
        vault.unlockStateChanged = {
            if vault.isUnlocking { coordinator.deactivate() }
            if vault.isUnlocked { owner.surfaceDisappeared() }
        }
        let allowed = await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(allowed); XCTAssertTrue(vault.isUnlocked); XCTAssertFalse(request.isValid)
        completion?.resume(returning: true); await Task.yield()
        XCTAssertTrue(vault.isUnlocked); XCTAssertNil(owner.approval)
        vault.lock()
    }

    func testCoordinatorDeactivationDuringSDKUnlockBeforeCommitRejectsDesktopResult() async throws {
        let vault = try fixture(), coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false)
        let owner = coordinator.desktopUnlock
        owner.record = { _ in }
        var deactivated = false
        vault.unlockStateChanged = {
            if vault.isUnlocking && !vault.isUnlocked {
                deactivated = true; coordinator.deactivate()
            }
        }
        show(owner, biometric: false)
        let approval = try XCTUnwrap(owner.approval)
        approval.password = TEST_PASSWORD; approval.submitPassword()
        try await wait { approval.result != nil && !vault.busy }
        XCTAssertTrue(deactivated); XCTAssertFalse(owner.active)
        XCTAssertFalse(approval.request.isValid); XCTAssertFalse(vault.isUnlocked)
        owner.cancel()
    }

    func testCoordinatorDeactivationRevokesPendingDesktopButPreservesCommittedTransition() async throws {
        for committed in [false, true] {
            let vault = try fixture(), coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false)
            let owner = coordinator.desktopUnlock
            owner.record = { _ in }; owner.canAuthenticate = { _ in true }
            var completion: CheckedContinuation<Void, Never>?
            owner.authorize = { session, _, request in
                if !committed { await withCheckedContinuation { completion = $0 } }
                return await session.unlock(password: TEST_PASSWORD, request: request)
            }
            vault.unlockStateChanged = {
                if vault.isUnlocked && vault.isUnlocking {
                    owner.surfaceDisappeared()
                    coordinator.deactivate()
                }
            }
            show(owner, biometric: true)
            let approval = try XCTUnwrap(owner.approval)
            approval.attached()
            if committed {
                try await wait { approval.result != nil && !vault.busy }
                XCTAssertEqual(approval.result, true); XCTAssertTrue(vault.isUnlocked)
            } else {
                try await wait { completion != nil }
                coordinator.deactivate()
                XCTAssertFalse(approval.request.isValid); XCTAssertFalse(owner.active)
                completion?.resume(); try await wait { !approval.working }
                XCTAssertFalse(vault.isUnlocked)
            }
            owner.cancel(); vault.lock()
        }
    }

    func testRealHideDuringOwnedSDKCommitRevokesSessionUnlikeConsumerDisappearance() async throws {
        let vault = try fixture(), owner = DesktopUnlock(vault: vault)
        owner.record = { _ in }
        vault.unlockStateChanged = {
            if vault.isUnlocked && vault.isUnlocking { owner.visibilityChanged(false) }
        }
        show(owner, biometric: false)
        let approval = try XCTUnwrap(owner.approval)
        approval.password = TEST_PASSWORD; approval.submitPassword()
        try await wait { !vault.busy && approval.result != nil }
        XCTAssertFalse(vault.isUnlocked); XCTAssertFalse(approval.request.isValid)
        owner.cancel()
    }

    func testUnreadableSavedCacheRetainsErrorAndAccountRecoveryWithoutAuthentication() async throws {
        let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {},
            loadCache: { throw CocoaError(.fileReadNoPermission) }, refreshToken: { nil }, localPreferences: nil)
        vault.biometricEnabled = true
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false)
        let owner = coordinator.desktopUnlock
        owner.canAuthenticate = { _ in XCTFail("No cache must not authenticate"); return true }
        show(owner, biometric: true)
        XCTAssertTrue(vault.hasSavedVault); XCTAssertNil(vault.cache); XCTAssertNotNil(vault.error)
        XCTAssertNil(owner.approval); XCTAssertTrue(coordinator.showsPassword)
        let view = NSHostingView(rootView: MacLockScreen(vault: vault, coordinator: coordinator))
        view.frame = NSRect(x: 0, y: 0, width: 900, height: 600); view.layoutSubtreeIfNeeded()
        XCTAssertGreaterThan(view.fittingSize.height, 0)
        coordinator.startChangingAccount()
        XCTAssertTrue(coordinator.changingAccount); XCTAssertNil(owner.approval)
        coordinator.cancelChangingAccount()
        XCTAssertNotNil(vault.error); XCTAssertTrue(coordinator.showsPassword)
        owner.cancel()
    }

    func testHideAccountChangeAndLockRejectLateCompletionAndReopenUsesNewContext() async throws {
        for cause in ["hide", "account", "lock"] {
            let vault = try fixture(), owner = DesktopUnlock(vault: vault)
            owner.record = { _ in }; owner.canAuthenticate = { _ in true }
            var completion: CheckedContinuation<Bool, Never>?
            owner.authorize = { _, _, request in
                let allowed = await withCheckedContinuation { completion = $0 }
                if allowed && request.isValid { vault.isUnlocked = true }
                return allowed
            }
            show(owner, biometric: true)
            let approval = try XCTUnwrap(owner.approval)
            approval.attached(); try await wait { completion != nil }
            if cause == "hide" { owner.visibilityChanged(false) }
            if cause == "lock" { vault.lock() }
            if cause == "account" {
                let old = vault.cache!
                vault.cache = EncryptedVault(version: old.version, server: old.server, email: "other@public.invalid",
                    kdf: old.kdf, encryptedKey: old.encryptedKey, encryptedPrivateKey: old.encryptedPrivateKey, sync: old.sync, syncedAt: .now)
                owner.sessionChanged()
            }
            completion?.resume(returning: true); await Task.yield()
            XCTAssertFalse(vault.isUnlocked); XCTAssertFalse(approval.request.isValid)
            owner.cancel(); owner.surfaceAppeared(); owner.visibilityChanged(true); owner.activate(automatically: true)
            let next = try XCTUnwrap(owner.approval)
            XCTAssertFalse(next.request.context === approval.request.context)
            owner.cancel(); vault.lock()
        }
    }

    func testUnavailableBiometricsAndEscapeKeepDesktopOpenWithoutAutomaticRetry() async throws {
        let vault = try fixture(), owner = DesktopUnlock(vault: vault)
        var calls = 0
        owner.record = { _ in }; owner.canAuthenticate = { _ in false }
        owner.authorize = { _, _, _ in calls += 1; return false }
        show(owner, biometric: true)
        let approval = try XCTUnwrap(owner.approval)
        XCTAssertEqual(approval.mode, .password)
        approval.password = "public-fixture"; owner.handleEscape()
        XCTAssertEqual(approval.password, ""); XCTAssertTrue(owner.approval === approval)
        XCTAssertEqual(owner.passwordFocusRevision, 1)
        owner.handleEscape()
        XCTAssertFalse(approval.request.isValid); XCTAssertNotNil(owner.approval)
        XCTAssertEqual(owner.approval?.mode, .password); XCTAssertEqual(calls, 0)
        owner.cancel()
    }

    func testAccountRecoverySubtreeRemountKeepsNativeWindowVisibility() throws {
        let owner = DesktopUnlock(vault: try fixture())
        owner.record = { _ in }; owner.canAuthenticate = { _ in true }
        show(owner, biometric: false)
        let first = try XCTUnwrap(owner.approval)
        owner.cancel(); owner.surfaceDisappeared()
        XCTAssertTrue(owner.visible, "Only native visibility events should hide the window")
        owner.surfaceAppeared()
        XCTAssertNotNil(owner.approval); XCTAssertFalse(owner.approval === first)
        XCTAssertEqual(owner.approval?.mode, .password)
        owner.cancel()
    }

    func testBrowserOrSSHPanelPreventsDesktopAutoEvaluationAndIsNotClosed() async throws {
        let vault = try fixture(), owner = DesktopUnlock(vault: vault), panel = AccessRequestPanel()
        panel.present = { _ in }; owner.record = { _ in }
        let external = SSHApproval(biometric: false, authorize: { _, _ in false }, revoke: { _ in })
        panel.show(.init(requester: .chrome, title: "Public browser request"), approval: external)
        owner.blocked = { panel.request != nil }
        var probes = 0, calls = 0
        owner.canAuthenticate = { _ in probes += 1; return true }
        owner.authorize = { _, _, _ in calls += 1; return false }
        show(owner, biometric: true)
        XCTAssertNil(owner.approval, "Blocked is not a password state")
        XCTAssertTrue(owner.waitingForTouchID); XCTAssertEqual(probes, 0)
        owner.sessionChanged(); owner.activate(automatically: false)
        XCTAssertNil(owner.approval); XCTAssertTrue(owner.waitingForTouchID)
        XCTAssertTrue(panel.approval === external); XCTAssertNil(external.result)
        panel.close(); owner.sessionChanged()
        XCTAssertFalse(owner.waitingForTouchID)
        XCTAssertEqual(owner.approval?.mode, .biometric); XCTAssertEqual(probes, 1); XCTAssertEqual(calls, 0)
        owner.cancel()
    }

    func testDeadlineRenewsListeningWithFreshContext() async throws {
        let owner = DesktopUnlock(vault: try fixture())
        owner.record = { _ in }; owner.canAuthenticate = { _ in true }; owner.lifetime = .milliseconds(50)
        show(owner, biometric: true)
        let first = try XCTUnwrap(owner.approval)
        try await wait { owner.approval !== first }
        XCTAssertEqual(first.result, false); XCTAssertTrue(first.timedOut)
        XCTAssertEqual(owner.approval?.mode, .biometric)
        XCTAssertFalse(owner.approval?.request.context === first.request.context)
        let second = try XCTUnwrap(owner.approval)
        try await wait { owner.approval !== second }
        XCTAssertEqual(owner.approval?.mode, .biometric)
        owner.cancel()
    }

    func testDeadlineKeepsFingerprintUntilExpiredSDKAttemptReleasesBusy() async throws {
        let owner = DesktopUnlock(vault: try fixture())
        owner.record = { _ in }; owner.canAuthenticate = { _ in true }; owner.lifetime = .milliseconds(50)
        show(owner, biometric: true)
        let first = try XCTUnwrap(owner.approval)
        owner.vault.busy = true
        try await wait { first.timedOut }
        await Task.yield()
        XCTAssertTrue(owner.approval === first); XCTAssertEqual(first.mode, .biometric)
        owner.vault.busy = false; owner.sessionChanged()
        XCTAssertFalse(owner.approval === first); XCTAssertEqual(owner.approval?.mode, .biometric)
        owner.cancel()
    }

    func testNativeSecureFocusEscapeClearsThenCancelsWithoutClosingDesktop() async throws {
        let coordinator = MacVaultCoordinator(vault: try fixture(), defaults: nil, browserLaunch: false)
        let owner = coordinator.desktopUnlock
        owner.record = { _ in }; owner.activate(automatically: false)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 600),
            styleMask: [.titled, .closable, .fullSizeContentView], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: MacLockScreen(vault: coordinator.vault, coordinator: coordinator)
            .background(DesktopUnlockSurface(visibility: owner.visibilityChanged, escape: owner.handleEscape)))
        window.makeKeyAndOrderFront(nil)
        defer { owner.cancel(); window.close(); coordinator.vault.lock() }
        func secure(_ view: NSView?) -> NSSecureTextField? {
            guard let view else { return nil }
            if let field = view as? NSSecureTextField { return field }
            return view.subviews.lazy.compactMap { secure($0) }.first
        }
        try await wait { owner.approval != nil && secure(window.contentView) != nil }
        let approval = try XCTUnwrap(owner.approval), field = try XCTUnwrap(secure(window.contentView))
        approval.password = "public-fixture"
        XCTAssertTrue(window.makeFirstResponder(field))
        func escape(_ repeated: Bool = false) throws {
            let event = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0,
                windowNumber: window.windowNumber, context: nil, characters: "\u{1b}", charactersIgnoringModifiers: "\u{1b}", isARepeat: repeated, keyCode: 53))
            NSApp.sendEvent(event)
        }
        try escape()
        XCTAssertEqual(approval.password, ""); XCTAssertTrue(owner.approval === approval)
        try await wait { field.currentEditor() != nil }
        try escape(true); XCTAssertTrue(owner.approval === approval)
        try escape()
        XCTAssertFalse(approval.request.isValid); XCTAssertEqual(owner.approval?.mode, .password)
        XCTAssertTrue(window.isVisible); XCTAssertEqual(window.contentView?.bounds.size, CGSize(width: 900, height: 600))
        let next = try XCTUnwrap(owner.approval)
        window.orderOut(nil)
        try await wait { !owner.visible }
        XCTAssertFalse(next.request.isValid)
    }

    func testCoordinatorManualLockStartsAutomaticallyWhileActive() throws {
        let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
        coordinator.activate()
        XCTAssertFalse(owner.active)
        owner.surfaceAppeared(); owner.visibilityChanged(true)
        coordinator.lock()
        let first = try XCTUnwrap(owner.approval)
        XCTAssertFalse(coordinator.vault.isUnlocked); XCTAssertTrue(owner.active)
        XCTAssertEqual(first.mode, .biometric)
        coordinator.activate(); coordinator.activate(); owner.sessionChanged()
        XCTAssertTrue(owner.approval === first, "Duplicate notifications must keep the listening context")
        coordinator.lock()
        XCTAssertFalse(first.request.isValid); XCTAssertEqual(owner.approval?.mode, .biometric)
        owner.cancel()
    }

    func testCoordinatorManualLockWaitsForMountVisibilityAndActivationThenRestartsOnReturn() throws {
        let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
        coordinator.activate(); coordinator.deactivate(); coordinator.lock()
        owner.surfaceAppeared(id: UUID()); owner.visibilityChanged(true)
        XCTAssertFalse(owner.active); XCTAssertNil(owner.approval)
        coordinator.activate()
        let first = try XCTUnwrap(owner.approval)
        XCTAssertEqual(first.mode, .biometric)
        coordinator.deactivate()
        XCTAssertFalse(first.request.isValid); XCTAssertNil(owner.approval)
        coordinator.activate()
        let second = try XCTUnwrap(owner.approval)
        XCTAssertEqual(second.mode, .biometric)
        owner.visibilityChanged(false)
        XCTAssertFalse(second.request.isValid); XCTAssertNil(owner.approval)
        owner.visibilityChanged(true)
        XCTAssertEqual(owner.approval?.mode, .biometric)
        owner.cancel()
    }

    func testCoordinatorManualLockNewMountSurvivesOldDisappearanceAndRemount() throws {
        let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
        let old = UUID(), replacement = UUID()
        coordinator.activate(); owner.surfaceAppeared(id: old); owner.visibilityChanged(true)
        coordinator.lock(); owner.surfaceAppeared(id: replacement)
        let first = try XCTUnwrap(owner.approval)
        owner.surfaceDisappeared(id: old)
        XCTAssertTrue(owner.approval === first)
        owner.surfaceDisappeared(id: replacement)
        XCTAssertNil(owner.approval); XCTAssertFalse(first.request.isValid)
        owner.surfaceAppeared(id: UUID())
        XCTAssertEqual(owner.approval?.mode, .biometric)
        owner.cancel()
    }

    func testUnavailableBiometricsUsePasswordAndRetryOnReactivationWithoutLoop() throws {
        let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
        var available = false, probes = 0
        owner.canAuthenticate = { _ in probes += 1; return available }
        coordinator.activate(); owner.surfaceAppeared(); owner.visibilityChanged(true); coordinator.lock()
        XCTAssertEqual(owner.approval?.mode, .password)
        coordinator.activate(); owner.sessionChanged()
        XCTAssertEqual(probes, 1)
        available = true
        coordinator.deactivate(); coordinator.activate()
        XCTAssertEqual(probes, 2)
        XCTAssertEqual(owner.approval?.mode, .biometric)
        owner.cancel()
    }

    func testUseTouchIDReturnsFromPasswordOnlyWhenEnabledAndSensorAvailable() throws {
        for condition in ["available", "disabled", "unavailable"] {
            let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
            var available = true, probes = 0
            owner.canAuthenticate = { _ in probes += 1; return available }
            coordinator.activate(); owner.surfaceAppeared(); owner.visibilityChanged(true); coordinator.lock()
            XCTAssertEqual(owner.approval?.mode, .biometric, condition)
            owner.requirePassword()
            let password = try XCTUnwrap(owner.approval)
            XCTAssertEqual(password.mode, .password, condition)
            if condition == "disabled" { coordinator.vault.biometricEnabled = false }
            if condition == "unavailable" { available = false }
            probes = 0
            if condition == "available" {
                XCTAssertTrue(owner.canUseTouchID)
                owner.useTouchID()
                let biometric = try XCTUnwrap(owner.approval)
                XCTAssertEqual(biometric.mode, .biometric)
                XCTAssertFalse(biometric === password); XCTAssertFalse(password.request.isValid)
                XCTAssertFalse(owner.canUseTouchID, "The link belongs to the password state only")
            } else {
                XCTAssertFalse(owner.canUseTouchID, condition)
                owner.useTouchID()
                XCTAssertTrue(owner.approval === password, condition)
                XCTAssertEqual(owner.approval?.mode, .password, condition)
                XCTAssertEqual(probes, condition == "unavailable" ? 2 : 0, condition)
            }
            XCTAssertFalse(coordinator.vault.isUnlocked)
            owner.cancel()
        }
    }

    func testUnchosenEndsReturnToTouchIDWithFreshContext() async throws {
        for cause in ["cancel", "systemCancel", "failure", "blocked", "busy", "inactive", "hidden"] {
            let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
            var blocked = false, calls = 0
            owner.blocked = { blocked }
            owner.fastFailureWindow = .milliseconds(10)
            owner.authorize = { _, _, _ in
                calls += 1
                // A failed match ends after the user tried; systemCancel ends at once.
                if cause == "failure" { try? await Task.sleep(for: .milliseconds(30)) }
                return false
            }
            coordinator.activate(); owner.surfaceAppeared(); owner.visibilityChanged(true); coordinator.lock()
            let first = try XCTUnwrap(owner.approval)
            XCTAssertEqual(first.mode, .biometric, cause)
            switch cause {
            case "cancel": first.cancel()
            case "systemCancel", "failure": first.attached()
            case "blocked":
                blocked = true; owner.sessionChanged()
                XCTAssertNil(owner.approval, cause); XCTAssertTrue(owner.waitingForTouchID, cause)
                blocked = false; owner.sessionChanged()
            case "busy":
                // Another flow holds the session when the control attaches.
                coordinator.vault.busy = true; first.attached()
                try await wait { owner.approval !== first }
                XCTAssertNil(owner.approval, cause); XCTAssertTrue(owner.waitingForTouchID, cause)
                coordinator.vault.busy = false; owner.sessionChanged()
            case "inactive":
                coordinator.deactivate()
                XCTAssertNil(owner.approval, cause); XCTAssertFalse(first.request.isValid, cause)
                coordinator.activate()
            default:
                owner.visibilityChanged(false)
                XCTAssertNil(owner.approval, cause); XCTAssertFalse(first.request.isValid, cause)
                owner.visibilityChanged(true)
            }
            try await wait { owner.approval != nil && owner.approval !== first }
            let next = try XCTUnwrap(owner.approval)
            XCTAssertEqual(next.mode, .biometric, cause)
            XCTAssertFalse(owner.waitingForTouchID, cause)
            XCTAssertFalse(first.request.isValid, cause)
            XCTAssertFalse(next.request.context === first.request.context, cause)
            XCTAssertEqual(calls, ["systemCancel", "failure"].contains(cause) ? 1 : 0, cause)
            XCTAssertFalse(coordinator.vault.isUnlocked, cause)
            owner.cancel()
        }
    }

    func testSlowFailuresKeepRestartingTouchID() async throws {
        let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
        var calls = 0
        owner.fastFailureWindow = .milliseconds(10)
        owner.authorize = { _, _, _ in calls += 1; try? await Task.sleep(for: .milliseconds(30)); return false }
        coordinator.activate(); owner.surfaceAppeared(); owner.visibilityChanged(true); coordinator.lock()
        for attempt in 1...5 {
            let approval = try XCTUnwrap(owner.approval)
            XCTAssertEqual(approval.mode, .biometric, "attempt \(attempt)")
            approval.attached()
            try await wait { owner.approval !== approval && owner.approval != nil }
        }
        XCTAssertEqual(calls, 5); XCTAssertEqual(owner.approval?.mode, .biometric)
        owner.cancel()
    }

    func testFastFailureGuardFallsBackAfterThreeInARowForThisPresentationOnly() async throws {
        let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
        var calls = 0
        owner.authorize = { _, _, _ in calls += 1; return false }
        coordinator.activate(); owner.surfaceAppeared(); owner.visibilityChanged(true); coordinator.lock()
        for attempt in 1...3 {
            let approval = try XCTUnwrap(owner.approval)
            XCTAssertEqual(approval.mode, .biometric, "attempt \(attempt)")
            approval.attached()
            try await wait { owner.approval !== approval && owner.approval != nil }
        }
        XCTAssertEqual(calls, 3)
        let fallback = try XCTUnwrap(owner.approval)
        XCTAssertEqual(fallback.mode, .password, "Three fast failures in a row fall back to the password")
        owner.sessionChanged(); coordinator.activate()
        XCTAssertTrue(owner.approval === fallback, "No restart loop after the guard")
        XCTAssertTrue(owner.canUseTouchID)
        owner.useTouchID()
        XCTAssertEqual(owner.approval?.mode, .biometric, "The user can pick Touch ID again")
        for _ in 1...3 {
            let approval = try XCTUnwrap(owner.approval)
            approval.attached()
            try await wait { owner.approval !== approval && owner.approval != nil }
        }
        XCTAssertEqual(owner.approval?.mode, .password)
        coordinator.deactivate(); coordinator.activate()
        XCTAssertEqual(owner.approval?.mode, .biometric, "A new presentation starts on Touch ID")
        XCTAssertEqual(calls, 6)
        owner.cancel()
    }

    func testPasswordChoiceHoldsForThisPresentationOnly() async throws {
        for choice in ["link", "escape", "coordinator", "typing"] {
            for next in ["activation", "shown", "lock"] {
                let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
                var available = true
                owner.canAuthenticate = { _ in available }
                coordinator.activate(); owner.surfaceAppeared(); owner.visibilityChanged(true); coordinator.lock()
                XCTAssertEqual(owner.approval?.mode, .biometric)
                switch choice {
                case "link": owner.requirePassword()
                case "escape": owner.handleEscape()
                case "coordinator": coordinator.showPassword = true
                default:
                    // Typing into an existing password field, here one shown while
                    // the sensor could not evaluate, picks the password too.
                    available = false
                    owner.requirePassword(); coordinator.deactivate(); coordinator.activate()
                    available = true
                    owner.approval?.password = "public-fixture"; owner.sessionChanged()
                }
                let chosen = try XCTUnwrap(owner.approval)
                XCTAssertEqual(chosen.mode, .password, choice)
                coordinator.activate(); coordinator.activate(); owner.sessionChanged()
                owner.surfaceDisappeared(); owner.surfaceAppeared()
                XCTAssertEqual(owner.approval?.mode, .password, "\(choice): same presentation")
                switch next {
                case "activation": coordinator.deactivate(); coordinator.activate()
                case "shown": owner.visibilityChanged(false); owner.visibilityChanged(true)
                default: coordinator.lock()
                }
                XCTAssertEqual(owner.approval?.mode, .biometric, "\(choice) then \(next)")
                owner.cancel()
            }
        }
    }

    func testUnavailableOrDisabledTouchIDGoesStraightToPassword() throws {
        for condition in ["disabled", "no-sensor", "lockout"] {
            let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
            var probes = 0, calls = 0
            owner.canAuthenticate = { _ in probes += 1; return false }
            owner.authorize = { _, _, _ in calls += 1; return false }
            if condition == "disabled" { coordinator.vault.biometricEnabled = false }
            coordinator.activate(); owner.surfaceAppeared(); owner.visibilityChanged(true); coordinator.lock()
            XCTAssertEqual(owner.approval?.mode, .password, condition)
            XCTAssertFalse(owner.waitingForTouchID, condition)
            XCTAssertEqual(probes, condition == "disabled" ? 0 : 1, condition)
            owner.sessionChanged(); coordinator.activate()
            XCTAssertEqual(probes, condition == "disabled" ? 0 : 1, "\(condition): no render loop")
            XCTAssertEqual(calls, 0)
            owner.cancel()
        }
    }

    func testBlockedOrBusyWaitsOnTouchIDAndStartsWhenCleared() throws {
        for cause in ["busy", "external"] {
            for choice in ["idle", "password", "escape"] {
                let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
                var blocked = cause == "external", probes = 0
                owner.blocked = { blocked }
                owner.canAuthenticate = { _ in probes += 1; return true }
                coordinator.activate(); owner.surfaceAppeared(); owner.visibilityChanged(true)
                coordinator.vault.busy = cause == "busy"
                coordinator.lock()
                XCTAssertNil(owner.approval, "\(cause): no password placeholder")
                XCTAssertTrue(owner.waitingForTouchID, cause); XCTAssertEqual(probes, 0)
                if choice == "password" { owner.requirePassword() }
                if choice == "escape" { owner.handleEscape() }
                if choice != "idle" {
                    XCTAssertEqual(owner.approval?.mode, .password, "\(cause) \(choice)")
                    XCTAssertFalse(owner.waitingForTouchID)
                }
                coordinator.vault.busy = false; blocked = false
                owner.sessionChanged()
                if choice == "idle" {
                    XCTAssertEqual(owner.approval?.mode, .biometric); XCTAssertEqual(probes, 1)
                    XCTAssertFalse(owner.waitingForTouchID)
                } else {
                    XCTAssertEqual(owner.approval?.mode, .password); XCTAssertEqual(probes, 0)
                }
                XCTAssertFalse(coordinator.vault.isUnlocked)
                owner.cancel()
            }
        }
    }

    func testBlockedWaitOutlastsDeadline() async throws {
        let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
        var blocked = true
        owner.blocked = { blocked }; owner.lifetime = .milliseconds(50)
        coordinator.activate(); owner.surfaceAppeared(); owner.visibilityChanged(true); coordinator.lock()
        try await Task.sleep(for: .milliseconds(120))
        XCTAssertNil(owner.approval); XCTAssertTrue(owner.waitingForTouchID)
        blocked = false; owner.sessionChanged()
        XCTAssertEqual(owner.approval?.mode, .biometric)
        owner.cancel()
    }

    func testInitialActivationWhileBusyWaitsOnTouchID() throws {
        let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
        coordinator.vault.isUnlocked = false; coordinator.vault.busy = true
        owner.surfaceAppeared(); owner.visibilityChanged(true); coordinator.activate()
        XCTAssertNil(owner.approval); XCTAssertTrue(owner.waitingForTouchID)
        coordinator.vault.busy = false; coordinator.activate()
        XCTAssertEqual(owner.approval?.mode, .biometric)
        owner.cancel()
    }

    func testCoordinatorRelockRejectsLateAutomaticResult() async throws {
        let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
        var completion: CheckedContinuation<Bool, Never>?, calls = 0
        owner.authorize = { session, _, request in
            calls += 1
            let allowed = await withCheckedContinuation { completion = $0 }
            if allowed && request.isValid { session.isUnlocked = true }
            return allowed
        }
        coordinator.activate(); owner.surfaceAppeared(); owner.visibilityChanged(true); coordinator.lock()
        let pending = try XCTUnwrap(owner.approval)
        XCTAssertFalse(pending.working, "Real view must attach before evaluation")
        pending.attached(); pending.attached(); try await wait { completion != nil }
        coordinator.lock()
        XCTAssertFalse(pending.request.isValid); XCTAssertEqual(owner.approval?.mode, .biometric)
        completion?.resume(returning: true); await Task.yield()
        XCTAssertFalse(coordinator.vault.isUnlocked); XCTAssertEqual(calls, 1)
        owner.cancel()
    }

    func testNativeManualLockAutomaticallyAttachesSameContextBeforeAuthorizing() async throws {
        let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 600),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: ManualLockConsumer(coordinator: coordinator))
        window.makeKeyAndOrderFront(nil); NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps]); coordinator.activate()
        defer { owner.cancel(); window.close(); coordinator.vault.lock() }
        func control(_ view: NSView?) -> LAAuthenticationView? {
            guard let view else { return nil }
            if let control = view as? LAAuthenticationView { return control }
            return view.subviews.lazy.compactMap { control($0) }.first
        }
        var calls = 0
        owner.authorize = { _, _, request in
            calls += 1
            XCTAssertTrue(control(window.contentView)?.context === request.context)
            // Apple's control cancels any evaluation once it lays out at a size
            // its control size does not have, such as a scaled one (builds 123-125).
            let native = control(window.contentView)
            XCTAssertEqual(native?.frame.size, CGSize(width: 64, height: 64))
            XCTAssertEqual(native?.bounds.size, native?.frame.size)
            XCTAssertEqual(native.map { $0.convert($0.bounds, to: nil).size }, CGSize(width: 64, height: 64))
            return false
        }
        coordinator.lock()
        // Each fresh control attaches and evaluates by itself. Immediate failures
        // restart Touch ID until the fast-failure guard falls back to the password.
        try await wait { calls == 3 && owner.approval?.mode == .password }
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(calls, 3, "No loop after the guard")
        XCTAssertTrue(window.isVisible); XCTAssertFalse(coordinator.vault.isUnlocked)
    }

    func testNativePasswordThenTouchIDReattachesExactControl() async throws {
        let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 600),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: ManualLockConsumer(coordinator: coordinator))
        window.makeKeyAndOrderFront(nil); NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps]); coordinator.activate()
        defer { owner.cancel(); window.close(); coordinator.vault.lock() }
        func control(_ view: NSView?) -> LAAuthenticationView? {
            guard let view else { return nil }
            if let control = view as? LAAuthenticationView { return control }
            return view.subviews.lazy.compactMap { control($0) }.first
        }
        var contexts: [LAContext] = []
        owner.authorize = { _, _, request in
            let native = control(window.contentView)
            XCTAssertTrue(native?.context === request.context)
            XCTAssertEqual(native?.frame.size, CGSize(width: 64, height: 64))
            XCTAssertEqual(native.map { $0.convert($0.bounds, to: nil).size }, CGSize(width: 64, height: 64))
            contexts.append(request.context)
            // A real evaluation waits for a finger until its presentation ends.
            while request.isValid { try? await Task.sleep(for: .milliseconds(10)) }
            return false
        }
        coordinator.lock()
        try await wait { contexts.count == 1 }
        owner.requirePassword()
        try await wait { owner.approval?.mode == .password }
        XCTAssertTrue(owner.canUseTouchID)
        owner.useTouchID()
        try await wait { contexts.count == 2 }
        XCTAssertFalse(contexts[0] === contexts[1])
        XCTAssertEqual(owner.approval?.mode, .biometric)
    }

    func testPopupOwnershipClearingRestartsThroughRealDesktopConsumer() async throws {
        for exit in ["orderOut", "close"] {
            let coordinator = try manualCoordinator(), owner = coordinator.desktopUnlock
            owner.blocked = { MacPopupWindow.ownsActivation }
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 600),
                styleMask: [.titled, .closable], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = NSHostingView(rootView: MacContentView(coordinator: coordinator)
                .environment(\.scenePhase, .active))
            window.makeKeyAndOrderFront(nil)
            NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps])
            coordinator.activate()
            let popup = MacPopupWindow.make(width: 360, delegate: nil, rootView: Text("Public request"))
            MacPopupWindow.present(popup)
            var calls = 0
            owner.authorize = { _, _, _ in calls += 1; return false }
            coordinator.lock()
            try await wait { owner.waitingForTouchID && owner.approval == nil }
            XCTAssertEqual(calls, 0, exit)
            if exit == "close" { popup.close() } else { popup.orderOut(nil) }
            XCTAssertFalse(MacPopupWindow.ownsActivation, exit)
            try await wait { calls >= 1 }
            XCTAssertFalse(coordinator.vault.isUnlocked, exit)
            popup.close(); owner.cancel(); window.close(); owner.cancel()
        }
    }

    private struct ManualLockConsumer: View {
        let coordinator: MacVaultCoordinator
        var body: some View {
            Group {
                if coordinator.vault.isUnlocked { Text("Public unlocked fixture") }
                else { MacLockScreen(vault: coordinator.vault, coordinator: coordinator) }
            }
            .background(DesktopUnlockSurface(visibility: coordinator.desktopUnlock.visibilityChanged,
                escape: coordinator.desktopUnlock.handleEscape))
            .onChange(of: coordinator.vault.isUnlocked) { coordinator.desktopUnlock.sessionChanged() }
        }
    }

    private func manualCoordinator() throws -> MacVaultCoordinator {
        let vault = try fixture()
        vault.biometricEnabled = true; vault.isUnlocked = true
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false, desktopActivationEnabled: true)
        coordinator.desktopUnlock.record = { _ in }; coordinator.desktopUnlock.canAuthenticate = { _ in true }
        coordinator.desktopUnlock.blocked = { false }
        return coordinator
    }

    private func show(_ owner: DesktopUnlock, biometric: Bool) {
        owner.vault.biometricEnabled = biometric
        owner.activate(automatically: biometric); owner.surfaceAppeared(); owner.visibilityChanged(true)
    }
    private func wait(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while !condition(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(condition(), "Public desktop lifecycle timed out")
    }
    private func fixture() throws -> VaultSession {
        let vault = isolatedVaultSession()
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": []]), syncedAt: .now)
        return vault
    }
}
