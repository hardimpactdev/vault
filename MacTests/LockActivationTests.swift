import AppKit
import BitwardenSdk
import LocalAuthentication
import SwiftUI
import XCTest
@testable import Vault
@testable import VaultCore

/// Build 134 (2026-11-11): with Vault's locked window open behind Chrome, a
/// closing passkey panel activated the lock screen, which started a Touch ID
/// prompt in an app that was not active. Nobody could answer it, so it held the
/// vault "unlocking" for 55 s at a time. The next passkey request joined that
/// unlock and showed the master password instead of Touch ID.
///
/// Sensor stand-in: `waitingSensor` waits like a sensor nobody touches until its
/// context is invalidated, and never succeeds.
@MainActor final class LockActivationTests: XCTestCase {
    private var pipes: [Pipe] = []

    override func tearDown() async throws {
        for pipe in pipes { try? pipe.fileHandleForWriting.close(); try? pipe.fileHandleForReading.close() }
        pipes = []
        NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps])
    }

    private let waitingSensor: @Sendable (LAContext?, String, @Sendable (Bool) -> Void) throws -> String? = { context, reason, evaluation in
        guard let context else { throw LAError(.notInteractive) }
        evaluation(true)
        defer { evaluation(false) }
        try DemoSensor.evaluate(context, policy: .deviceOwnerAuthenticationWithBiometrics, reason: reason)
        return nil
    }

    private func lockedVault() -> VaultSession {
        let vault = isolatedVaultSession()
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try! JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": []]),
            syncedAt: .now)
        vault.biometricEnabled = true
        vault.readUnlockKey = waitingSensor
        return vault
    }

    /// The production window, open and visible, with scene phase active (a
    /// window's phase does not prove that Vault is the active app).
    private func desktop(_ vault: VaultSession, active: @escaping () -> Bool) -> (MacVaultCoordinator, NSWindow) {
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false, desktopActivationEnabled: true)
        coordinator.applicationIsActive = active
        coordinator.desktopUnlock.record = { _ in }
        coordinator.desktopUnlock.canAuthenticate = { _ in true }
        coordinator.desktopUnlock.blocked = { MacPopupWindow.ownsActivation }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 600),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: MacContentView(coordinator: coordinator)
            .environment(\.scenePhase, .active))
        window.orderFront(nil)
        return (coordinator, window)
    }

    private func close(_ coordinator: MacVaultCoordinator, _ window: NSWindow) {
        coordinator.desktopUnlock.cancel()
        window.contentView = nil; window.orderOut(nil)
        coordinator.desktopUnlock.cancel()
    }

    private func wait(_ label: String, seconds: Double = 3, _ predicate: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .milliseconds(Int(seconds * 1000)))
        while !predicate(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(predicate(), label)
    }

    private func assertIdle(_ coordinator: MacVaultCoordinator, _ label: String) {
        XCTAssertFalse(coordinator.desktopUnlock.active, label)
        XCTAssertNil(coordinator.desktopUnlock.approval, label)
        XCTAssertFalse(coordinator.vault.isUnlocking, label)
    }

    // MARK: Lock screen

    func testInactiveAppNeverStartsLockScreenTouchID() async throws {
        let vault = lockedVault()
        var active = false
        let (coordinator, window) = desktop(vault, active: { active })
        defer { close(coordinator, window) }
        XCTAssertTrue(window.isVisible)
        // Every trigger that used to start the prompt behind another app.
        coordinator.activate()
        NotificationCenter.default.post(name: MacPopupWindow.activationChanged, object: nil)
        vault.busy = true; await Task.yield(); vault.busy = false
        coordinator.desktopActivated()
        try await Task.sleep(for: .milliseconds(300))
        assertIdle(coordinator, "Not the active app: no lock-screen Touch ID")

        // Becoming the active app starts Touch ID by itself.
        active = true
        NotificationCenter.default.post(name: NSApplication.didBecomeActiveNotification, object: NSApp)
        try await wait("Active app: Touch ID starts") { coordinator.desktopUnlock.approval?.mode == .biometric }
        try await wait("The waiting sensor holds the unlock") { vault.isUnlocking }

        // Switching away stops it; back again starts it.
        active = false
        NotificationCenter.default.post(name: NSApplication.didResignActiveNotification, object: NSApp)
        try await wait("Resign: no approval, not unlocking") {
            coordinator.desktopUnlock.approval == nil && !vault.isUnlocking
        }
        NotificationCenter.default.post(name: MacPopupWindow.activationChanged, object: nil)
        try await Task.sleep(for: .milliseconds(200))
        assertIdle(coordinator, "A popup change while inactive starts nothing")
        active = true
        NotificationCenter.default.post(name: NSApplication.didBecomeActiveNotification, object: NSApp)
        try await wait("Back: Touch ID again") { coordinator.desktopUnlock.approval?.mode == .biometric }
    }

    func testDockReopenStartsTouchIDEvenBeforeActivationArrives() async throws {
        let vault = lockedVault()
        let (coordinator, window) = desktop(vault, active: { false })
        defer { close(coordinator, window) }
        coordinator.reopen()
        try await wait("Desktop intent starts Touch ID") { coordinator.desktopUnlock.approval?.mode == .biometric }
    }

    /// The real Chrome passkey panel opens and closes while Vault is not active.
    func testPopupOpenAndCloseWhileInactiveLeavesNoDesktopApproval() async throws {
        let vault = lockedVault()
        let (coordinator, window) = desktop(vault, active: { false })
        defer { close(coordinator, window) }
        for round in 1...3 {
            let controller = passkeyController(vault)
            controller.authenticateRequest = { _, _, _ in false }
            controller.showWindow()
            XCTAssertTrue(MacPopupWindow.ownsActivation, "round \(round)")
            controller.finish()
            XCTAssertFalse(MacPopupWindow.ownsActivation, "round \(round)")
            try await Task.sleep(for: .milliseconds(300))
            assertIdle(coordinator, "Panel \(round) closed while Vault is not active")
        }
    }

    /// While Vault is the active app, a popup that closes hands Touch ID back to the lock screen.
    func testPopupClosingWhileActiveResumesLockScreenTouchID() async throws {
        let vault = lockedVault()
        let (coordinator, window) = desktop(vault, active: { true })
        defer { close(coordinator, window) }
        coordinator.activate()
        try await wait("Active: Touch ID") { coordinator.desktopUnlock.approval?.mode == .biometric }
        let popup = MacPopupWindow.make(width: 360, delegate: nil, rootView: Text("Public request"))
        MacPopupWindow.present(popup)
        try await wait("The popup owns the sensor") {
            coordinator.desktopUnlock.approval == nil && coordinator.desktopUnlock.waitingForTouchID
        }
        popup.close()
        try await wait("Closed: Touch ID again") { coordinator.desktopUnlock.approval?.mode == .biometric }
    }

    /// Vault is active and its lock screen listens for Touch ID, which holds the
    /// vault busy. An SSH request still shows its panel with Touch ID; the panel
    /// takes the sensor over, and the lock screen listens again once it closes.
    func testSSHRequestTakesTheSensorFromAListeningLockScreen() async throws {
        let vault = lockedVault()
        let (coordinator, window) = desktop(vault, active: { true })
        defer { close(coordinator, window) }
        let panel = AccessRequestPanel()
        coordinator.desktopUnlock.blocked = { panel.request != nil || MacPopupWindow.ownsActivation }
        coordinator.activate()
        try await wait("Lock screen listens") { coordinator.desktopUnlock.approval?.mode == .biometric && vault.isUnlocking }
        let agent = MacSSHAgent()
        agent.session = vault; agent.panel = panel; agent.desktopUnlock = coordinator.desktopUnlock
        agent.history = AccessHistory(defaults: nil); agent.canAuthenticate = { _ in true }
        agent.requester = { _ in AccessRequester(name: "Terminal", chain: ["ssh"], destination: nil, guessed: false) }
        let handled = Task { await agent.handle(.init(id: 7, kind: "unlock", cipher_id: nil, process: "ssh", forwarding: false)) }
        try await wait("The SSH panel shows Touch ID") { panel.approval?.mode == .biometric }
        try await wait("The lock screen let go of the sensor") { coordinator.desktopUnlock.approval == nil }
        try await wait("The SSH panel's own Touch ID runs") { vault.isUnlocking && panel.approval?.authenticating == true }
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(panel.approval?.mode, .biometric, "Never the password because the vault was busy")
        panel.approval?.cancel()
        let allowed = await handled.value
        XCTAssertFalse(allowed)
        try await wait("Closed: the lock screen listens again") { coordinator.desktopUnlock.approval?.mode == .biometric }
    }

    /// A non-panel browser unlock (`AccessRequestPanel`) arriving while the lock
    /// screen listens for Touch ID also retires the lock screen immediately instead
    /// of waiting 55 s on `vault.busy`, and hands Touch ID back when closed.
    func testBrowserUnlockPanelTakesTheSensorFromAListeningLockScreen() async throws {
        let vault = lockedVault()
        let (coordinator, window) = desktop(vault, active: { true })
        defer { close(coordinator, window) }
        let (controller, panel) = accessController(vault)
        panel.present = { MacPopupWindow.present($0) }
        panel.startsAuthentication = true
        controller.desktopUnlock = coordinator.desktopUnlock
        coordinator.desktopUnlock.blocked = { panel.request != nil || MacPopupWindow.ownsActivation }
        coordinator.activate()
        try await wait("Lock screen listens") { coordinator.desktopUnlock.approval?.mode == .biometric && vault.isUnlocking }
        let handled = Task { await controller.unlock() }
        try await wait("Browser unlock panel shows Touch ID right away") { panel.approval?.mode == .biometric }
        try await wait("The lock screen yielded the sensor") { coordinator.desktopUnlock.approval == nil }
        try await wait("The browser panel's own Touch ID runs") { vault.isUnlocking && panel.approval?.authenticating == true }
        panel.cancel()
        await handled.value
        try await wait("Closed: the lock screen listens again") { coordinator.desktopUnlock.approval?.mode == .biometric }
    }

    /// Only a real lock ends other requests.
    func testCancellingAnUncommittedUnlockLeavesOtherRequestsAlone() async throws {
        let vault = lockedVault()
        let other = VaultUnlockRequest()
        vault.observeLock(for: other)
        var lockNotices = 0
        vault.sshStateChanged = { lockNotices += 1 }
        let attempt = VaultUnlockRequest()
        let pending = Task { await vault.unlock(password: nil, request: attempt) }
        try await wait("The attempt waits on the sensor") { vault.isUnlocking }
        vault.cancelUnlock(attempt)
        let allowed = await pending.value
        XCTAssertFalse(allowed); XCTAssertFalse(vault.isUnlocked); XCTAssertFalse(vault.busy)
        XCTAssertTrue(other.isValid, "Another request survives")
        XCTAssertEqual(lockNotices, 0, "No lock happened")

        let committed = VaultUnlockRequest()
        let unlocked = await vault.unlock(password: TEST_PASSWORD, request: committed)
        XCTAssertTrue(unlocked); XCTAssertTrue(vault.isUnlocked)
        vault.cancelUnlock(committed)
        XCTAssertTrue(vault.isUnlocked, "A late cancel cannot revoke a committed unlock")
        XCTAssertTrue(other.isValid)
        vault.lock()
        XCTAssertFalse(other.isValid, "A real lock ends observers")
    }

    // MARK: Browser requests during another unlock

    private func passkeyController(_ vault: VaultSession) -> ChromeFillController {
        let input = Pipe(), output = Pipe()
        pipes += [input, output]
        let controller = ChromeFillController(connection: .chromeFixture,
            input: input.fileHandleForReading, output: output.fileHandleForWriting,
            vault: vault, noteActivity: {}, presentWindow: { _ in XCTFail("Second panel") }) {}
        let panel = ChromePanelState(windowID: 4, tabID: 7, revision: 1, left: 100, top: 50,
                                     width: 1000, height: 800, contentInset: 88, visible: true)
        controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com/login",
            mode: "passkey-get", recentItemID: nil, choose: false, allowUnlock: true,
            passkeyOptions: #"{"publicKey":{"rpId":"example.com","challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}}"#,
            panel: panel)
        controller.passkeyPanel.browserIsFrontmost = { _ in true }
        controller.passkeyPanel.update(panel)
        controller.canAuthenticate = { _ in true }
        controller.loadPasskeys = { _ in [] }
        return controller
    }

    private func accessController(_ vault: VaultSession) -> (ChromeFillController, AccessRequestPanel) {
        let input = Pipe(), output = Pipe(), panel = AccessRequestPanel()
        pipes += [input, output]
        panel.present = { _ in }; panel.startsAuthentication = false
        let controller = ChromeFillController(connection: .chromeFixture,
            input: input.fileHandleForReading, output: output.fileHandleForWriting,
            vault: vault, noteActivity: {}, presentWindow: { _ in }) {}
        controller.authenticationPanel = panel
        controller.canAuthenticate = { _ in true }
        controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com/login",
            mode: "list-login", recentItemID: nil, choose: true, allowUnlock: true)
        return (controller, panel)
    }

    /// Another unlock (the lock screen's, an SSH panel's) waits on the sensor.
    private func startOtherUnlock(_ vault: VaultSession) async throws -> VaultUnlockRequest {
        let other = VaultUnlockRequest()
        Task { await vault.unlock(password: nil, request: other) }
        try await wait("The other unlock is in flight") { vault.isUnlocking }
        return other
    }

    private enum Path: CaseIterable { case passkeyPanel, accessPanel }

    /// The other unlock ends without unlocking (its prompt is cancelled, as the
    /// panel's appearance cancels the lock screen's). The request still offers Touch ID.
    func testRequestDuringAnUnlockThatFailsGetsTouchID() async throws {
        for path in Path.allCases {
            let vault = lockedVault()
            var calls: [String?] = []
            var holds: [CheckedContinuation<Bool, Never>] = []
            let hold: (VaultSession, String?, VaultUnlockRequest) async -> Bool = { _, password, _ in
                calls.append(password)
                return await withCheckedContinuation { holds.append($0) }
            }
            let controller: ChromeFillController
            var mode: () -> SSHApproval.Mode?
            switch path {
            case .passkeyPanel:
                controller = passkeyController(vault)
                controller.showWindow()
                mode = { controller.activeApproval?.mode }
            case .accessPanel:
                let (access, panel) = accessController(vault)
                controller = access
                mode = { panel.approval?.mode }
            }
            controller.authenticateRequest = hold
            let other = try await startOtherUnlock(vault)
            let pending = Task { await controller.unlock() }
            try await Task.sleep(for: .milliseconds(100))
            XCTAssertNil(mode(), "\(path): waits while the other unlock runs")
            other.invalidate()
            try await wait("\(path): Touch ID, not the password") { mode() == .biometric }
            if path == .accessPanel, let approval = (controller.authenticationPanel.approval) { approval.attached() }
            try await wait("\(path): the Touch ID attempt runs") { calls == [nil] }
            controller.finish()
            for continuation in holds { continuation.resume(returning: false) }
            await pending.value
        }
    }

    /// The other unlock succeeds: no prompt at all.
    func testRequestDuringAnUnlockThatSucceedsNeedsNoPrompt() async throws {
        let sdk = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        sdk.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        try await sdk.platform().loadFlags(flags: ["pm-34500-strict-cipher-decryption": true])
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await sdk.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY),
            method: .masterPasswordUnlock(password: TEST_PASSWORD, masterPasswordUnlock:
                MasterPasswordUnlockData(kdf: kdf, masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)),
            upgradeToken: nil))
        let userKey = try await sdk.crypto().getUserEncryptionKey()
        for path in Path.allCases {
            let vault = lockedVault()
            let entered = expectation(description: "\(path): other unlock entered")
            let release = DispatchSemaphore(value: 0)
            vault.readUnlockKey = { _, _, evaluation in
                evaluation(true)
                defer { evaluation(false) }
                entered.fulfill()
                release.wait()
                return userKey
            }
            var calls = 0
            let controller: ChromeFillController
            var shown: () -> Bool
            switch path {
            case .passkeyPanel:
                controller = passkeyController(vault)
                controller.showWindow()
                shown = { controller.activeApproval != nil }
            case .accessPanel:
                let (access, panel) = accessController(vault)
                controller = access
                shown = { panel.approval != nil }
            }
            controller.authenticateRequest = { _, _, _ in calls += 1; return false }
            let otherRequest = VaultUnlockRequest()
            let other = Task { await vault.unlock(request: otherRequest) }
            await fulfillment(of: [entered], timeout: 2)
            XCTAssertTrue(vault.isUnlocking, "\(path): the other unlock is in flight")
            let pending = Task { await controller.unlock() }
            try await Task.sleep(for: .milliseconds(100))
            XCTAssertFalse(shown(), "\(path): waits silently while the other unlock runs")
            release.signal()
            let unlocked = await other.value
            XCTAssertTrue(unlocked, "\(path): fixture unlock")
            await pending.value
            XCTAssertFalse(shown(), "\(path): no prompt")
            XCTAssertEqual(calls, 0, "\(path): no authentication")
            controller.finish()
            vault.lock()
        }
    }

    /// The password shows only when the sensor cannot evaluate or the user picked it.
    func testPasswordOnlyWhenTouchIDImpossibleOrChosen() async throws {
        for path in Path.allCases {
            for reason in ["no sensor", "disabled"] {
                let vault = lockedVault()
                let controller: ChromeFillController
                var mode: () -> SSHApproval.Mode?
                switch path {
                case .passkeyPanel:
                    controller = passkeyController(vault)
                    controller.showWindow()
                    mode = { controller.activeApproval?.mode }
                case .accessPanel:
                    let (access, panel) = accessController(vault)
                    controller = access
                    mode = { panel.approval?.mode }
                }
                if reason == "no sensor" { controller.canAuthenticate = { _ in false } } else { vault.biometricEnabled = false }
                controller.authenticateRequest = { _, _, _ in false }
                let other = try await startOtherUnlock(vault)
                let pending = Task { await controller.unlock() }
                other.invalidate()
                try await wait("\(path), \(reason): password") { mode() == .password }
                controller.finish(); await pending.value
            }
        }
        // Chosen in the passkey panel: the password for this presentation only.
        let vault = lockedVault()
        let controller = passkeyController(vault)
        var holds: [CheckedContinuation<Bool, Never>] = []
        controller.authenticateRequest = { _, _, _ in await withCheckedContinuation { holds.append($0) } }
        controller.showWindow()
        let pending = Task { await controller.unlock() }
        try await wait("Touch ID first") { controller.activeApproval?.mode == .biometric }
        controller.passkeyPassword()
        try await wait("Picked: password") { controller.activeApproval?.mode == .password }
        controller.finish()
        for continuation in holds { continuation.resume(returning: false) }
        await pending.value
    }
}
