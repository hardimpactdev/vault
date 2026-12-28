import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI
import XCTest
@testable import Vault
@testable import VaultCore

/// Regressions for automatic lock-screen startup. Authorization
/// is intercepted at the SDK boundary; this does not claim physical Touch ID.
@MainActor final class LockScreenStartupInvestigationTests: XCTestCase {
    func testMainWindowLockAndReopenStartWithoutClickingFingerprint() async throws {
        let vault = isolatedVaultSession()
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try JSONSerialization.data(withJSONObject: ["ciphers": []]), syncedAt: .now)
        vault.biometricEnabled = true
        vault.isUnlocked = true
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false,
            automaticSyncEnabled: false, desktopActivationEnabled: true)
        let owner = coordinator.desktopUnlock
        owner.canAuthenticate = { _ in true }
        owner.blocked = { false }
        owner.record = { _ in }
        var calls = 0
        var contexts: [LAContext] = []
        owner.authorize = { _, password, request in
            XCTAssertNil(password)
            calls += 1; contexts.append(request.context)
            // A real evaluation waits for a finger until its presentation ends.
            // An immediate failure would restart Touch ID on a fresh context.
            while request.isValid { try? await Task.sleep(for: .milliseconds(10)) }
            return false
        }
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 640),
            styleMask: [.titled, .closable, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: MacContentView(coordinator: coordinator)
            .environment(\.scenePhase, .active))
        window.makeKeyAndOrderFront(nil)
        NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps])
        coordinator.activate()
        defer { owner.cancel(); window.contentView = nil; window.close(); vault.lock() }

        coordinator.lock()
        try await wait { calls == 1 }
        print("LOCK_STARTUP|manual-lock|authorization-calls=\(calls)")
        window.orderOut(nil)
        try await wait { !owner.visible }
        coordinator.reopen()
        window.makeKeyAndOrderFront(nil)
        try await wait { calls == 2 }
        print("LOCK_STARTUP|reopen|authorization-calls=\(calls)")
        XCTAssertEqual(contexts.count, 2)
        if contexts.count == 2 { XCTAssertFalse(contexts[0] === contexts[1]) }
        coordinator.deactivate()
        coordinator.activate()
        try await wait { calls == 3 }
        XCTAssertEqual(contexts.count, 3)
    }

    func testHiddenNativeAttachmentStartsOnPresentationExactlyOnce() async throws {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 200, height: 120),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let root = NSView(frame: NSRect(x: 0, y: 0, width: 200, height: 120))
        window.contentView = root
        var calls = 0
        let host = EmbeddedSSHAuthentication.AuthenticationHost(authenticationContext: LAContext(), attached: { calls += 1 })
        host.frame = NSRect(x: 10, y: 10, width: 30, height: 30)
        root.addSubview(host)
        root.layoutSubtreeIfNeeded()
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(calls, 0)
        defer { host.dismantle(); window.contentView = nil; window.close() }
        // No forced layout: presentation itself must release native readiness.
        window.orderFront(nil)
        try await wait { calls == 1 }
        window.makeKeyAndOrderFront(nil)
        host.needsLayout = true; host.layoutSubtreeIfNeeded()
        window.orderOut(nil); window.makeKeyAndOrderFront(nil)
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(calls, 1, "Visibility and layout must not repeat an attachment")
        print("LOCK_STARTUP|hidden-then-shown|attachment-calls=\(calls)")
    }

    private func wait(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(4))
        while !condition(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(condition(), "Lock-screen automatic startup did not reach authorization")
    }
}
