import AppKit
import SwiftUI
import XCTest
@testable import Vault
@testable import VaultCore

@MainActor final class ChromeActivationTests: XCTestCase {
    func testRequestActivationDoesNotActivateDesktopThroughAnyConsumer() async throws {
        for backgroundLaunch in [false, true] {
            let vault = isolatedVaultSession()
            vault.biometricEnabled = true
            vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
                kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
                encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
                sync: Data("{\"ciphers\":[]}".utf8), syncedAt: .now)
            let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: backgroundLaunch,
                desktopActivationEnabled: true)
            coordinator.desktopUnlock.canAuthenticate = { _ in XCTFail("Request activation probed desktop biometrics"); return true }
            coordinator.desktopUnlock.record = { _ in }
            let panel = AccessRequestPanel()
            panel.startsAuthentication = false
            let approval = SSHApproval(biometric: false, authorize: { _, _ in false }, revoke: { _ in })
            defer { panel.close(); coordinator.desktopUnlock.cancel() }
            XCTAssertTrue(panel.show(.init(requester: .chrome, title: "Public browser request"), approval: approval))
            XCTAssertTrue(MacPopupWindow.ownsActivation)

            // These are the actual SwiftUI onAppear/phase/notification/busy consumers,
            // mounted after the popup to reproduce the retained desktop ordering.
            let host = NSHostingView(rootView: MacContentView(coordinator: coordinator).environment(\.scenePhase, .active))
            host.frame = NSRect(x: 0, y: 0, width: 900, height: 600)
            host.layoutSubtreeIfNeeded()
            NotificationCenter.default.post(name: NSApplication.didBecomeActiveNotification, object: NSApp)
            vault.busy = true; await Task.yield(); vault.busy = false
            coordinator.activate() // Same central entry also used by subsequent phase changes.
            coordinator.desktopActivated()
            try await Task.sleep(for: .milliseconds(80))
            XCTAssertEqual(coordinator.browserLaunchSuppressed, backgroundLaunch)
            XCTAssertFalse(coordinator.desktopUnlock.active)
            XCTAssertNil(coordinator.desktopUnlock.approval)
            XCTAssertNil(approval.result)

            // Explicit Dock/Open Vault is desktop intent; it must still work while
            // the request exists, without starting a competing biometric evaluation.
            coordinator.reopen()
            XCTAssertFalse(coordinator.browserLaunchSuppressed)
            XCTAssertTrue(coordinator.desktopUnlock.active)
            XCTAssertNotEqual(coordinator.desktopUnlock.approval?.mode, .biometric)
            XCTAssertNil(approval.result)
            panel.close(); coordinator.desktopUnlock.cancel()
            _ = host // Keep the consumer mounted through all assertions.
        }
    }

    func testIndependentBrowserKeepsDesktopBehindOrHidden() async throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let peer = Process(), peerInput = Pipe(), peerOutput = Pipe()
        peer.executableURL = root.appendingPathComponent(".build-vm-mac/ChromeFocusPeer.app/Contents/MacOS/ChromeFocusPeer")
        peer.standardInput = peerInput; peer.standardOutput = peerOutput; peer.standardError = FileHandle.nullDevice
        try peer.run()
        defer { try? peerInput.fileHandleForWriting.close(); if peer.isRunning { peer.terminate() }; peer.waitUntilExit() }
        let browserID = try await Task.detached {
            var descriptor = pollfd(fd: peerOutput.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
            guard poll(&descriptor, 1, 5_000) == 1,
                  let id = Int(String(decoding: peerOutput.fileHandleForReading.availableData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)) else {
                throw CocoaError(.fileReadUnknown)
            }
            return id
        }.value
        let vault = isolatedVaultSession()
        vault.isUnlocked = true
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false, desktopActivationEnabled: true)
        coordinator.desktopUnlock.canAuthenticate = { _ in XCTFail("Browser popup must not probe desktop authentication"); return false }
        let desktop = NSWindow(contentRect: NSRect(x: 40, y: 80, width: 900, height: 600),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        desktop.isReleasedWhenClosed = false
        desktop.contentView = NSHostingView(rootView: MacContentView(coordinator: coordinator).environment(\.scenePhase, .active))
        defer { desktop.orderOut(nil); desktop.contentView = nil; coordinator.desktopUnlock.cancel(); NSApp.unhideWithoutActivation() }
        let panel = AccessRequestPanel()
        panel.startsAuthentication = false
        defer { panel.close() }
        for state in ["visible", "ordered-out", "closed", "app-hidden"] {
            vault.isUnlocked = true
            NSApp.unhideWithoutActivation()
            desktop.makeKeyAndOrderFront(nil); NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps])
            coordinator.reopen()
            try await Task.sleep(for: .milliseconds(300))
            switch state {
            case "ordered-out": desktop.orderOut(nil)
            case "closed": desktop.close()
            case "app-hidden": NSApp.hide(nil); try await wait { NSApp.isHidden && !desktop.isVisible }
            default: break
            }
            try peerInput.fileHandleForWriting.write(contentsOf: Data("activate\n".utf8))
            // Window-server ownership can change before AppKit delivers Vault's
            // resignation. Finish the real app switch before seeding the browser
            // session, or its pending notification can lock that new fixture state.
            try await wait {
                NSWorkspace.shared.frontmostApplication?.processIdentifier == peer.processIdentifier && !NSApp.isActive
            }
            coordinator.deactivate()
            coordinator.policy = .appSwitch
            // A browser may already own an unlocked session while its desktop
            // is hidden/closed. The presentation must not mutate that session.
            vault.isUnlocked = true
            XCTAssertTrue(vault.isUnlocked)
            var revealedHiddenDesktop = false
            let visibility = desktop.observe(\.isVisible, options: [.new]) { window, _ in
                MainActor.assumeIsolated { if state != "visible", window.isVisible { revealedHiddenDesktop = true } }
            }
            let approval = SSHApproval(biometric: false, authorize: { _, _ in false }, revoke: { _ in })
            XCTAssertTrue(panel.show(.init(requester: .chrome, title: "Unlock Vault for Chrome"), approval: approval))
            try await Task.sleep(for: .milliseconds(400))
            let requestWindow = try XCTUnwrap(NSApp.windows.first { $0.isVisible && $0 is NSPanel })
            NotificationCenter.default.post(name: NSApplication.didBecomeActiveNotification, object: NSApp)
            vault.busy = true; await Task.yield(); vault.busy = false
            coordinator.activate(); coordinator.desktopActivated()
            try await Task.sleep(for: .milliseconds(60))
            XCTAssertFalse(coordinator.desktopUnlock.active, state)
            XCTAssertTrue(vault.isUnlocked, "Request presentation must preserve the browser session: \(state)")
            XCTAssertNil(coordinator.desktopUnlock.approval, state)
            XCTAssertEqual(NSWorkspace.shared.frontmostApplication?.processIdentifier, peer.processIdentifier, state)
            XCTAssertEqual(desktop.isVisible, state == "visible", state)
            XCTAssertFalse(revealedHiddenDesktop, "A hidden desktop must not flash visible during request presentation")
            visibility.invalidate()
            let windows = CGWindowListCopyWindowInfo(.optionOnScreenOnly, kCGNullWindowID) as? [[String: Any]] ?? []
            let ids = windows.compactMap { $0[kCGWindowNumber as String] as? Int }
            let popupIndex = try XCTUnwrap(ids.firstIndex(of: requestWindow.windowNumber))
            let browserIndex = try XCTUnwrap(ids.firstIndex(of: browserID))
            XCTAssertLessThan(popupIndex, browserIndex, state)
            if state == "visible" { XCTAssertLessThan(browserIndex, try XCTUnwrap(ids.firstIndex(of: desktop.windowNumber)), state) }
            else { XCTAssertFalse(ids.contains(desktop.windowNumber), state) }
            print("VAULT_CHROME_FOCUS|\(state)|popup-before-browser|main-visible=\(desktop.isVisible)|desktop-owner-inactive")
            panel.close()
            try await Task.sleep(for: .milliseconds(300))
            XCTAssertTrue(vault.isUnlocked, "Closing the request must not apply desktop app-switch lock: \(state)")
            NSApp.unhideWithoutActivation()
            desktop.makeKeyAndOrderFront(nil); NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps]); coordinator.reopen()
            XCTAssertTrue(desktop.isVisible); XCTAssertFalse(coordinator.browserLaunchSuppressed)
        }
        // Leave only our own test host foreground; the real suppressed SwiftUI
        // scene's Dock/reopen behavior is checked in the separate demo launch.
        NSApp.unhideWithoutActivation()
        try await Task.sleep(for: .milliseconds(300))
        NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps])
        try await Task.sleep(for: .milliseconds(300))
    }

    private func wait(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while !condition(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(condition(), "Public native window ordering timed out")
    }

    func testRequestWindowIsKeyOnlyAndPreservesMainVisibility() async throws {
        let desktop = NSWindow(contentRect: NSRect(x: 20, y: 20, width: 600, height: 400),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        desktop.isReleasedWhenClosed = false
        defer { desktop.orderOut(nil) }
        for hidden in [false, true] {
            if hidden { desktop.orderOut(nil) } else { desktop.makeKeyAndOrderFront(nil) }
            let panel = MacPopupWindow.make(width: 360, delegate: nil, rootView: Text("Public fixture"))
            defer { panel.orderOut(nil) }
            MacPopupWindow.present(panel)
            try await Task.sleep(for: .milliseconds(30))
            XCTAssertTrue(panel is NSPanel)
            XCTAssertTrue(panel.styleMask.contains(.nonactivatingPanel))
            XCTAssertTrue(panel.canBecomeKey); XCTAssertFalse(panel.canBecomeMain)
            XCTAssertEqual(panel.level, .floating)
            XCTAssertEqual(desktop.isVisible, !hidden)
            XCTAssertTrue(MacPopupWindow.ownsActivation)
            panel.orderOut(nil)
            XCTAssertFalse(MacPopupWindow.ownsActivation)
        }
    }
}
