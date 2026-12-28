import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI
import XCTest
@testable import Vault
@testable import VaultCore

@MainActor final class EmbeddedAuthenticationTests: XCTestCase {
    func testOverlappingNativeHostsRetireOutgoingControlBeforeIncomingAttachment() async throws {
        let window = makeWindow()
        defer { window.contentView = nil; window.close() }
        let root = try XCTUnwrap(window.contentView)
        let first = EmbeddedSSHAuthentication.AuthenticationHost(authenticationContext: LAContext(), attached: {})
        first.frame = NSRect(x: 0, y: 0, width: 32, height: 32)
        root.addSubview(first)
        window.orderFrontRegardless()
        try await wait { controls(in: root).count == 1 }
        let outgoing = try XCTUnwrap(controls(in: first).first)
        var attached = false
        let next = EmbeddedSSHAuthentication.AuthenticationHost(authenticationContext: LAContext(), attached: {
            XCTAssertNil(outgoing.window, "Old native control must be detached before the new request starts")
            XCTAssertEqual(self.controls(in: root).count, 1)
            attached = true
        })
        next.frame = first.frame
        root.addSubview(next)
        try await wait { attached }
        XCTAssertNil(outgoing.superview)
        XCTAssertEqual(controls(in: root).count, 1)
        // Retain and lay out the outgoing host, as a SwiftUI transition can do.
        first.layoutSubtreeIfNeeded()
        await Task.yield()
        XCTAssertEqual(controls(in: root).count, 1)
    }

    /// On Touch ID hardware a window that stays still for about a second gets its
    /// control reported as covered, and the fingerprint flickers (build 133). The
    /// host keeps one near-invisible layer animating under the control.
    func testLiveControlKeepsItsWindowAnimatingUntilRetired() async throws {
        let window = makeWindow()
        defer { window.contentView = nil; window.close() }
        let root = try XCTUnwrap(window.contentView)
        let host = EmbeddedSSHAuthentication.AuthenticationHost(authenticationContext: LAContext(), attached: {})
        host.frame = NSRect(x: 0, y: 0, width: 32, height: 32)
        root.addSubview(host); window.orderFrontRegardless()
        try await wait { self.controls(in: host).count == 1 }
        let control = try XCTUnwrap(controls(in: host).first)
        let layer = try XCTUnwrap(host.keepAliveLayerForTesting)
        let key = EmbeddedSSHAuthentication.AuthenticationHost.keepAliveKey
        let animation = try XCTUnwrap(layer.animation(forKey: key))
        XCTAssertEqual(animation.repeatCount, .infinity)
        XCTAssertLessThanOrEqual(layer.opacity, 0.02, "The layer must not be visible")
        // Under the control: nothing may sit above Apple's occlusion detector.
        let pulse = try XCTUnwrap(host.subviews.firstIndex { $0.layer === layer })
        XCTAssertLessThan(pulse, try XCTUnwrap(host.subviews.firstIndex(of: control)))
        // A later layout or window event must not stack a second animation.
        host.layoutSubtreeIfNeeded()
        XCTAssertEqual(layer.animationKeys(), [key])
        host.dismantle()
        XCTAssertNil(host.keepAliveLayerForTesting)
        XCTAssertNil(layer.animation(forKey: key))
    }

    func testContextUpdateRejectsQueuedOldAttachmentAndDelayedNativeEvent() async throws {
        let window = makeWindow()
        defer { window.contentView = nil; window.close() }
        let root = try XCTUnwrap(window.contentView)
        let oldContext = LAContext(), currentContext = LAContext()
        var oldCalls = 0, currentCalls = 0
        let host = EmbeddedSSHAuthentication.AuthenticationHost(authenticationContext: oldContext,
            attached: { oldCalls += 1 })
        host.frame = NSRect(x: 0, y: 0, width: 32, height: 32)
        root.addSubview(host); window.orderFrontRegardless()
        let outgoing = try XCTUnwrap(controls(in: host).first)
        // Replace before the queued attachment runs; updateNSView uses this path.
        host.update(authenticationContext: currentContext, isCurrent: { true }, attached: { currentCalls += 1 })
        try await wait { currentCalls == 1 }
        XCTAssertEqual(oldCalls, 0)
        XCTAssertNil(outgoing.window); XCTAssertNil(outgoing.superview)
        let current = try XCTUnwrap(controls(in: root).first)
        XCTAssertTrue(current.context === currentContext)
        XCTAssertGreaterThan(current.frame.width, 0); XCTAssertGreaterThan(current.frame.height, 0)
        let rejected = expectation(description: "Retired context rejects delayed native evaluation")
        oldContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Public lifecycle fixture") { allowed, error in
            XCTAssertFalse(allowed)
            XCTAssertEqual((error as? LAError)?.code, .invalidContext)
            rejected.fulfill()
        }
        await fulfillment(of: [rejected], timeout: 3)
        XCTAssertNil(outgoing.window); XCTAssertEqual(controls(in: root).count, 1)
        host.dismantle()
        XCTAssertTrue(controls(in: root).isEmpty)
    }

    func testSupersededHostUpdateCannotEvictCurrentWindowOwner() async throws {
        let window = makeWindow()
        defer { window.contentView = nil; window.close() }
        let root = try XCTUnwrap(window.contentView)
        let oldContext = LAContext(), currentContext = LAContext()
        var staleCalls = 0, currentCalls = 0
        let old = EmbeddedSSHAuthentication.AuthenticationHost(authenticationContext: oldContext, attached: { staleCalls += 1 })
        let current = EmbeddedSSHAuthentication.AuthenticationHost(authenticationContext: currentContext, attached: { currentCalls += 1 })
        old.frame = NSRect(x: 0, y: 0, width: 32, height: 32); current.frame = old.frame
        root.addSubview(old); window.orderFrontRegardless(); root.addSubview(current)
        old.update(authenticationContext: oldContext, isCurrent: { true }, attached: { staleCalls += 1 })
        try await wait { currentCalls == 1 }
        XCTAssertEqual(staleCalls, 0); XCTAssertTrue(controls(in: old).isEmpty)
        XCTAssertTrue(controls(in: root).first?.context === currentContext)
        old.dismantle(); XCTAssertEqual(controls(in: root).count, 1)
        current.dismantle()
    }

    func testDetachRequiresFreshContextAndDismantleSuppressesQueuedCallback() async throws {
        let window = makeWindow()
        defer { window.contentView = nil; window.close() }
        let root = try XCTUnwrap(window.contentView)
        let context = LAContext()
        var calls = 0, detachments = 0
        let host = EmbeddedSSHAuthentication.AuthenticationHost(authenticationContext: context,
            attached: { calls += 1 }, detached: { detachments += 1 })
        host.frame = NSRect(x: 0, y: 0, width: 32, height: 32)
        root.addSubview(host); window.orderFrontRegardless()
        host.removeFromSuperview(); root.addSubview(host)
        try await wait { detachments == 1 }
        XCTAssertEqual(calls, 0); XCTAssertTrue(controls(in: root).isEmpty)
        host.update(authenticationContext: context, isCurrent: { true }, attached: { calls += 1 })
        await Task.yield()
        XCTAssertTrue(controls(in: root).isEmpty, "An invalidated context must never be mounted again")
        let fresh = LAContext()
        host.update(authenticationContext: fresh, isCurrent: { true }, attached: { calls += 1 })
        try await wait { calls == 1 }
        XCTAssertTrue(controls(in: root).first?.context === fresh)
        host.update(authenticationContext: LAContext(), isCurrent: { true }, attached: { XCTFail("Dismantled attachment ran") })
        host.dismantle(); host.layoutSubtreeIfNeeded()
        await Task.yield()
        XCTAssertTrue(controls(in: root).isEmpty)
    }

    func testObsoleteCurrentPredicateAndSeparateWindows() async throws {
        let firstWindow = makeWindow(), secondWindow = makeWindow()
        defer {
            firstWindow.contentView = nil; firstWindow.close()
            secondWindow.contentView = nil; secondWindow.close()
        }
        let firstRoot = try XCTUnwrap(firstWindow.contentView), secondRoot = try XCTUnwrap(secondWindow.contentView)
        var current = true, secondCalls = 0
        let first = EmbeddedSSHAuthentication.AuthenticationHost(authenticationContext: LAContext(), isCurrent: { current },
            attached: { XCTFail("Obsolete attachment ran") })
        let second = EmbeddedSSHAuthentication.AuthenticationHost(authenticationContext: LAContext(), attached: { secondCalls += 1 })
        first.frame = NSRect(x: 0, y: 0, width: 32, height: 32); second.frame = first.frame
        firstRoot.addSubview(first); secondRoot.addSubview(second)
        firstWindow.orderFrontRegardless(); secondWindow.orderFrontRegardless()
        current = false
        try await wait { secondCalls == 1 }
        XCTAssertEqual(controls(in: firstRoot).count, 1)
        XCTAssertEqual(controls(in: secondRoot).count, 1)
        first.dismantle()
        XCTAssertEqual(controls(in: secondRoot).count, 1, "A desktop host cannot retire another window's browser control")
        second.dismantle()
    }

    func testRealDesktopConsumerRenewsContextsAndSurvivesReparentWithoutDisappear() async throws {
        let vault = isolatedVaultSession()
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": []]), syncedAt: .now)
        vault.biometricEnabled = true
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false)
        let owner = coordinator.desktopUnlock
        owner.canAuthenticate = { _ in true }; owner.record = { _ in }; owner.lifetime = .seconds(1)
        var pending: [ObjectIdentifier: CheckedContinuation<Bool, Never>] = [:]
        owner.authorize = { _, _, request in
            let allowed = await withCheckedContinuation { pending[ObjectIdentifier(request)] = $0 }
            if allowed && request.isValid { vault.isUnlocked = true }
            return allowed
        }
        let window = makeWindow()
        window.setContentSize(NSSize(width: 900, height: 600)); window.center()
        let root = NSHostingView(rootView: MacLockScreen(vault: vault, coordinator: coordinator))
        window.contentView = root
        defer {
            owner.cancel(); window.contentView = nil; window.close(); vault.lock()
            pending.values.forEach { $0.resume(returning: false) }
        }
        owner.activate(automatically: true); owner.visibilityChanged(true)
        window.orderFrontRegardless()
        var stableHost: EmbeddedSSHAuthentication.AuthenticationHost?
        for _ in 0..<8 {
            try await wait {
                root.layoutSubtreeIfNeeded()
                guard let approval = owner.approval else { return false }
                return pending[ObjectIdentifier(approval.request)] != nil &&
                    self.controls(in: root).first?.context === approval.request.context
            }
            let approval = try XCTUnwrap(owner.approval)
            let native = try XCTUnwrap(controls(in: root).first)
            let host = try XCTUnwrap(native.superview as? EmbeddedSSHAuthentication.AuthenticationHost)
            if let stableHost { XCTAssertTrue(host === stableHost, "Renewal must exercise updateNSView, not replace the host") }
            else { stableHost = host }
            XCTAssertEqual(controls(in: root).count, 1)
            try await wait { owner.approval !== approval }
            try await wait { native.window == nil && self.controls(in: root).first?.context === owner.approval?.request.context }
            XCTAssertTrue(approval.timedOut); XCTAssertFalse(approval.request.isValid)
            XCTAssertEqual(controls(in: root).count, 1)
            pending.removeValue(forKey: ObjectIdentifier(approval.request))?.resume(returning: true)
            await Task.yield()
            XCTAssertFalse(vault.isUnlocked, "Delayed success from an expired request must fail closed")
        }
        // Remove only the native host. MacUnlock stays mounted: no onDisappear.
        let native = try XCTUnwrap(controls(in: root).first)
        let host = try XCTUnwrap(native.superview as? EmbeddedSSHAuthentication.AuthenticationHost)
        let parent = try XCTUnwrap(host.superview), beforeReparent = try XCTUnwrap(owner.approval)
        host.removeFromSuperview(); parent.addSubview(host)
        try await wait { owner.approval !== beforeReparent }
        try await wait {
            root.layoutSubtreeIfNeeded()
            return self.controls(in: root).count == 1 && self.controls(in: root).first?.context === owner.approval?.request.context
        }
        XCTAssertTrue(owner.visible); XCTAssertTrue(owner.active)
        XCTAssertFalse(beforeReparent.request.isValid); XCTAssertNil(native.window)
        XCTAssertFalse(owner.approval?.request.context === beforeReparent.request.context)
        owner.requirePassword()
        try await wait { self.controls(in: root).isEmpty }
        XCTAssertEqual(owner.approval?.mode, .password)
        owner.approval?.password = "public-fixture"; owner.handleEscape()
        XCTAssertEqual(owner.approval?.password, "")
        owner.handleEscape(); owner.sessionChanged()
        XCTAssertEqual(owner.approval?.mode, .password, "Escape must not create a cancellation reprompt loop")
        XCTAssertFalse(vault.isUnlocked)
        owner.deactivate(); owner.activate(automatically: true)
        try await wait { self.controls(in: root).count == 1 && owner.approval?.mode == .biometric }
        XCTAssertFalse(vault.isUnlocked)
    }

    func testScaledOrNonSquareControlNeverAttaches() async throws {
        for layout in ["scaled", "non-square"] {
            let window = makeWindow()
            defer { window.contentView = nil; window.close() }
            let root = try XCTUnwrap(window.contentView)
            var calls = 0
            let host = EmbeddedSSHAuthentication.AuthenticationHost(authenticationContext: LAContext(), attached: { calls += 1 })
            switch layout {
            case "scaled":
                // The shape of a scaleEffect: a 64 pt frame drawing 30 pt bounds.
                host.frame = NSRect(x: 0, y: 0, width: 64, height: 64)
                host.setBoundsSize(NSSize(width: 30, height: 30))
            default: host.frame = NSRect(x: 0, y: 0, width: 64, height: 40)
            }
            root.addSubview(host)
            window.orderFrontRegardless()
            try await Task.sleep(for: .milliseconds(200))
            XCTAssertEqual(calls, 0, "\(layout): Apple's control would cancel this evaluation")
            host.frame = NSRect(x: 0, y: 0, width: 64, height: 64)
            host.setBoundsSize(NSSize(width: 64, height: 64))
            host.needsLayout = true
            try await wait { calls == 1 }
            host.dismantle()
        }
    }

    private func makeWindow() -> NSWindow {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 200, height: 120),
                              styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.center()
        window.contentView = NSView(frame: window.contentLayoutRect)
        return window
    }

    private func controls(in view: NSView) -> [LAAuthenticationView] {
        (view as? LAAuthenticationView).map { [$0] } ?? view.subviews.flatMap { controls(in: $0) }
    }

    private func wait(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(4))
        while !condition(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(condition(), "Native authentication host timed out")
    }
}
