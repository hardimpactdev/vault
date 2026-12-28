import AppKit
import LocalAuthenticationEmbeddedUI
import SwiftUI
import XCTest
@testable import Vault
@testable import VaultCore

@MainActor final class ChromePasskeyPanelTests: XCTestCase {
    private func state(_ revision: Int = 1, visible: Bool = true) -> ChromePanelState {
        ChromePanelState(windowID: 4, tabID: 7, revision: revision, left: 100, top: 50,
                         width: 1000, height: 800, contentInset: 88, visible: visible)
    }

    private func fixture() -> (ChromeFillController, Pipe, Pipe) {
        let input = Pipe(), output = Pipe(), vault = isolatedVaultSession()
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: Data("{\"ciphers\":[]}".utf8), syncedAt: .now)
        let controller = ChromeFillController(connection: .chromeFixture,
            input: input.fileHandleForReading, output: output.fileHandleForWriting,
            vault: vault, noteActivity: {}, presentWindow: { _ in XCTFail("Second panel") }) {}
        controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com/login",
            mode: "passkey-get", recentItemID: nil, choose: true, allowUnlock: true,
            passkeyOptions: #"{"publicKey":{"rpId":"example.com","challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}}"#,
            panel: state())
        controller.passkeyPanel.browserIsFrontmost = { _ in true }
        controller.passkeyPanel.update(state())
        return (controller, input, output)
    }

    private func wait(_ predicate: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while !predicate(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(predicate())
    }

    func testRealWindowServerOwnershipAndAppSwitchNeverRevealDesktop() async throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let peer = Process(), peerInput = Pipe(), peerOutput = Pipe()
        peer.executableURL = root.appendingPathComponent(".build-vm-mac/ChromeFocusPeer.app/Contents/MacOS/ChromeFocusPeer")
        peer.standardInput = peerInput; peer.standardOutput = peerOutput; peer.standardError = FileHandle.nullDevice
        try peer.run()
        defer { try? peerInput.fileHandleForWriting.close(); if peer.isRunning { peer.terminate() }; peer.waitUntilExit() }
        let browserID = try await Task.detached {
            var descriptor = pollfd(fd: peerOutput.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
            guard poll(&descriptor, 1, 5_000) == 1,
                  let id = Int(String(decoding: peerOutput.fileHandleForReading.availableData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)) else { throw CocoaError(.fileReadUnknown) }
            return id
        }.value
        try await wait { NSWorkspace.shared.frontmostApplication?.processIdentifier == peer.processIdentifier }
        try await wait {
            (CGWindowListCopyWindowInfo(.optionOnScreenOnly, kCGNullWindowID) as? [[String: Any]])?
                .contains { ($0[kCGWindowNumber as String] as? Int) == browserID } == true
        }
        func assertBrowserKey() async throws {
            // The window server returns key to the browser asynchronously after
            // a key panel hides, so ask again for up to two seconds.
            var reply = ""
            let deadline = ContinuousClock.now.advanced(by: .seconds(2))
            repeat {
                try peerInput.fileHandleForWriting.write(contentsOf: Data("key\n".utf8))
                reply = try await Task.detached {
                    var descriptor = pollfd(fd: peerOutput.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
                    guard poll(&descriptor, 1, 5_000) == 1 else { throw CocoaError(.fileReadUnknown) }
                    return String(decoding: peerOutput.fileHandleForReading.availableData, as: UTF8.self)
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                }.value
                if reply == "key" { break }
                try await Task.sleep(for: .milliseconds(100))
            } while ContinuousClock.now < deadline
            XCTAssertEqual(reply, "key", "Check the browser's own key-window state; nonactivating panels can retain this flag")
        }
        let windows = try XCTUnwrap(CGWindowListCopyWindowInfo(.optionOnScreenOnly, kCGNullWindowID) as? [[String: Any]])
        let browser = try XCTUnwrap(windows.first { ($0[kCGWindowNumber as String] as? Int) == browserID })
        let bounds = try XCTUnwrap(browser[kCGWindowBounds as String] as? [String: Double])
        var geometry = state()
        geometry.left = try XCTUnwrap(bounds["X"]); geometry.top = try XCTUnwrap(bounds["Y"])
        geometry.width = try XCTUnwrap(bounds["Width"]); geometry.height = try XCTUnwrap(bounds["Height"])
        let bundle = "com.nckrtl.fixture.chrome-focus-peer"
        XCTAssertTrue(ChromePasskeyPanel.windowIsFrontmost(geometry, bundleIdentifier: bundle))
        XCTAssertFalse(ChromePasskeyPanel.chromeIsFrontmost(geometry), "A non-Chrome app cannot own a production panel")
        var wrongWindow = geometry; wrongWindow.left += 100
        XCTAssertFalse(ChromePasskeyPanel.windowIsFrontmost(wrongWindow, bundleIdentifier: bundle))
        let (controller, input, output) = fixture()
        defer { controller.finish(); try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close(); NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps]) }
        controller.vault?.isUnlocked = true
        geometry.revision = 2
        controller.passkeyPanel.update(geometry)
        controller.passkeyPanel.browserIsFrontmost = nil
        controller.passkeyPanel.browserBundleIdentifier = bundle
        // Optional live-input proof driven by the VM GUI automation tool under this test's GUI lock.
        // The opt-in and handshakes stay in this checkout's ignored evidence folder.
        let probe = root.appendingPathComponent(".build-panel-evidence/keyboard-focus")
        func typingProbe(_ phase: String, expected: String) async throws {
            guard FileManager.default.fileExists(atPath: probe.appendingPathComponent("live-input").path) else { return }
            let advance = probe.appendingPathComponent("advance")
            try? FileManager.default.removeItem(at: advance)
            try phase.write(to: probe.appendingPathComponent("ready"), atomically: true, encoding: .utf8)
            let deadline = ContinuousClock.now.advanced(by: .seconds(60))
            while !FileManager.default.fileExists(atPath: advance.path), ContinuousClock.now < deadline {
                try await Task.sleep(for: .milliseconds(100))
                geometry.revision += 1
                controller.passkeyPanel.update(geometry)
            }
            XCTAssertTrue(FileManager.default.fileExists(atPath: advance.path), "GUI automation input handshake timed out")
            try peerInput.fileHandleForWriting.write(contentsOf: Data("text\n".utf8))
            let reply = try await Task.detached {
                var descriptor = pollfd(fd: peerOutput.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
                guard poll(&descriptor, 1, 5_000) == 1 else { throw CocoaError(.fileReadUnknown) }
                return String(decoding: peerOutput.fileHandleForReading.availableData, as: UTF8.self)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
            }.value
            XCTAssertEqual(reply, "text=" + expected)
            print("VAULT_KEYBOARD_PROBE|\(phase)|\(reply)")
        }
        let desktop = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 800, height: 500),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        desktop.isReleasedWhenClosed = false
        desktop.orderOut(nil)
        var revealed = false
        let visibility = desktop.observe(\.isVisible, options: [.new]) { window, _ in
            MainActor.assumeIsolated { if window.isVisible { revealed = true } }
        }
        defer { visibility.invalidate(); desktop.orderOut(nil) }
        controller.showWindow()
        let panel = try XCTUnwrap(controller.passkeyPanel.window)
        try await wait { panel.isVisible }
        XCTAssertEqual(NSWorkspace.shared.frontmostApplication?.processIdentifier, peer.processIdentifier)
        XCTAssertFalse(revealed)
        XCTAssertFalse(panel.canBecomeMain)
        XCTAssertTrue(panel.isKeyWindow, "Every ceremony takes key focus when it first shows, so Touch ID is live")
        XCTAssertNotEqual(panel.standardWindowButton(.closeButton)?.isHidden, false, "No traffic lights: the panel draws its own close control")
        geometry.revision += 1; geometry.activeTab = false; geometry.visible = false
        controller.passkeyPanel.update(geometry)
        XCTAssertFalse(panel.isVisible)
        geometry.revision += 1; geometry.activeTab = true; geometry.visible = true
        controller.passkeyPanel.update(geometry)
        XCTAssertTrue(panel.isVisible)
        XCTAssertFalse(panel.isKeyWindow, "Returning to the tab must not take focus")
        try await assertBrowserKey()
        try await typingProbe("tab-return", expected: "a")
        let initialX = panel.frame.minX
        try peerInput.fileHandleForWriting.write(contentsOf: Data("move\n".utf8))
        try await wait { abs(panel.frame.minX - initialX - 100) < 1 }
        XCTAssertTrue(panel.isVisible, "A moving browser keeps the same panel, before extension bounds commit")
        // A non-key panel must respect Chrome reporting that its window lost
        // focus, once the loss outlasts a blip.
        geometry.revision += 1; geometry.visible = false
        controller.passkeyPanel.update(geometry)
        XCTAssertTrue(panel.isVisible, "A focus blip keeps the panel")
        try await wait { !panel.isVisible }
        geometry.revision += 1; geometry.visible = true
        controller.passkeyPanel.update(geometry)
        XCTAssertTrue(panel.isVisible)
        XCTAssertFalse(panel.isKeyWindow)
        // AppKit can refuse a background activation while the browser owns focus.
        try peerInput.fileHandleForWriting.write(contentsOf: Data("yield\n".utf8))
        try await wait { NSWorkspace.shared.frontmostApplication?.processIdentifier == getpid() }
        controller.passkeyPanel.refresh()
        try await wait { !panel.isVisible }
        XCTAssertFalse(revealed)
        try peerInput.fileHandleForWriting.write(contentsOf: Data("activate\n".utf8))
        try await wait { NSWorkspace.shared.frontmostApplication?.processIdentifier == peer.processIdentifier }
        geometry.revision += 1; geometry.visible = true
        controller.passkeyPanel.update(geometry)
        XCTAssertTrue(panel.isVisible)
        XCTAssertTrue(panel === controller.passkeyPanel.window)
        XCTAssertFalse(revealed)
        XCTAssertFalse(panel.isKeyWindow, "Returning from another app must not take focus")
        try await assertBrowserKey()
        try await typingProbe("app-return", expected: "ab")
        // Dispatch a click through AppKit rather than granting focus in the presenter.
        let point = NSPoint(x: panel.frame.width / 2, y: panel.frame.height - 100)
        let down = try XCTUnwrap(NSEvent.mouseEvent(with: .leftMouseDown, location: point, modifierFlags: [],
            timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: panel.windowNumber, context: nil,
            eventNumber: 1, clickCount: 1, pressure: 1))
        let up = try XCTUnwrap(NSEvent.mouseEvent(with: .leftMouseUp, location: point, modifierFlags: [],
            timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: panel.windowNumber, context: nil,
            eventNumber: 2, clickCount: 1, pressure: 0))
        NSApp.postEvent(up, atStart: false)
        NSApp.sendEvent(down)
        try await wait { panel.isKeyWindow }
        try await typingProbe("panel-clicked", expected: "ab")
        geometry.revision += 1; geometry.visible = false
        controller.passkeyPanel.update(geometry)
        XCTAssertTrue(panel.isVisible, "An intentional click can own key focus while Chrome reports unfocused")
        let escape = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0,
            windowNumber: panel.windowNumber, context: nil, characters: "\u{1b}", charactersIgnoringModifiers: "\u{1b}",
            isARepeat: false, keyCode: 53))
        NSApp.sendEvent(escape)
        XCTAssertNil(controller.passkeyPanel.window, "Escape reaches the clicked panel")
    }

    func testPlacementUsesDesktopOriginAndKeepsTopWhenHeightChanges() {
        let geometry = state()
        let small = geometry.frame(panelHeight: 220, desktopTop: 1000)
        let tall = geometry.frame(panelHeight: 400, desktopTop: 1000)
        XCTAssertEqual(small.maxX, 1084)
        XCTAssertEqual(small.maxY, 846)
        XCTAssertEqual(small.maxY, tall.maxY)
        XCTAssertEqual(small.width, 360)
        var invalid = geometry; invalid.width = .nan
        XCTAssertFalse(invalid.isValid)
    }

    /// Build 133: at a page zoom other than 100% the target frame was a fraction of
    /// a point off the window's whole-point frame, so every 100 ms refresh moved and
    /// redrew the window, and the Touch ID control paused its match about once a second.
    func testZoomedPagePlacesOnWholePointsAndNeverRepeatsAMove() async throws {
        var zoomed = state()
        zoomed.contentInset = 860 - 702 * 1.1 // Chrome at 110%: 87.79999999999995
        let small = zoomed.frame(panelHeight: 163, desktopTop: 1117)
        let tall = zoomed.frame(panelHeight: 400, desktopTop: 1117)
        XCTAssertEqual(small.minX, small.minX.rounded())
        XCTAssertEqual(small.minY, small.minY.rounded())
        XCTAssertEqual(small.maxY, tall.maxY)
        XCTAssertEqual(small.maxY, 1117 - 50 - 104, "Rounded to the nearest point")
        let placed = NSRect(x: 884, y: 931, width: 360, height: 163)
        XCTAssertFalse(ChromePasskeyPanel.needsMove(placed, to: placed.offsetBy(dx: 0, dy: 0.2)))
        XCTAssertFalse(ChromePasskeyPanel.needsMove(placed, to: placed.offsetBy(dx: -0.4, dy: 0)))
        XCTAssertTrue(ChromePasskeyPanel.needsMove(placed, to: placed.offsetBy(dx: 0, dy: 1)))
        XCTAssertTrue(ChromePasskeyPanel.needsMove(placed, to: NSRect(x: 884, y: 931, width: 360, height: 200)))

        let (controller, input, output) = fixture()
        defer { controller.finish(); try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close() }
        let panel = controller.passkeyPanel
        var moves: [NSRect] = []
        panel.move = { window, frame in moves.append(frame); window.setFrame(frame, display: false) }
        var geometry = state(2)
        geometry.contentInset = zoomed.contentInset
        panel.update(geometry)
        controller.showWindow()
        let window = try XCTUnwrap(panel.window)
        XCTAssertTrue(window.isVisible)
        XCTAssertEqual(moves.count, 1, "The first placement moves the window once")
        // Let the content-sized layout land; the 100 ms refresh keeps running.
        try await Task.sleep(for: .milliseconds(300))
        moves = []
        for revision in 3...12 {
            geometry.revision = revision
            panel.update(geometry)
            panel.refresh()
        }
        try await Task.sleep(for: .milliseconds(600))
        XCTAssertEqual(moves, [], "Unchanged geometry never moves the window again")
        XCTAssertEqual(window.frame.minY, window.frame.minY.rounded())
        geometry.revision = 13
        geometry.left += 40
        panel.update(geometry)
        XCTAssertEqual(moves.count, 1, "A real move still follows the browser window")
        XCTAssertEqual(window.frame.minX, 100 + 40 + 1000 - 360 - 16)
        var hidden = state(14, visible: false)
        hidden.activeTab = false
        panel.update(hidden)
        XCTAssertFalse(window.isVisible, "A hidden tab still hides the panel at once")
    }

    func testOneWindowHidesOnTabAppMinimizeAndReturnsAtNewBounds() async throws {
        let (controller, input, output) = fixture()
        defer { controller.finish(); try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close(); NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps]) }
        let vault = try XCTUnwrap(controller.vault)
        vault.isUnlocked = true
        controller.completePasskeyLookup([], in: vault, revision: vault.authorizationGeneration)
        var front = true
        controller.passkeyPanel.browserIsFrontmost = { _ in front }
        controller.showWindow()
        let window = try XCTUnwrap(controller.passkeyPanel.window)
        XCTAssertTrue(window.isVisible)
        XCTAssertTrue(window.styleMask.contains(.nonactivatingPanel))
        XCTAssertFalse(window.canBecomeMain)
        XCTAssertTrue(MacPopupWindow.ownsActivation)
        var hidden = state(2, visible: false); hidden.activeTab = false
        controller.passkeyPanel.update(hidden)
        XCTAssertFalse(window.isVisible)
        controller.passkeyPanel.update(state(3))
        XCTAssertTrue(window.isVisible)
        front = false; controller.passkeyPanel.refresh()
        XCTAssertTrue(window.isVisible, "A blip keeps the panel")
        try await wait { !window.isVisible }
        front = true; controller.passkeyPanel.refresh()
        XCTAssertTrue(window.isVisible)
        var minimized = state(4); minimized.minimized = true
        controller.passkeyPanel.update(minimized)
        XCTAssertFalse(window.isVisible)
        var moved = state(5); moved.left = -600; moved.top = 100; moved.contentInset = 0
        controller.passkeyPanel.update(moved)
        XCTAssertTrue(window.isVisible)
        XCTAssertTrue(window === controller.passkeyPanel.window)
        XCTAssertEqual(window.frame.minX, -600 + 1000 - 360 - 16)
        XCTAssertEqual(window.frame.maxY, (NSScreen.screens.first?.frame.maxY ?? 0) - 116)
        controller.passkeyPanel.update(state(2))
        XCTAssertEqual(controller.passkeyPanel.state, moved, "Old geometry cannot revive a hidden or replaced tab")
        var other = state(6); other.tabID = 8
        controller.passkeyPanel.update(other)
        XCTAssertEqual(controller.passkeyPanel.state, moved)
        // Let the first content-sized layout land before measuring.
        try await Task.sleep(for: .milliseconds(300))
        let compact = window.frame.height
        controller.message = "Could not sign. Choose an identity or use another provider."
        try await wait { window.frame.height > compact }
        XCTAssertGreaterThan(window.frame.height, compact, "error grows the panel from \(compact)")
        XCTAssertTrue(window === controller.passkeyPanel.window)
        controller.useBrowser()
        XCTAssertNil(controller.passkeyPanel.window)
        let reply = try JSONDecoder().decode(ChromeFillResponse.self, from: ChromeFraming.read(from: output.fileHandleForReading))
        XCTAssertEqual(reply.status, "fallback")
    }

    func testConditionalPanelNeverTakesKeyboardFocus() throws {
        let (controller, input, output) = fixture()
        defer { controller.finish(); try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close() }
        controller.request?.focusPanel = false
        var tookFocus: Bool?
        controller.passkeyPanel.present = { _, takingKey in tookFocus = takingKey }
        controller.showWindow()
        XCTAssertEqual(tookFocus, false)
    }

    func testExplicitCeremonyTakesKeyOnlyOnFirstPresentation() async throws {
        let (controller, input, output) = fixture()
        defer { controller.finish(); try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close() }
        controller.request?.focusPanel = true
        controller.showWindow()
        let panel = try XCTUnwrap(controller.passkeyPanel.window)
        XCTAssertTrue(panel.isKeyWindow)
        var geometry = state(2, visible: false); geometry.activeTab = false
        controller.passkeyPanel.update(geometry)
        XCTAssertFalse(panel.isVisible)
        controller.passkeyPanel.update(state(3))
        XCTAssertTrue(panel.isVisible)
        XCTAssertFalse(panel.isKeyWindow, "Even an explicit ceremony cannot take focus again")
    }

    func testVisibleAttachmentStartsAuthenticationAndPasswordEscapeNeverReprompts() async throws {
        let (controller, input, output) = fixture()
        defer { controller.finish(); try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close(); NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps]) }
        controller.vault?.biometricEnabled = true
        controller.canAuthenticate = { _ in true }
        var calls = 0
        var completion: CheckedContinuation<Bool, Never>?
        controller.authenticateRequest = { _, _, request in
            calls += 1
            func control(_ view: NSView?) -> LAAuthenticationView? {
                guard let view else { return nil }
                if let control = view as? LAAuthenticationView { return control }
                return view.subviews.lazy.compactMap { control($0) }.first
            }
            let window = controller.passkeyPanel.window
            XCTAssertEqual(window?.isVisible, true)
            XCTAssertEqual(window?.isKeyWindow, true, "The ceremony owns key focus while Touch ID runs")
            XCTAssertTrue(control(window?.contentView)?.context === request.context)
            XCTAssertGreaterThan(control(window?.contentView)?.frame.width ?? 0, 0)
            return await withCheckedContinuation { completion = $0 }
        }
        controller.showWindow()
        let window = try XCTUnwrap(controller.passkeyPanel.window)
        let pending = Task { await controller.unlock() }
        try await wait { calls == 1 }
        XCTAssertEqual(controller.activeApproval?.mode, .biometric, "Native attachment starts without a click")
        controller.passkeyEscape()
        try await wait { controller.activeApproval?.mode == .password }
        completion?.resume(returning: false); completion = nil
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(calls, 1)
        XCTAssertTrue(window.isKeyWindow, "Password fallback keeps focus in the panel")
        XCTAssertTrue(window === controller.passkeyPanel.window)
        controller.activeApproval?.password = "public"
        controller.passkeyEscape()
        XCTAssertEqual(controller.activeApproval?.password, "")
        controller.passkeyEscape()
        await pending.value
        XCTAssertNil(controller.passkeyPanel.window)
    }

    func testDeadlineRenewsOnlyWhileVisibleAndUnlockReturnsToTouchID() async throws {
        let (controller, input, output) = fixture()
        defer { controller.finish(); try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close(); NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps]) }
        controller.authenticationLifetime = .milliseconds(150)
        controller.vault?.biometricEnabled = true
        controller.canAuthenticate = { _ in true }
        var calls = 0
        var completions: [CheckedContinuation<Bool, Never>] = []
        controller.authenticateRequest = { _, _, _ in
            calls += 1
            return await withCheckedContinuation { completions.append($0) }
        }
        controller.showWindow()
        let pending = Task { await controller.unlock() }
        try await wait { calls == 1 }
        let first = try XCTUnwrap(controller.activeApproval)
        XCTAssertEqual(first.mode, .biometric)
        // Only the first prompt expires quickly; its renewal lives long enough to answer.
        controller.authenticationLifetime = .seconds(55)
        try await wait { calls == 2 }
        XCTAssertFalse(first.request.isValid)
        XCTAssertTrue(first.timedOut, "Renewal uses the shared approval deadline")
        // A cancelled or failed Touch ID unlock asks with Touch ID again, never the password.
        let failed = calls
        completions.removeLast().resume(returning: false)
        try await wait { calls == failed + 1 }
        XCTAssertEqual(controller.activeApproval?.mode, .biometric)
        // Only the explicit choice shows the password. It lasts for this presentation.
        controller.passkeyPassword()
        try await wait { controller.activeApproval?.mode == .password }
        let chosen = try XCTUnwrap(controller.activeApproval)
        var hidden = state(2, visible: false); hidden.activeTab = false
        controller.passkeyPanel.update(hidden)
        try await wait { controller.activeApproval == nil }
        XCTAssertFalse(chosen.request.isValid)
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertNil(controller.activeApproval)
        let before = calls
        controller.passkeyPanel.update(state(3))
        try await wait { calls == before + 1 }
        XCTAssertEqual(controller.activeApproval?.mode, .biometric, "The panel shown again starts on Touch ID")
        controller.finish(); await pending.value
        for completion in completions { completion.resume(returning: false) }
    }

    /// Chrome opens small windows of its own above the browser window: a link's
    /// status bubble and a tab's hover card. They do not cover the tab, so the
    /// panel and its Touch ID control stay. A different window in front still hides it.
    func testBrowserPopupWindowsKeepThePanelOnScreen() async throws {
        try await wait {
            NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps])
            return NSWorkspace.shared.frontmostApplication?.processIdentifier == NSRunningApplication.current.processIdentifier
        }
        XCTAssertEqual(NSWorkspace.shared.frontmostApplication?.processIdentifier, NSRunningApplication.current.processIdentifier,
                       "The test host stands in for the frontmost browser")
        // Only this test's windows stand in for the browser's.
        let others = NSApp.windows.filter { $0.isVisible && $0.level == .normal }
        others.forEach { $0.orderOut(nil) }
        defer { others.forEach { $0.orderFront(nil) } }
        func window(_ frame: NSRect, titled: Bool) -> NSWindow {
            let window = NSWindow(contentRect: frame, styleMask: titled ? [.titled] : [.borderless], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.animationBehavior = .none
            window.orderFrontRegardless()
            return window
        }
        func bounds(_ window: NSWindow) -> CGRect? {
            guard let info = (CGWindowListCopyWindowInfo(.optionOnScreenOnly, kCGNullWindowID) as? [[String: Any]])?
                    .first(where: { ($0[kCGWindowNumber as String] as? Int) == window.windowNumber }),
                  let bounds = info[kCGWindowBounds as String] as? [String: Double] else { return nil }
            return CGRect(x: bounds["X"] ?? 0, y: bounds["Y"] ?? 0, width: bounds["Width"] ?? 0, height: bounds["Height"] ?? 0)
        }
        let browser = window(NSRect(x: 200, y: 150, width: 900, height: 650), titled: true)
        defer { browser.orderOut(nil) }
        try await wait { bounds(browser).map { abs($0.width - browser.frame.width) < 1 && abs($0.height - browser.frame.height) < 1 } == true }
        let frame = try XCTUnwrap(bounds(browser))
        let (controller, input, output) = fixture()
        defer { controller.finish(); try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close() }
        controller.passkeyPanel.browserIsFrontmost = nil
        controller.passkeyPanel.browserBundleIdentifier = try XCTUnwrap(Bundle.main.bundleIdentifier)
        var geometry = state(2)
        geometry.left = frame.minX; geometry.top = frame.minY; geometry.width = frame.width; geometry.height = frame.height
        controller.passkeyPanel.update(geometry)
        controller.showWindow()
        let panel = try XCTUnwrap(controller.passkeyPanel.window)
        try await wait { panel.isVisible }
        XCTAssertTrue(controller.passkeyPanel.current, "The bound browser window is in front before any popup")

        // Chrome's status bubble and hover card are child windows of the browser
        // window. The bubble starts 1 pt left of the browser window, as in Chrome.
        let bubble = window(NSRect(x: browser.frame.minX - 1, y: browser.frame.minY, width: 245, height: 22), titled: false)
        let card = window(NSRect(x: browser.frame.minX + 110, y: browser.frame.maxY - 160, width: 270, height: 122), titled: false)
        browser.addChildWindow(bubble, ordered: .above)
        browser.addChildWindow(card, ordered: .above)
        defer { browser.removeChildWindow(bubble); browser.removeChildWindow(card); bubble.orderOut(nil); card.orderOut(nil) }
        for _ in 0..<12 {
            geometry.revision += 1
            controller.passkeyPanel.update(geometry)
            try await Task.sleep(for: .milliseconds(100))
        }
        let order = (CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] ?? [])
            .filter { ($0[kCGWindowOwnerPID as String] as? Int32) == NSRunningApplication.current.processIdentifier }
            .map { "\($0[kCGWindowNumber as String] ?? "")@\($0[kCGWindowLayer as String] ?? ""):\(($0[kCGWindowBounds as String] as? [String: Double]).map { "\($0["X"]!),\($0["Y"]!),\($0["Width"]!),\($0["Height"]!)" } ?? "")" }
        let context = "order=\(order) browser=\(browser.windowNumber) bubble=\(bubble.windowNumber) card=\(card.windowNumber) frame=\(frame) front=\(NSWorkspace.shared.frontmostApplication?.bundleIdentifier ?? "")"
        XCTAssertTrue(controller.passkeyPanel.current, "Popups above the browser window do not cover the tab: \(context)")
        XCTAssertTrue(panel.isVisible)
        XCTAssertTrue(controller.passkeyPanel.visible)

        let other = window(NSRect(x: browser.frame.maxX + 40, y: browser.frame.minY, width: 500, height: 400), titled: true)
        other.makeKeyAndOrderFront(nil)
        defer { other.orderOut(nil) }
        try await wait {
            geometry.revision += 1
            controller.passkeyPanel.update(geometry)
            return !controller.passkeyPanel.current
        }
        XCTAssertFalse(controller.passkeyPanel.current, "Another window in front still counts")
        try await wait { !panel.isVisible }
    }

    func testPopupActivationNotificationCannotStartDesktopAuthentication() async throws {
        for backgroundLaunch in [false, true] {
            let (controller, input, output) = fixture()
            let vault = try XCTUnwrap(controller.vault)
            vault.biometricEnabled = true
            let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: backgroundLaunch,
                desktopActivationEnabled: true)
            coordinator.desktopUnlock.canAuthenticate = { _ in
                XCTFail("Chrome popup activation must not probe desktop authentication")
                return true
            }
            coordinator.desktopUnlock.record = { _ in }
            let desktop = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 600),
                styleMask: [.titled, .closable], backing: .buffered, defer: false)
            desktop.isReleasedWhenClosed = false
            var notifications = 0
            let observer = NotificationCenter.default.addObserver(forName: MacPopupWindow.activationChanged,
                object: nil, queue: .main) { _ in MainActor.assumeIsolated { notifications += 1 } }
            defer {
                desktop.contentView = nil; desktop.orderOut(nil)
                controller.finish(); coordinator.desktopUnlock.cancel()
                NotificationCenter.default.removeObserver(observer)
                try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
            }
            controller.showWindow()
            XCTAssertGreaterThan(notifications, 0, "The real popup posts activationChanged")
            XCTAssertTrue(MacPopupWindow.ownsActivation)
            let host = NSHostingView(rootView: MacContentView(coordinator: coordinator)
                .environment(\.scenePhase, .active))
            desktop.contentView = host
            host.layoutSubtreeIfNeeded()
            NotificationCenter.default.post(name: MacPopupWindow.activationChanged, object: nil)
            NotificationCenter.default.post(name: NSApplication.didBecomeActiveNotification, object: NSApp)
            vault.busy = true; await Task.yield(); vault.busy = false
            coordinator.activate(); coordinator.desktopActivated()
            try await Task.sleep(for: .milliseconds(80))
            XCTAssertFalse(desktop.isVisible)
            XCTAssertFalse(coordinator.desktopUnlock.active)
            XCTAssertNil(coordinator.desktopUnlock.approval)
            XCTAssertEqual(coordinator.browserLaunchSuppressed, backgroundLaunch)
            XCTAssertTrue(controller.passkeyPanel.window?.isVisible == true)
        }
    }

    func testLeaseExpiryHidesAndCloseRevokesPendingRequest() async throws {
        let (controller, input, output) = fixture()
        defer { controller.finish(); try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close(); NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps]) }
        controller.showWindow()
        let window = try XCTUnwrap(controller.passkeyPanel.window)
        try await Task.sleep(for: .milliseconds(2100))
        XCTAssertFalse(window.isVisible)
        controller.passkeyPanel.update(state(2))
        XCTAssertTrue(window.isVisible)
        // Closing the window finishes the ceremony through windowShouldClose.
        window.performClose(nil)
        XCTAssertFalse(window.isVisible)
        XCTAssertNil(controller.passkeyPanel.window)
    }
}
