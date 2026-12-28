import AppKit
import DesignKit
import SwiftUI
import XCTest
@testable import Vault

final class VaultMenuBarIconTests: XCTestCase {
    /// vault-menu.svg, as delivered.
    private let artwork = """
    <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="-110 -135 847 847"><path fill="black" fill-rule="evenodd" d="M313.394 0 C486.475 0.000595431 626.788 140.31 626.789 313.392 V366.172 C626.789 391.987 613.928 416.107 592.492 430.491 L592.489 430.494 L356.533 588.53 L356.534 588.532 C330.429 606.049 296.323 606.049 270.217 588.532 L34.2996 430.492 L34.2969 430.491 C12.8609 416.107 0 391.987 0 366.172 V313.392 C0.000627071 140.31 140.313 0.000362434 313.394 0 Z M313.394 140.673 C218.005 140.674 140.677 218.002 140.676 313.392 V331.449 L313.232 438.159 L486.115 331.423 C486.115 326.248 486.115 320.268 486.115 313.392 C486.115 218.002 408.784 140.674 313.394 140.673 Z"/></svg>
    """

    private struct Pixels: Equatable {
        let side: Int
        let rgba: [UInt8]
        func alpha(_ x: Int, _ y: Int) -> UInt8 { rgba[(y * side + x) * 4 + 3] }
        /// Alpha at a point in artwork coordinates, y down.
        func alpha(artwork x: Double, _ y: Double) -> UInt8 {
            alpha(Int((x + 110) / 847 * Double(side)), Int((y + 135) / 847 * Double(side)))
        }
    }

    private func pixels(_ image: NSImage, scale: Int) throws -> Pixels {
        let side = 20 * scale
        var bytes = [UInt8](repeating: 0, count: side * side * 4)
        try bytes.withUnsafeMutableBytes { buffer in
            let context = try XCTUnwrap(CGContext(data: buffer.baseAddress, width: side, height: side, bitsPerComponent: 8,
                bytesPerRow: side * 4, space: CGColorSpace(name: CGColorSpace.sRGB)!,
                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue))
            NSGraphicsContext.saveGraphicsState()
            defer { NSGraphicsContext.restoreGraphicsState() }
            NSGraphicsContext.current = NSGraphicsContext(cgContext: context, flipped: false)
            image.draw(in: NSRect(x: 0, y: 0, width: side, height: side))
        }
        return Pixels(side: side, rgba: bytes)
    }

    private func icon(_ fraction: Double?, scale: Int) throws -> Pixels {
        try pixels(VaultMenuBarIcon.image(graceFraction: fraction), scale: scale)
    }

    private func silhouette(scale: Int) throws -> Pixels {
        try pixels(NSImage(size: VaultMenuBarIcon.size, flipped: true) { _ in
            let context = NSGraphicsContext.current!.cgContext
            context.scaleBy(x: 20.0 / 847, y: 20.0 / 847)
            context.translateBy(x: 110, y: 135)
            context.addPath(VaultMenuBarIcon.silhouette)
            context.fillPath()
            return true
        }, scale: scale)
    }

    private func assertClose(_ a: Pixels, _ b: Pixels, tolerance: Int, _ label: String) {
        let worst = zip(a.rgba, b.rgba).map { abs(Int($0) - Int($1)) }.max() ?? 0
        XCTAssertLessThanOrEqual(worst, tolerance, label)
    }

    func testEveryFractionIsAMonochromeTemplate() throws {
        for fraction in [nil, 0, 0.5, 1] as [Double?] {
            let image = VaultMenuBarIcon.image(graceFraction: fraction)
            XCTAssertTrue(image.isTemplate)
            XCTAssertEqual(image.size, NSSize(width: 20, height: 20))
            for scale in [1, 2] {
                let drawn = try icon(fraction, scale: scale)
                let mask = try silhouette(scale: scale)
                XCTAssertTrue(drawn.rgba.contains { $0 > 0 })
                for y in 0..<drawn.side { for x in 0..<drawn.side {
                    let index = (y * drawn.side + x) * 4
                    XCTAssertEqual(Array(drawn.rgba[index..<index + 3]), [0, 0, 0])
                    if mask.alpha(x, y) == 0 { XCTAssertEqual(drawn.alpha(x, y), 0, "outside the shield at \(x),\(y)") }
                } }
            }
        }
    }

    func testHollowMarkMatchesTheArtwork() throws {
        let svg = try XCTUnwrap(NSImage(data: Data(artwork.utf8)))
        for scale in [1, 2, 8] {
            assertClose(try icon(nil, scale: scale), try pixels(svg, scale: scale), tolerance: 3, "\(scale)x")
        }
    }

    func testEmptyGraceIsIdenticalToIdle() throws {
        for scale in [1, 2] {
            let idle = try icon(nil, scale: scale)
            for fraction in [0, -1, .nan] as [Double] { XCTAssertEqual(try icon(fraction, scale: scale), idle) }
            // The last sliver is still behind the shield wall: grace ends without a jump.
            assertClose(try icon(0.0001, scale: scale), idle, tolerance: 1, "\(scale)x sliver")
        }
    }

    func testGraceDrainsFromTheTopWithoutSeams() throws {
        XCTAssertNil(VaultMenuBarIcon.chamber(graceFraction: nil))
        XCTAssertNil(VaultMenuBarIcon.chamber(graceFraction: 0))
        XCTAssertEqual(VaultMenuBarIcon.chamber(graceFraction: 1), CGRect(x: 135, y: 138, width: 357, height: 304))
        XCTAssertEqual(VaultMenuBarIcon.chamber(graceFraction: 0.5), CGRect(x: 135, y: 289, width: 357, height: 153))
        XCTAssertEqual(VaultMenuBarIcon.chamber(graceFraction: 7), VaultMenuBarIcon.chamber(graceFraction: 1))
        for fraction in [0.001, 0.5, 1] {
            let ink = try XCTUnwrap(VaultMenuBarIcon.chamber(graceFraction: fraction))
            for corner in [CGPoint(x: ink.minX, y: ink.minY), CGPoint(x: ink.maxX, y: ink.minY),
                           CGPoint(x: ink.minX, y: ink.maxY), CGPoint(x: ink.maxX, y: ink.maxY)] {
                XCTAssertTrue(VaultMenuBarIcon.silhouette.contains(corner))
            }
        }
        for scale in [1, 2, 8] {
            assertClose(try icon(1, scale: scale), try silhouette(scale: scale), tolerance: 1, "full is the solid shield at \(scale)x")
            let half = try icon(0.5, scale: scale)
            XCTAssertEqual(half.alpha(artwork: 313, 210), 0, "drained above")
            XCTAssertEqual(half.alpha(artwork: 313, 380), 255, "ink below")
        }
    }
}

@MainActor final class VaultMenuBarControllerTests: XCTestCase {
    private var controllers: [VaultMenuBarController] = []
    private var windows: [NSWindow] = []
    private var opened = 0

    override func tearDown() async throws {
        controllers.forEach { $0.stop() }
        windows.forEach { $0.orderOut(nil) }
        controllers = []; windows = []
    }

    private func make(unlocked: Bool = true, icon: Bool = false, history: AccessHistory? = nil) -> VaultMenuBarController {
        let vault = isolatedVaultSession()
        vault.isUnlocked = unlocked
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false)
        coordinators.append(coordinator)
        let controller = VaultMenuBarController(coordinator: coordinator, history: history ?? AccessHistory(defaults: nil),
                                                installsStatusItem: icon) { [weak self] in self?.opened += 1 }
        let screen = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 800)
        controller.anchor = { .init(button: NSRect(x: screen.midX, y: screen.maxY, width: 32, height: 24), visibleFrame: screen) }
        controllers.append(controller)
        return controller
    }
    private var coordinators: [MacVaultCoordinator] = []

    private func ssh(_ operation: AccessOperation, _ minutes: Double) -> (AccessClient, AccessOperation, Date) {
        (.ssh(.init(teamID: "PUBLIC", signingIdentifier: "com.apple.Terminal")), operation, Date(timeIntervalSinceNow: -minutes * 60))
    }

    private func history(_ records: [(AccessClient, AccessOperation, Date)]) -> AccessHistory {
        let history = AccessHistory(defaults: nil)
        for (client, operation, date) in records.reversed() { history.record(client, operation: operation, outcome: .allowed, date: date) }
        return history
    }

    private func wait(_ label: String, _ predicate: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while !predicate(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(predicate(), label)
    }

    /// The window has taken the height its content reports.
    private func settledHeight(_ controller: VaultMenuBarController, _ accept: (CGFloat) -> Bool) async throws -> CGFloat {
        try await wait("The flyout fits its content") { controller.flyout.map { accept($0.frame.height) } == true }
        return controller.flyout?.frame.height ?? 0
    }

    // MARK: Status item

    func testTestHostsAndTheDemoNeverInstallAnIcon() {
        XCTAssertFalse(VaultMenuBarController.installsStatusItem())
        XCTAssertFalse(VaultMenuBarController.installsStatusItem(testHost: true, demo: false))
        XCTAssertFalse(VaultMenuBarController.installsStatusItem(testHost: false, demo: true))
        XCTAssertTrue(VaultMenuBarController.installsStatusItem(testHost: false, demo: false))
        let controller = make()
        controller.start()
        XCTAssertNil(controller.statusItem)
        XCTAssertFalse(controller.isObserving)
    }

    func testIconKeepsItsWidthAndDimsWhileLocked() async throws {
        let controller = make(unlocked: false, icon: true)
        controller.start()
        let item = try XCTUnwrap(controller.statusItem), button = try XCTUnwrap(item.button)
        XCTAssertEqual(item.length, 32)
        XCTAssertTrue(button.appearsDisabled)
        XCTAssertEqual(button.image?.isTemplate, true)
        XCTAssertEqual(button.title, "")

        controller.vault.isUnlocked = true
        try await wait("Unlocked") { !button.appearsDisabled }
        let idle = button.image?.tiffRepresentation
        controller.graceFraction = 0.5
        XCTAssertEqual(item.length, 32)
        XCTAssertNotEqual(button.image?.tiffRepresentation, idle)
        controller.graceFraction = 0
        XCTAssertEqual(button.image?.tiffRepresentation, idle)

        // Locked shows the hollow mark even if a grace value is left behind.
        controller.graceFraction = 1
        controller.vault.lock()
        try await wait("Locked") { button.appearsDisabled }
        XCTAssertEqual(button.image?.tiffRepresentation, idle)
        XCTAssertEqual(item.length, 32)
    }

    func testMenuBarSourcesScheduleNoTimers() throws {
        let mac = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Mac")
        for file in ["VaultMenuBarController.swift", "VaultMenuBarFlyout.swift", "VaultMenuBarIcon.swift"] {
            let source = try String(contentsOf: mac.appendingPathComponent(file), encoding: .utf8)
            for scheduled in ["Timer", "Task.sleep", "asyncAfter", "TimelineView", "CADisplayLink", "beginActivity",
                              "NSAppSleepDisabled", "UserDefaults", "Logger", "print("] {
                XCTAssertFalse(source.contains(scheduled), "\(file) uses \(scheduled)")
            }
        }
        XCTAssertNil(Bundle.main.object(forInfoDictionaryKey: "NSAppSleepDisabled"))
        XCTAssertNil(UserDefaults.standard.object(forKey: "NSAppSleepDisabled"))
    }

    // MARK: Flyout

    func testFlyoutIsOneContentSizedKitPanel() async throws {
        XCTAssertEqual(Kit.Flyout.width, 360)
        XCTAssertEqual(Kit.Flyout.cornerRadius, 16)
        XCTAssertEqual(Kit.containerBarHeight, 54)
        let controller = make()
        XCTAssertEqual(controller.headerActions.map(\.title), ["Lock", "Open"])
        controller.showFlyout()
        let window = try XCTUnwrap(controller.flyout)
        XCTAssertTrue(window.styleMask.contains(.nonactivatingPanel))
        XCTAssertFalse(window.styleMask.contains(.titled))
        XCTAssertFalse(window.canBecomeMain)
        XCTAssertLessThan(window.frame.height, 200, "Opens at its content's height, not at the 620 pt limit")
        let empty = try await settledHeight(controller) { $0 < 200 }
        XCTAssertEqual(window.frame.width, 360)
        XCTAssertGreaterThan(empty, 54)

        let top = window.frame.maxY
        for (client, operation, date) in [ssh(.sshSign, 3), ssh(.sshUnlock, 2), ssh(.sshSign, 1)] {
            controller.history.record(client, operation: operation, outcome: .allowed, date: date)
        }
        let rows = try await settledHeight(controller) { $0 > empty + 100 }
        XCTAssertLessThan(rows, 400)
        XCTAssertEqual(window.frame.maxY, top, "Grows down from the icon")

        controller.vault.lock()
        XCTAssertEqual(controller.headerActions.map(\.title), ["Unlock", "Open"])
        _ = try await settledHeight(controller) { $0 < rows - 100 }
        XCTAssertTrue(window.isVisible, "An automatic lock leaves the open flyout in place")
    }

    /// DesignKit's scroll view is only as wide as its content, and the header is as wide as the scroll view.
    func testHeaderSpansTheFlyoutInEveryState() async throws {
        for (label, controller) in [("empty", make()), ("locked", make(unlocked: false)), ("rows", make(history: history([ssh(.sshSign, 1)])))] {
            controller.showFlyout()
            _ = try await settledHeight(controller) { $0 < 300 }
            let view = try XCTUnwrap(controller.flyout?.contentView)
            let bitmap = try XCTUnwrap(view.bitmapImageRepForCachingDisplay(in: view.bounds))
            view.cacheDisplay(in: view.bounds, to: bitmap)
            let scale = CGFloat(bitmap.pixelsHigh) / view.bounds.height
            func hasSeparator(atX x: CGFloat) -> Bool {
                let column = Int(x * scale)
                let background = bitmap.colorAt(x: column, y: Int(58 * scale))
                return (Int(52 * scale)...Int(55 * scale)).contains { bitmap.colorAt(x: column, y: $0) != background }
            }
            XCTAssertTrue(hasSeparator(atX: 180), "\(label): separator drawn")
            XCTAssertTrue(hasSeparator(atX: 4), "\(label): header reaches the leading edge")
            XCTAssertTrue(hasSeparator(atX: 356), "\(label): header reaches the trailing edge")
            controller.dismissFlyout(.toggled)
        }
    }

    func testRecentSSHShowsThreeSSHRequestsAndNothingWhileLocked() {
        let records = [ssh(.sshSign, 1), (.chrome, .login, .now), ssh(.sshUnlock, 2), ssh(.sshSign, 3), ssh(.sshSign, 4)]
        let controller = make(history: history(records))
        guard case .requests(let entries) = VaultMenuBarFlyout.content(controller) else { return XCTFail("Expected rows") }
        XCTAssertEqual(entries.map(\.operation), [.sshSign, .sshUnlock, .sshSign])
        XCTAssertEqual(entries.map(\.date), entries.map(\.date).sorted(by: >))
        XCTAssertEqual(entries.map(RecentSSHRow.detail), ["Signature · Allowed", "Unlock · Allowed", "Signature · Allowed"])
        XCTAssertEqual(RecentSSHRow.time(.now), "just now")
        controller.vault.isUnlocked = false
        XCTAssertEqual(VaultMenuBarFlyout.content(controller), .locked)
        XCTAssertEqual(VaultMenuBarFlyout.lockedMessage, "The next SSH request unlocks Vault with Touch ID.")
        XCTAssertEqual(VaultMenuBarFlyout.content(make(history: history([(.chrome, .login, .now)]))), .empty)
        XCTAssertEqual(VaultMenuBarFlyout.emptyMessage, "No recent SSH requests")
    }

    func testGraceSlotsShowOnlyWhileUnlockedAndActive() async throws {
        let controller = make()
        var chip = false, band = false
        controller.graceChip = AnyView(Text("Public").onAppear { chip = true }.onDisappear { chip = false })
        controller.focalBand = AnyView(Color.clear.frame(height: 90).onAppear { band = true }.onDisappear { band = false })
        controller.showFlyout()
        try await wait("Focal band") { band }
        XCTAssertFalse(chip, "No grace, no chip")
        controller.graceFraction = 0.4
        try await wait("Active grace") { chip }
        controller.graceFraction = 0
        try await wait("Grace ended") { !chip }
        controller.graceFraction = 1
        try await wait("Active again") { chip }
        controller.vault.isUnlocked = false
        try await wait("Locked") { !chip && !band }
        XCTAssertFalse(controller.isGraceActive)
    }

    func testOpeningAndDismissingNeverRaisesVault() async throws {
        let back = NSWindow(contentRect: NSRect(x: 80, y: 80, width: 300, height: 200), styleMask: [.titled], backing: .buffered, defer: false)
        let front = NSWindow(contentRect: NSRect(x: 120, y: 120, width: 300, height: 200), styleMask: [.titled], backing: .buffered, defer: false)
        let hidden = NSWindow(contentRect: NSRect(x: 160, y: 160, width: 300, height: 200), styleMask: [.titled], backing: .buffered, defer: false)
        windows = [back, front, hidden]
        windows.forEach { $0.isReleasedWhenClosed = false }
        back.orderFront(nil); front.orderFront(nil)
        func order() -> [NSWindow] { NSApp.orderedWindows.filter { $0 === back || $0 === front || $0 === hidden } }
        let before = order(), frontmost = NSWorkspace.shared.frontmostApplication?.processIdentifier
        for unlocked in [true, false] {
            let controller = make(unlocked: unlocked)
            var reasons: [VaultMenuBarController.Dismissal] = [], visibility: [Bool] = []
            controller.flyoutDismissed = { reasons.append($0) }
            controller.flyoutVisibilityChanged = { visibility.append($0) }
            for reason in [VaultMenuBarController.Dismissal.toggled, .escape, .outsideClick, .spaceChanged] {
                controller.showFlyout()
                XCTAssertTrue(MacPopupWindow.ownsActivation, "An open flyout is not desktop intent")
                try await Task.sleep(for: .milliseconds(50))
                controller.dismissFlyout(reason)
                XCTAssertFalse(MacPopupWindow.ownsActivation)
            }
            XCTAssertEqual(reasons, [.toggled, .escape, .outsideClick, .spaceChanged])
            XCTAssertEqual(visibility, [true, false, true, false, true, false, true, false])
        }
        XCTAssertEqual(opened, 0)
        XCTAssertEqual(order(), before)
        XCTAssertFalse(hidden.isVisible)
        XCTAssertEqual(NSWorkspace.shared.frontmostApplication?.processIdentifier, frontmost)
    }

    // MARK: Interaction

    func testClickingTheIconTogglesTheFlyout() async throws {
        let controller = make(icon: true)
        controller.start()
        let button = try XCTUnwrap(controller.statusItem?.button)
        button.performClick(nil)
        XCTAssertEqual(controller.flyout?.isVisible, true)
        try await wait("Highlighted while open") { button.isHighlighted }
        // A press on the icon itself is not an outside click; its action closes the flyout.
        controller.pointerPressed(in: button.window, at: .zero)
        XCTAssertNotNil(controller.flyout)
        button.performClick(nil)
        XCTAssertNil(controller.flyout)
        try await wait("No highlight when closed") { !button.isHighlighted }
        controller.highlightsButton = true
        XCTAssertTrue(button.isHighlighted)
    }

    func testEscapeAndOutsideClicksDismiss() throws {
        let controller = make()
        var reasons: [VaultMenuBarController.Dismissal] = []
        controller.flyoutDismissed = { reasons.append($0) }
        controller.showFlyout()
        let window = try XCTUnwrap(controller.flyout)
        window.sendEvent(try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0,
            windowNumber: window.windowNumber, context: nil, characters: "\u{1b}", charactersIgnoringModifiers: "\u{1b}",
            isARepeat: false, keyCode: 53)))
        XCTAssertNil(controller.flyout)

        controller.showFlyout()
        controller.pointerPressed(in: controller.flyout, at: .zero)
        XCTAssertNotNil(controller.flyout, "A press inside keeps it open")
        controller.pointerPressed(in: nil, at: .zero)
        XCTAssertNil(controller.flyout)
        XCTAssertEqual(reasons, [.escape, .outsideClick])
        XCTAssertFalse(controller.isObserving)
        XCTAssertEqual(opened, 0)
    }

    func testHeaderActionsCloseTheFlyoutFirst() {
        let controller = make()
        controller.showFlyout()
        controller.perform(.lock)
        XCTAssertNil(controller.flyout)
        XCTAssertFalse(controller.vault.isUnlocked)
        XCTAssertEqual(opened, 0)
        for action in [VaultMenuBarController.HeaderAction.unlock, .open] {
            controller.showFlyout()
            controller.perform(action)
            XCTAssertNil(controller.flyout)
        }
        XCTAssertEqual(opened, 2)
    }

    func testFlyoutHangsBelowTheIconInsideTheScreen() {
        let screen = NSRect(x: 0, y: 75, width: 1440, height: 795)
        func frame(_ x: CGFloat, height: CGFloat = 200, on visible: NSRect) -> NSRect {
            VaultMenuBarController.flyoutFrame(size: CGSize(width: 360, height: height),
                anchor: .init(button: NSRect(x: x, y: visible.maxY + 1, width: 32, height: 28), visibleFrame: visible))
        }
        XCTAssertEqual(frame(700, on: screen), NSRect(x: 536, y: 664, width: 360, height: 200))
        XCTAssertEqual(frame(1400, on: screen).maxX, 1434)
        XCTAssertEqual(frame(2, on: screen).minX, 6)
        let left = NSRect(x: -1280, y: 200, width: 1280, height: 700)
        XCTAssertTrue(left.contains(frame(-40, on: left)))
        XCTAssertTrue(screen.contains(frame(700, height: 2000, on: screen)))
        // A full-screen space hides the menu bar, so the visible frame can reach above the icon.
        let full = NSRect(x: 0, y: 0, width: 1440, height: 900)
        let below = VaultMenuBarController.flyoutFrame(size: CGSize(width: 360, height: 200),
            anchor: .init(button: NSRect(x: 700, y: 872, width: 32, height: 28), visibleFrame: full))
        XCTAssertEqual(below.maxY, 866)
    }

    // MARK: Teardown

    func testRelaunchAndTerminationRemoveTheIconAndEveryObserver() async throws {
        for terminate in [true, false] {
            let controller = make(icon: true)
            let delegate = VaultMacDelegate()
            delegate.startMenuBar(controller)
            XCTAssertNotNil(controller.statusItem)
            controller.showFlyout()
            XCTAssertTrue(controller.isObserving)
            if terminate { delegate.applicationWillTerminate(Notification(name: NSApplication.willTerminateNotification)) }
            else { await delegate.stopServices() }
            XCTAssertNil(delegate.menuBar)
            XCTAssertNil(controller.statusItem)
            XCTAssertNil(controller.flyout)
            XCTAssertFalse(controller.isObserving)
            // A failed relaunch starts the services again.
            delegate.startMenuBar(controller)
            XCTAssertEqual(controller.statusItem?.length, 32)
        }
    }

    func testStoppedControllerIsReleased() async throws {
        weak var released: VaultMenuBarController?
        do {
            let controller = make(icon: true)
            released = controller
            controller.start(); controller.showFlyout(); controller.stop()
            controllers = []
        }
        try await wait("Released") { released == nil }
    }
}
