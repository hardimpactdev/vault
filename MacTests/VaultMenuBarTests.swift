import AppKit
import DesignKit
import SwiftUI
import XCTest
@testable import Vault

@MainActor final class VaultMenuBarIconTests: XCTestCase {
    /// One byte of coverage per pixel, top row first.
    private func alpha(_ image: NSImage, scale: Int) throws -> [UInt8] {
        let side = 20 * scale
        let rep = try XCTUnwrap(NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: side, pixelsHigh: side, bitsPerSample: 8,
            samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0))
        rep.size = NSSize(width: 20, height: 20)
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        image.draw(in: NSRect(x: 0, y: 0, width: 20, height: 20))
        NSGraphicsContext.restoreGraphicsState()
        var pixels: [UInt8] = []
        for y in 0..<side {
            for x in 0..<side {
                var pixel = [Int](repeating: 0, count: 4)
                rep.getPixel(&pixel, atX: x, y: y)
                XCTAssertEqual(Array(pixel[0..<3]), [0, 0, 0], "Only black and alpha in a template image")
                pixels.append(UInt8(pixel[3]))
            }
        }
        return pixels
    }

    func testTemplateImagesKeepOneSizeAtEveryFill() {
        for fraction in [nil, 0, 0.5, 1] as [Double?] {
            let image = VaultMenuBarIcon.image(graceFraction: fraction)
            XCTAssertEqual(image.size, NSSize(width: 20, height: 20))
            XCTAssertTrue(image.isTemplate)
        }
    }

    func testEmptyFractionsAreTheHollowMark() throws {
        let idle = try alpha(VaultMenuBarIcon.image(graceFraction: nil), scale: 2)
        for fraction in [0, -1, Double.nan] {
            XCTAssertEqual(try alpha(VaultMenuBarIcon.image(graceFraction: fraction), scale: 2), idle)
        }
        XCTAssertEqual(try alpha(VaultMenuBarIcon.image(graceFraction: 1e-9), scale: 2), idle, "The last step has no jump")
        XCTAssertEqual(idle[17 * 40 + 20], 0, "The chamber is hollow")
        XCTAssertEqual(try alpha(VaultMenuBarIcon.image(graceFraction: 2), scale: 2),
                       try alpha(VaultMenuBarIcon.image(graceFraction: 1), scale: 2))
    }

    /// The silhouette is the outer contour alone. A full shield must be exactly that: a seam would
    /// show as lighter pixels inside it, and spill as pixels outside it.
    func testFullShieldIsItsSilhouetteWithoutSeamOrSpill() throws {
        let outer = CGMutablePath()
        var contours = 0
        VaultMenuBarIcon.shield.applyWithBlock { element in
            let points = element.pointee.points
            if element.pointee.type == .moveToPoint { contours += 1 }
            guard contours == 1 else { return }
            switch element.pointee.type {
            case .moveToPoint: outer.move(to: points[0])
            case .addLineToPoint: outer.addLine(to: points[0])
            case .addCurveToPoint: outer.addCurve(to: points[2], control1: points[0], control2: points[1])
            case .closeSubpath: outer.closeSubpath()
            default: XCTFail("Unexpected element")
            }
        }
        XCTAssertEqual(contours, 2)
        let silhouette = NSImage(size: NSSize(width: 20, height: 20), flipped: true) { _ in
            let context = NSGraphicsContext.current!.cgContext
            context.scaleBy(x: 20.0 / 847, y: 20.0 / 847); context.translateBy(x: 110, y: 135)
            context.addPath(outer); context.fillPath(); return true
        }
        for scale in [1, 2, 8] {
            let expected = try alpha(silhouette, scale: scale)
            for fraction in [0.25, 0.5, 1] {
                let pixels = try alpha(VaultMenuBarIcon.image(graceFraction: fraction), scale: scale)
                for (pixel, limit) in zip(pixels, expected) { XCTAssertLessThanOrEqual(Int(pixel), Int(limit) + 1) }
            }
            let full = try alpha(VaultMenuBarIcon.image(graceFraction: 1), scale: scale)
            for (pixel, wanted) in zip(full, expected) { XCTAssertEqual(Int(pixel), Int(wanted), accuracy: 1) }
        }
    }

    func testChamberDrainsFromTheTop() throws {
        let scale = 8, side = 160
        /// The middle column, inside the chamber.
        func column(_ fraction: Double?) throws -> [UInt8] {
            let pixels = try alpha(VaultMenuBarIcon.image(graceFraction: fraction), scale: scale)
            return (0..<side).map { pixels[$0 * side + side / 2] }
        }
        func row(_ svgY: Double) -> Int { Int((svgY + 135) * 20 / 847 * Double(scale)) }
        let half = try column(0.5)
        XCTAssertEqual(half[row(200)], 0, "The top half has drained")
        XCTAssertEqual(half[row(280)], 0)
        XCTAssertEqual(half[row(300)], 255)
        XCTAssertEqual(half[row(430)], 255)
        XCTAssertTrue(half[row(300)...row(580)].allSatisfy { $0 == 255 }, "No seam between the fill and the shield")
        XCTAssertTrue(try column(1)[row(20)...row(580)].allSatisfy { $0 == 255 })
        var previous = 0
        for fraction in [0, 0.2, 0.4, 0.6, 0.8, 1] {
            let filled = try column(fraction).filter { $0 == 255 }.count
            XCTAssertGreaterThan(filled, previous); previous = filled
        }
    }
}

@MainActor final class VaultMenuBarControllerTests: XCTestCase {
    private var controllers: [VaultMenuBarController] = []
    private var opened = 0

    override func tearDown() async throws {
        controllers.forEach { $0.stop() }
        controllers = []
    }

    private func make(unlocked: Bool = true, ssh: Int = 0) -> VaultMenuBarController {
        let vault = isolatedVaultSession()
        vault.isUnlocked = unlocked
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false)
        let history = AccessHistory(defaults: nil)
        history.clear()
        for index in 0..<ssh {
            history.record(.ssh(nil), operation: .sshSign, outcome: .allowed, date: .now.addingTimeInterval(Double(index - ssh) * 60))
        }
        let controller = VaultMenuBarController(coordinator: coordinator, history: history, available: true) { [weak self] in self?.opened += 1 }
        self.vault = vault
        controllers.append(controller)
        return controller
    }
    private var vault: VaultSession!

    private func wait(_ label: String, _ predicate: () -> Bool) async throws {
        let deadline = ContinuousClock.now + .seconds(3)
        while !predicate(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(predicate(), label)
    }

    /// Starts the controller and waits until macOS has put its item in the menu bar.
    private func start(_ controller: VaultMenuBarController) async throws {
        controller.start()
        let window = try XCTUnwrap(controller.statusItem?.button?.window)
        try await wait("The item is in the menu bar") { window.frame.height > 0 && window.frame.minY > 0 }
    }

    private func views<T: NSView>(_ type: T.Type, in view: NSView?) -> [T] {
        guard let view else { return [] }
        return (view as? T).map { [$0] } ?? view.subviews.flatMap { views(type, in: $0) }
    }

    // MARK: Item

    func testTestHostsAndTheDemoNeverAddAnItem() {
        XCTAssertFalse(VaultMenuBarController.isAvailable())
        XCTAssertFalse(VaultMenuBarController.isAvailable(testHost: true, demo: false))
        XCTAssertFalse(VaultMenuBarController.isAvailable(testHost: false, demo: true))
        XCTAssertTrue(VaultMenuBarController.isAvailable(testHost: false, demo: false))
        let controller = VaultMenuBarController(coordinator: MacVaultCoordinator(vault: isolatedVaultSession(), defaults: nil, browserLaunch: false),
                                                history: AccessHistory(defaults: nil), openDesktop: {})
        controller.start()
        XCTAssertNil(controller.statusItem)
    }

    func testItemKeepsItsWidthAndDimsWhileLocked() async throws {
        let controller = make()
        controller.start()
        let item = try XCTUnwrap(controller.statusItem), button = try XCTUnwrap(item.button)
        let width = button.window?.frame.width
        func assertFixed() {
            XCTAssertEqual(item.length, 32); XCTAssertEqual(button.title, "")
            XCTAssertEqual(button.image?.size, NSSize(width: 20, height: 20)); XCTAssertEqual(button.window?.frame.width, width)
        }
        assertFixed(); XCTAssertFalse(button.appearsDisabled)
        XCTAssertTrue(button.image === VaultMenuBarIcon.idle)
        controller.graceFraction = 0.5
        assertFixed(); XCTAssertFalse(button.image === VaultMenuBarIcon.idle)
        vault.lock()
        try await wait("Locked dims the icon") { button.appearsDisabled }
        assertFixed(); XCTAssertTrue(button.image === VaultMenuBarIcon.idle, "A locked icon is hollow")
        vault.isUnlocked = true
        try await wait("Unlocked restores it") { !button.appearsDisabled }
        controller.graceFraction = 0
        XCTAssertTrue(button.image === VaultMenuBarIcon.idle)
    }

    func testNoTimersAndNoAppNapOptOut() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        for name in ["VaultMenuBarController", "VaultMenuBarFlyout", "VaultMenuBarIcon"] {
            let source = try String(contentsOf: root.appendingPathComponent("Mac/\(name).swift"), encoding: .utf8)
            for banned in ["Timer", "TimelineView", "Task.sleep", "asyncAfter", "CADisplayLink", "repeatForever", "NSAppSleepDisabled",
                           "beginActivity", "UserDefaults", "Logger", "print("] {
                XCTAssertFalse(source.contains(banned), "\(name) uses \(banned)")
            }
        }
        // The app's own settings only: a test runner can put NSAppSleepDisabled in the global domain.
        XCTAssertNil(Bundle.main.object(forInfoDictionaryKey: "NSAppSleepDisabled"))
        let id = try XCTUnwrap(Bundle.main.bundleIdentifier)
        XCTAssertNil(UserDefaults.standard.persistentDomain(forName: id)?["NSAppSleepDisabled"])
    }

    // MARK: Flyout

    func testClickTogglesANonactivatingPanelBelowTheIcon() async throws {
        let controller = make(ssh: 1)
        try await start(controller)
        let button = try XCTUnwrap(controller.statusItem?.button)
        var activations = 0
        let observer = NotificationCenter.default.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: nil) { _ in
            MainActor.assumeIsolated { activations += 1 }
        }
        defer { NotificationCenter.default.removeObserver(observer) }
        let front = NSWorkspace.shared.frontmostApplication, main = NSApp.mainWindow, order = NSApp.orderedWindows.filter { !($0 is NSPanel) }
        var visibility: [Bool] = [], dismissals: [VaultMenuBarController.Dismissal] = []
        controller.flyoutVisibilityChanged = { visibility.append($0) }
        controller.flyoutDismissed = { dismissals.append($0) }
        button.performClick(nil)
        let panel = try XCTUnwrap(controller.panel)
        XCTAssertTrue(panel.isVisible); XCTAssertTrue(controller.isFlyoutVisible)
        XCTAssertTrue(panel.styleMask.contains(.nonactivatingPanel)); XCTAssertFalse(panel.styleMask.contains(.titled))
        XCTAssertTrue(panel.canBecomeKey); XCTAssertFalse(panel.canBecomeMain); XCTAssertFalse(panel.canHide)
        let window = try XCTUnwrap(button.window), screen = try XCTUnwrap(window.screen ?? NSScreen.main)
        XCTAssertLessThanOrEqual(panel.frame.maxY, window.frame.minY)
        XCTAssertTrue(screen.visibleFrame.contains(panel.frame))
        XCTAssertEqual(NSWorkspace.shared.frontmostApplication, front, "Opening the flyout never activates Vault")
        XCTAssertTrue(NSApp.mainWindow === main)
        XCTAssertEqual(NSApp.orderedWindows.filter { !($0 is NSPanel) }, order, "No desktop window moved")
        XCTAssertTrue(MacPopupWindow.ownsActivation, "A key flyout is not desktop intent")
        XCTAssertEqual(opened, 0)
        button.performClick(nil)
        XCTAssertNil(controller.panel); XCTAssertFalse(panel.isVisible)
        XCTAssertEqual(visibility, [true, false]); XCTAssertEqual(dismissals, [.toggle])
        XCTAssertFalse(MacPopupWindow.ownsActivation)
        XCTAssertEqual(NSWorkspace.shared.frontmostApplication, front)
        XCTAssertEqual(activations, 0); XCTAssertEqual(opened, 0)
    }

    /// AppKit reports Vault active while the flyout is key, also with another app in front. The
    /// locked desktop window behind that app must not start asking for Touch ID.
    func testKeyFlyoutNeverStartsTheDesktopLockScreen() async throws {
        let vault = isolatedVaultSession()
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: Data("{}".utf8), syncedAt: .now)
        vault.biometricEnabled = true
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false, desktopActivationEnabled: true)
        coordinator.applicationIsActive = { true }
        let lockScreen = coordinator.desktopUnlock
        lockScreen.record = { _ in }; lockScreen.canAuthenticate = { _ in true }; lockScreen.authorize = { _, _, _ in false }
        lockScreen.surfaceAppeared(); lockScreen.visibilityChanged(true)
        let controller = VaultMenuBarController(coordinator: coordinator, history: AccessHistory(defaults: nil), available: true, openDesktop: {})
        controllers.append(controller)
        try await start(controller); controller.toggleFlyout()
        coordinator.activate(); coordinator.desktopActivated()
        XCTAssertFalse(lockScreen.active); XCTAssertNil(lockScreen.approval)
        controller.toggleFlyout()
        coordinator.activate()
        XCTAssertNotNil(lockScreen.approval, "Once the flyout is closed, real activation asks as before")
        lockScreen.cancel()
    }

    func testFlyoutShowsNoActivityWhileLocked() {
        let locked = make(unlocked: false, ssh: 3)
        XCTAssertEqual(locked.activity, .locked)
        XCTAssertEqual(make().activity, .empty)
        guard case .recent(let entries) = make(ssh: 5).activity else { return XCTFail("Expected rows") }
        XCTAssertEqual(entries.count, 3)
        XCTAssertEqual(VaultMenuBarFlyout.lockTitle(unlocked: true), "Lock")
        XCTAssertEqual(VaultMenuBarFlyout.lockTitle(unlocked: false), "Unlock")
        XCTAssertEqual(VaultMenuBarFlyout.lockedMessage, "The next SSH request unlocks Vault with Touch ID.")
        XCTAssertEqual(VaultMenuBarFlyout.emptyMessage, "No recent SSH requests")
    }

    func testFrameStaysOnTheScreen() {
        let screen = NSRect(x: 100, y: 50, width: 1000, height: 700)
        func frame(_ x: CGFloat, height: CGFloat = 200) -> NSRect {
            VaultMenuBarController.flyoutFrame(height: height, below: NSRect(x: x, y: 750, width: 32, height: 24), visibleFrame: screen)
        }
        XCTAssertEqual(frame(600), NSRect(x: 436, y: 546, width: 360, height: 200))
        XCTAssertEqual(frame(1068).maxX, 1092); XCTAssertEqual(frame(100).minX, 108)
        XCTAssertTrue(screen.contains(frame(600, height: 5000)))
        let low = VaultMenuBarController.flyoutFrame(height: 200, below: NSRect(x: 600, y: 0, width: 32, height: 24), visibleFrame: screen)
        XCTAssertEqual(low, NSRect(x: 436, y: 58, width: 360, height: 200), "An icon that is not placed yet")
    }

    func testEscapeAndOutsideClicksDismissWithoutOpeningTheDesktop() throws {
        let controller = make()
        controller.start()
        let front = NSWorkspace.shared.frontmostApplication
        var dismissals: [VaultMenuBarController.Dismissal] = []
        controller.flyoutDismissed = { dismissals.append($0) }
        controller.toggleFlyout()
        var panel = try XCTUnwrap(controller.panel)
        panel.sendEvent(try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0,
            windowNumber: panel.windowNumber, context: nil, characters: "\u{1b}", charactersIgnoringModifiers: "\u{1b}",
            isARepeat: false, keyCode: 53)))
        XCTAssertNil(controller.panel)
        controller.toggleFlyout()
        panel = try XCTUnwrap(controller.panel)
        controller.clicked(in: panel); XCTAssertTrue(controller.isFlyoutVisible)
        controller.clicked(in: controller.statusItem?.button?.window)
        XCTAssertTrue(controller.isFlyoutVisible, "The icon's own click toggles instead")
        controller.clicked(in: NSWindow()); XCTAssertFalse(controller.isFlyoutVisible)
        controller.toggleFlyout()
        controller.windowDidResignKey(Notification(name: NSWindow.didResignKeyNotification))
        XCTAssertEqual(dismissals, [.escape, .outsideClick, .focusLost])
        XCTAssertEqual(opened, 0); XCTAssertEqual(NSWorkspace.shared.frontmostApplication, front)
    }

    func testLockLocksAndOnlyOpenReachesTheDesktop() throws {
        let controller = make()
        controller.start()
        var dismissals: [VaultMenuBarController.Dismissal] = []
        controller.flyoutDismissed = { dismissals.append($0) }
        controller.toggleFlyout(); controller.lock()
        XCTAssertFalse(vault.isUnlocked); XCTAssertNil(controller.panel); XCTAssertEqual(opened, 0)
        // Unlock is this same action.
        controller.toggleFlyout(); controller.open()
        XCTAssertNil(controller.panel); XCTAssertEqual(opened, 1)
        XCTAssertEqual(dismissals, [.locked, .opened])
    }

    /// Frames of the laid-out views, because a headless bitmap of layer-backed SwiftUI can be blank.
    func testFlyoutFillsItsWidthAndFitsItsContentInEveryState() async throws {
        var heights: [String: CGFloat] = [:]
        for (state, unlocked, ssh) in [("empty", true, 0), ("one", true, 1), ("many", true, 9), ("locked", false, 9)] {
            let controller = make(unlocked: unlocked, ssh: ssh)
            try await start(controller); controller.toggleFlyout()
            let panel = try XCTUnwrap(controller.panel)
            XCTAssertLessThan(panel.frame.height, 300, "\(state) opens at its final height")
            try await wait("\(state) is laid out") { views(NSScrollView.self, in: panel.contentView).first?.frame.width == 360 }
            let scrolls = views(NSScrollView.self, in: panel.contentView)
            XCTAssertEqual(scrolls.count, 1, state)
            let scroll = try XCTUnwrap(scrolls.first)
            XCTAssertEqual(panel.frame.width, 360, state)
            XCTAssertEqual(scroll.convert(scroll.bounds, to: nil).width, 360, accuracy: 0.5, state)
            XCTAssertEqual(try XCTUnwrap(scroll.documentView).frame.width, 360, accuracy: 0.5, state)
            XCTAssertEqual(scroll.convert(scroll.bounds, to: nil).height, panel.frame.height, accuracy: 1, state)
            XCTAssertEqual(scroll.contentInsets.top, 54, accuracy: 0.5, state)
            heights[state] = panel.frame.height
            controller.stop()
        }
        let row = 38 + 2 * Kit.Space.m
        XCTAssertEqual(try XCTUnwrap(heights["many"]) - XCTUnwrap(heights["one"]), 2 * (row + 0.5), accuracy: 1, "At most three rows")
        XCTAssertGreaterThan(try XCTUnwrap(heights["locked"]), Kit.containerBarHeight)
        XCTAssertEqual(Kit.containerBarHeight, 54); XCTAssertEqual(Kit.Flyout.width, 360); XCTAssertEqual(Kit.Flyout.cornerRadius, 16)
    }

    func testOpenFlyoutFollowsAnAutomaticLock() async throws {
        let controller = make(ssh: 3)
        try await start(controller); controller.toggleFlyout()
        let panel = try XCTUnwrap(controller.panel)
        try await wait("fits") { panel.frame.height < 300 }
        let top = panel.frame.maxY, height = panel.frame.height
        vault.lock()
        try await wait("Locked hides the rows") { panel.frame.height < height - 100 }
        XCTAssertTrue(controller.isFlyoutVisible); XCTAssertEqual(panel.frame.maxY, top)
    }

    func testRecentSSHKeepsOnlySSHNewestFirst() {
        let history = AccessHistory(defaults: nil)
        history.clear()
        for (index, operation) in [AccessOperation.sshSign, .login, .sshUnlock, .unlock, .sshSign, .sshSign, .card].enumerated() {
            history.record(.vault, operation: operation, outcome: .allowed, date: Date(timeIntervalSince1970: Double(index)))
        }
        XCTAssertEqual(history.recentSSH().map(\.operation), [.sshSign, .sshSign, .sshUnlock])
        XCTAssertEqual(history.recentSSH().map(\.date.timeIntervalSince1970), [5, 4, 2])
        XCTAssertEqual(history.entries.count, 7)
    }

    // MARK: Grace extension points

    func testGraceSlotsShowOnlyWhileUnlockedAndActive() async throws {
        let controller = make()
        XCTAssertFalse(controller.showsGraceChip)
        controller.graceChip = AnyView(Text("0:42")); XCTAssertFalse(controller.showsGraceChip)
        controller.graceFraction = 0.7; XCTAssertTrue(controller.showsGraceChip)
        controller.graceFraction = 0; XCTAssertFalse(controller.showsGraceChip)
        controller.graceFraction = 1; vault.lock(); XCTAssertFalse(controller.showsGraceChip)
        vault.isUnlocked = true
        try await start(controller); controller.toggleFlyout()
        let panel = try XCTUnwrap(controller.panel)
        try await wait("fits") { panel.frame.height < 300 }
        let height = panel.frame.height
        controller.focalBand = AnyView(Color.clear.frame(height: 60))
        try await wait("The band adds its height") { abs(panel.frame.height - height - 60) < 1 }
        vault.lock()
        try await wait("Locked hides the band") { panel.frame.height < height }
        controller.closeFlyout(.toggle)
        controller.highlightsButton = true
        XCTAssertEqual(controller.statusItem?.button?.isHighlighted, true)
        controller.highlightsButton = false
        XCTAssertEqual(controller.statusItem?.button?.isHighlighted, false)
    }

    // MARK: Teardown

    func testStopRemovesEverythingAndReleasesTheController() async throws {
        weak var released: VaultMenuBarController?
        weak var item: NSStatusItem?
        try {
            let controller = make(ssh: 2)
            controller.start(); controller.toggleFlyout()
            released = controller; item = controller.statusItem
            let panel = try XCTUnwrap(controller.panel)
            controller.stop()
            XCTAssertNil(controller.statusItem); XCTAssertNil(controller.panel); XCTAssertFalse(panel.isVisible)
            controller.start(); XCTAssertNotNil(controller.statusItem, "A failed relaunch starts it again")
            controller.stop()
            controllers = []
        }()
        try await wait("Nothing keeps the controller") { released == nil && item == nil }
    }

    func testRelaunchAndTerminationRemoveTheItem() async throws {
        let relaunching = VaultMacDelegate(), first = make()
        first.start(); first.toggleFlyout(); relaunching.menuBar = first
        await relaunching.prepareForRelaunch()
        XCTAssertNil(relaunching.menuBar); XCTAssertNil(first.statusItem); XCTAssertNil(first.panel)
        let terminating = VaultMacDelegate(), second = make()
        second.start(); second.toggleFlyout(); terminating.menuBar = second
        terminating.applicationWillTerminate(Notification(name: NSApplication.willTerminateNotification))
        XCTAssertNil(terminating.menuBar); XCTAssertNil(second.statusItem); XCTAssertNil(second.panel)
    }
}
