import AppKit
import DesignKit
import Observation
import SwiftUI

/// Vault's menu bar icon and the flyout below it.
///
/// Idle and locked cost nothing: the icon changes only when the lock state or the grace fraction
/// does, the flyout's window exists only while it is open, and there is no timer in either.
/// `SSHGraceSurface` sets the grace hooks while a grace period runs.
/// Only `open()` brings the desktop window forward. The flyout takes key focus for Escape, as a
/// nonactivating panel in the same activation scope as the request panels.
@MainActor @Observable final class VaultMenuBarController: NSObject, NSWindowDelegate {
    enum Dismissal: Equatable, Sendable { case toggle, escape, outsideClick, focusLost, locked, opened, approval, stopped }

    static let itemWidth: CGFloat = 32
    /// Between the menu bar and the flyout, and the least space to the screen's edges.
    static let gap: CGFloat = 4
    static let screenMargin: CGFloat = 8

    /// Test hosts and the public demo never add an item to the menu bar.
    static func isAvailable(testHost: Bool = MacVaultCoordinator.isTestHost, demo: Bool? = nil) -> Bool {
        #if DEBUG
        let demo = demo ?? MacDemo.enabled
        #else
        let demo = demo ?? false
        #endif
        return !testHost && !demo
    }

    // MARK: SSH grace

    /// How much of an SSH grace period is left, 0 to 1. Fills the shield's chamber while unlocked.
    var graceFraction: Double? { didSet { if graceFraction != oldValue { updateItem() } } }
    /// Draws the icon pressed even while the flyout is closed, for another panel anchored to it.
    var highlightsButton = false { didSet { updateHighlight() } }
    /// Beside the title, only while Vault is unlocked and a grace period runs.
    var graceChip: AnyView?
    /// Above Recent SSH, only while Vault is unlocked.
    var focalBand: AnyView?
    @ObservationIgnored var flyoutVisibilityChanged: ((Bool) -> Void)?
    @ObservationIgnored var flyoutDismissed: ((Dismissal) -> Void)?

    var showsGraceChip: Bool { isUnlocked && VaultMenuBarIcon.chamberFraction(graceFraction) != nil }

    // MARK: State

    enum Activity { case locked, empty, recent([SSHRecentRequest]) }
    /// What the flyout shows under its header. Locked, it carries no entries at all.
    var activity: Activity {
        guard isUnlocked else { return .locked }
        return agent.recent.isEmpty ? .empty : .recent(agent.recent)
    }

    private let agent: MacSSHAgent
    var isUnlocked: Bool { coordinator.vault.isUnlocked }
    private(set) var isFlyoutVisible = false
    @ObservationIgnored private(set) var statusItem: NSStatusItem?
    @ObservationIgnored private(set) var panel: NSPanel?
    @ObservationIgnored private let coordinator: MacVaultCoordinator
    @ObservationIgnored private let available: Bool
    @ObservationIgnored private let openDesktop: () -> Void
    @ObservationIgnored private var lockObservation: Task<Void, Never>?
    @ObservationIgnored private var clickMonitors: [Any] = []
    @ObservationIgnored private var contentHeight: CGFloat = 0
    @ObservationIgnored private var anchor: (button: NSRect, visible: NSRect)?

    init(coordinator: MacVaultCoordinator,
         available: Bool = VaultMenuBarController.isAvailable(), openDesktop: @escaping () -> Void) {
        self.coordinator = coordinator
        agent = coordinator.sshAgent
        self.available = available
        self.openDesktop = openDesktop
    }

    func start() {
        guard available, statusItem == nil else { return }
        let item = NSStatusBar.system.statusItem(withLength: Self.itemWidth)
        item.button?.imagePosition = .imageOnly
        item.button?.imageScaling = .scaleNone
        item.button?.target = self
        item.button?.action = #selector(toggleFlyout)
        statusItem = item
        updateItem()
        // Emits when the lock state changes and suspends in between.
        let vault = coordinator.vault
        lockObservation = Task { [weak self] in
            for await _ in Observations({ vault.isUnlocked }) { self?.updateItem() }
        }
    }

    func stop() {
        closeFlyout(.stopped)
        lockObservation?.cancel(); lockObservation = nil
        if let statusItem { NSStatusBar.system.removeStatusItem(statusItem) }
        statusItem = nil
    }

    // MARK: Actions

    func lock() {
        coordinator.lock()
        closeFlyout(.locked)
    }

    /// Open and Unlock both hand over to the desktop window, which asks for Touch ID when locked.
    func open() {
        closeFlyout(.opened)
        openDesktop()
    }

    // MARK: Icon

    private func updateItem() {
        guard let button = statusItem?.button else { return }
        let image = VaultMenuBarIcon.image(graceFraction: isUnlocked ? graceFraction : nil)
        if button.image !== image { button.image = image }
        button.appearsDisabled = !isUnlocked
        button.setAccessibilityLabel(isUnlocked ? "Vault, unlocked" : "Vault, locked")
        button.toolTip = "Vault"
    }

    private func updateHighlight() { statusItem?.button?.highlight(isFlyoutVisible || highlightsButton) }

    // MARK: Flyout

    @objc func toggleFlyout() {
        if isFlyoutVisible { closeFlyout(.toggle); return }
        guard let place = iconPlace else { return }
        showFlyout(below: place.button, visibleFrame: place.visible)
    }

    /// The icon and the usable area of its screen, in screen coordinates.
    var iconPlace: (button: NSRect, visible: NSRect)? {
        guard let button = statusItem?.button, let window = button.window,
              let screen = window.screen ?? NSScreen.main else { return nil }
        return (window.convertToScreen(button.convert(button.bounds, to: nil)), screen.visibleFrame)
    }

    func showFlyout(below button: NSRect, visibleFrame: NSRect) {
        guard panel == nil else { return }
        anchor = (button, visibleFrame)
        let panel = RequestWindow(contentRect: NSRect(x: 0, y: 0, width: Kit.Flyout.width, height: Kit.Flyout.height),
                                  styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        panel.escape = { [weak self] in self?.closeFlyout(.escape) }
        panel.isReleasedWhenClosed = false
        panel.isOpaque = false; panel.backgroundColor = .clear; panel.hasShadow = true
        panel.level = .statusBar
        panel.hidesOnDeactivate = false
        // Shown while Vault is hidden too, so the flyout never has to unhide the desktop window.
        panel.canHide = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        panel.animationBehavior = .none
        panel.isExcludedFromWindowsMenu = true
        let host = NSHostingView(rootView: VaultMenuBarFlyout(controller: self)
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { [weak self] height in
                self?.contentHeight = height
                // Outside SwiftUI's layout pass.
                DispatchQueue.main.async { self?.fit() }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top))
        host.sizingOptions = []
        host.safeAreaRegions = []
        panel.contentView = host
        self.panel = panel
        // KitFlyout starts at its full height and shrinks once it has measured its content. Let it
        // settle first, so the flyout opens at its final size.
        contentHeight = Kit.Flyout.height
        for _ in 0..<2 { host.needsLayout = true; host.layoutSubtreeIfNeeded() }
        fit()
        panel.delegate = self
        isFlyoutVisible = true
        // While a panel is key, NSApp.isActive is true even with another app in front. Without
        // this, a locked desktop window behind that app would start asking for Touch ID.
        panel.ownsActivation = true
        panel.makeKeyAndOrderFront(nil)
        watchClicks()
        updateHighlight()
        // The button clears its own highlight when the click that opened the flyout ends.
        DispatchQueue.main.async { [weak self] in self?.updateHighlight() }
        flyoutVisibilityChanged?(true)
    }

    func closeFlyout(_ reason: Dismissal) {
        guard let panel else { return }
        // Before orderOut, which resigns key and would report a second dismissal.
        panel.delegate = nil
        self.panel = nil
        anchor = nil
        clickMonitors.forEach(NSEvent.removeMonitor); clickMonitors = []
        isFlyoutVisible = false
        panel.orderOut(nil)
        panel.contentView = nil
        updateHighlight()
        flyoutVisibilityChanged?(false)
        flyoutDismissed?(reason)
    }

    private func fit() {
        guard let panel, let anchor, contentHeight.isFinite, contentHeight > 0 else { return }
        let frame = Self.flyoutFrame(height: ceil(contentHeight), below: anchor.button, visibleFrame: anchor.visible)
        guard panel.frame != frame else { return }
        panel.setFrame(frame, display: true)
        panel.invalidateShadow()
    }

    /// Centred below the icon, moved in from the edges of the screen.
    static func flyoutFrame(height: CGFloat, below button: NSRect, visibleFrame: NSRect) -> NSRect {
        let width = Kit.Flyout.width
        let highest = visibleFrame.maxX - screenMargin - width
        let x = max(visibleFrame.minX + screenMargin, min(button.midX - width / 2, highest))
        let top = min(button.minY, visibleFrame.maxY) - gap
        let height = min(height, visibleFrame.height - gap - screenMargin)
        let y = max(visibleFrame.minY + screenMargin, top - height)
        return NSRect(x: x.rounded(), y: y.rounded(), width: width, height: height)
    }

    // MARK: Dismissal

    private func watchClicks() {
        let clicks: NSEvent.EventTypeMask = [.leftMouseDown, .rightMouseDown, .otherMouseDown]
        if let monitor = NSEvent.addGlobalMonitorForEvents(matching: clicks, handler: { [weak self] _ in
            self?.clicked(in: nil)
        }) { clickMonitors.append(monitor) }
        if let monitor = NSEvent.addLocalMonitorForEvents(matching: clicks, handler: { [weak self] event in
            self?.clicked(in: event.window)
            return event
        }) { clickMonitors.append(monitor) }
    }

    /// A click on the icon is left to its own action, which would otherwise reopen the flyout.
    func clicked(in window: NSWindow?) {
        guard let panel, window !== panel else { return }
        if let window { if window === statusItem?.button?.window { return } } else if pointerIsOnButton { return }
        closeFlyout(.outsideClick)
    }

    private var pointerIsOnButton: Bool { statusItem?.button?.window?.frame.contains(NSEvent.mouseLocation) == true }

    /// Another app or window took over by keyboard, or an approval panel opened.
    func windowDidResignKey(_ notification: Notification) {
        if NSEvent.pressedMouseButtons != 0, pointerIsOnButton { return }
        closeFlyout(.focusLost)
    }
}
