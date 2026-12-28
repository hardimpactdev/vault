import AppKit
import DesignKit
import Observation
import SwiftUI

/// Vault's menu bar icon and the flyout below it.
///
/// Everything here is event-driven: no timer, no polling, and the flyout's window, views and event
/// monitors exist only while it is open. Opening or dismissing it never activates Vault; only
/// Open and Unlock go through `openDesktop`.
@MainActor @Observable final class VaultMenuBarController: NSObject, NSWindowDelegate {
    enum Dismissal: Equatable { case toggled, escape, outsideClick, focusLost, spaceChanged, action, stopped }

    enum HeaderAction: CaseIterable {
        case lock, unlock, open
        var title: String {
            switch self {
            case .lock: "Lock"
            case .unlock: "Unlock"
            case .open: "Open"
            }
        }
    }

    /// Where the flyout hangs from, in screen coordinates.
    struct Anchor: Equatable {
        var button: NSRect
        var visibleFrame: NSRect
    }

    static let itemWidth: CGFloat = 32
    /// Space between the icon and the flyout, and between the flyout and the screen's edges.
    static let flyoutGap: CGFloat = 6

    // MARK: Extension points for SSH grace

    /// The SSH grace time left, from 1 down to 0. Fills the icon's chamber while Vault is unlocked.
    var graceFraction: Double? { didSet { if graceFraction != oldValue { updateButton() } } }
    /// Keeps the icon highlighted for another surface anchored to it. An open flyout always does.
    var highlightsButton = false { didSet { updateHighlight() } }
    /// Beside the title. Shown only while Vault is unlocked and grace is active.
    var graceChip: AnyView?
    /// Between the header and Recent SSH. Shown only while Vault is unlocked.
    var focalBand: AnyView?
    @ObservationIgnored var flyoutVisibilityChanged: ((Bool) -> Void)?
    @ObservationIgnored var flyoutDismissed: ((Dismissal) -> Void)?

    // MARK: State

    let vault: VaultSession
    let history: AccessHistory
    @ObservationIgnored private let lockVault: () -> Void
    @ObservationIgnored private let openDesktop: () -> Void
    @ObservationIgnored private let installsStatusItem: Bool
    @ObservationIgnored private(set) var statusItem: NSStatusItem?
    @ObservationIgnored private(set) var flyout: NSWindow?
    /// Replaced by demo captures and tests, which have no icon in the menu bar.
    @ObservationIgnored lazy var anchor: () -> Anchor? = { [weak self] in self?.statusItemAnchor() }
    @ObservationIgnored private var flyoutSize = CGSize(width: Kit.Flyout.width, height: Kit.Flyout.height)
    @ObservationIgnored private var lockObservation: Task<Void, Never>?
    @ObservationIgnored private var eventMonitors: [Any] = []
    @ObservationIgnored private var spaceObserver: NSObjectProtocol?

    var isGraceActive: Bool { vault.isUnlocked && (graceFraction ?? 0) > 0 }
    var headerActions: [HeaderAction] { vault.isUnlocked ? [.lock, .open] : [.unlock, .open] }
    var isObserving: Bool { lockObservation != nil || !eventMonitors.isEmpty || spaceObserver != nil }

    /// Test hosts and the public demo never add an icon to the real menu bar.
    static func installsStatusItem(testHost: Bool = MacVaultCoordinator.isTestHost, demo: Bool? = nil) -> Bool {
        #if VAULT_STUDIO
        return false
        #else
        #if DEBUG
        return !testHost && !(demo ?? MacDemo.enabled)
        #else
        return !testHost && !(demo ?? false)
        #endif
        #endif
    }

    init(coordinator: MacVaultCoordinator, history: AccessHistory = .shared,
         installsStatusItem: Bool = VaultMenuBarController.installsStatusItem(), openDesktop: @escaping () -> Void) {
        vault = coordinator.vault
        self.history = history
        self.installsStatusItem = installsStatusItem
        self.openDesktop = openDesktop
        lockVault = { [weak coordinator] in coordinator?.lock() }
        super.init()
    }

    deinit { lockObservation?.cancel() }

    // MARK: Status item

    func start() {
        guard installsStatusItem, statusItem == nil else { return }
        let item = NSStatusBar.system.statusItem(withLength: Self.itemWidth)
        statusItem = item
        if let button = item.button {
            button.imagePosition = .imageOnly
            button.target = self
            button.action = #selector(statusItemClicked)
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }
        updateButton()
        lockObservation = Task { [weak self, vault] in
            for await _ in Observations({ vault.isUnlocked }) {
                guard let self, !Task.isCancelled else { return }
                self.updateButton()
            }
        }
    }

    func stop() {
        dismissFlyout(.stopped)
        lockObservation?.cancel(); lockObservation = nil
        if let statusItem { NSStatusBar.system.removeStatusItem(statusItem) }
        statusItem = nil
    }

    private func updateButton() {
        guard let button = statusItem?.button else { return }
        button.image = VaultMenuBarIcon.image(graceFraction: isGraceActive ? graceFraction : nil)
        button.appearsDisabled = !vault.isUnlocked
        button.toolTip = vault.isUnlocked ? "Vault" : "Vault is locked"
        button.setAccessibilityLabel(vault.isUnlocked ? "Vault" : "Vault, locked")
    }

    private func updateHighlight() { statusItem?.button?.highlight(flyout != nil || highlightsButton) }

    @objc private func statusItemClicked() {
        toggleFlyout()
        // The button clears its own highlight once it has sent this action.
        DispatchQueue.main.async { [weak self] in self?.updateHighlight() }
    }

    private func statusItemAnchor() -> Anchor? {
        guard let button = statusItem?.button, let window = button.window,
              let screen = window.screen ?? NSScreen.main else { return nil }
        return Anchor(button: window.convertToScreen(button.convert(button.bounds, to: nil)), visibleFrame: screen.visibleFrame)
    }

    // MARK: Flyout

    func toggleFlyout() {
        if flyout == nil { showFlyout() } else { dismissFlyout(.toggled) }
    }

    func showFlyout() {
        guard flyout == nil, let anchor = anchor() else { return }
        let window = MacPopupWindow.makeBorderless(rootView: VaultMenuBarFlyout(controller: self),
                                                   escape: { [weak self] in self?.dismissFlyout(.escape) })
        flyout = window
        window.delegate = self
        // Lay out before the window shows, so that it opens at its content's height: KitFlyout
        // measures its content in the first pass and takes that height in the second.
        flyoutSize = CGSize(width: Kit.Flyout.width, height: Kit.Flyout.height)
        window.setFrame(Self.flyoutFrame(size: flyoutSize, anchor: anchor), display: false)
        for _ in 0..<2 { window.contentView?.layoutSubtreeIfNeeded() }
        window.setFrame(Self.flyoutFrame(size: flyoutSize, anchor: anchor), display: false)
        observeDismissal()
        MacPopupWindow.present(window)
        updateHighlight()
        flyoutVisibilityChanged?(true)
    }

    func dismissFlyout(_ reason: Dismissal) {
        guard let window = flyout else { return }
        // Cleared first: ordering the window out also reports that it lost key focus.
        flyout = nil
        eventMonitors.forEach(NSEvent.removeMonitor)
        eventMonitors = []
        if let spaceObserver { NSWorkspace.shared.notificationCenter.removeObserver(spaceObserver) }
        spaceObserver = nil
        window.delegate = nil
        window.orderOut(nil)
        window.contentView = nil
        updateHighlight()
        flyoutVisibilityChanged?(false)
        flyoutDismissed?(reason)
    }

    func perform(_ action: HeaderAction) {
        dismissFlyout(.action)
        switch action {
        case .lock: lockVault()
        case .unlock, .open: openDesktop()
        }
    }

    /// The flyout reports its laid-out size. The window follows outside SwiftUI's layout pass.
    func resizeFlyout(to size: CGSize) {
        guard size.height.isFinite, size.height > 0 else { return }
        flyoutSize = size
        DispatchQueue.main.async { [weak self] in
            guard let self, let window = flyout, let anchor = anchor() else { return }
            let frame = Self.flyoutFrame(size: flyoutSize, anchor: anchor)
            guard window.frame != frame else { return }
            window.setFrame(frame, display: true)
            window.invalidateShadow()
        }
    }

    /// Centred below the icon and moved inside the screen's visible frame.
    static func flyoutFrame(size: CGSize, anchor: Anchor) -> NSRect {
        let bounds = anchor.visibleFrame.insetBy(dx: flyoutGap, dy: flyoutGap)
        let height = min(ceil(size.height), bounds.height)
        let top = max(min(anchor.button.minY - flyoutGap, bounds.maxY), bounds.minY + height)
        let x = max(min(anchor.button.midX - size.width / 2, bounds.maxX - size.width), bounds.minX)
        return NSRect(x: x.rounded(), y: top - height, width: size.width, height: height)
    }

    private func observeDismissal() {
        let clicks: NSEvent.EventTypeMask = [.leftMouseDown, .rightMouseDown, .otherMouseDown]
        if let monitor = NSEvent.addGlobalMonitorForEvents(matching: clicks, handler: { [weak self] _ in
            MainActor.assumeIsolated { self?.pointerPressed(in: nil, at: NSEvent.mouseLocation) }
        }) { eventMonitors.append(monitor) }
        if let monitor = NSEvent.addLocalMonitorForEvents(matching: clicks, handler: { [weak self] event in
            self?.pointerPressed(in: event.window, at: NSEvent.mouseLocation)
            return event
        }) { eventMonitors.append(monitor) }
        spaceObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.activeSpaceDidChangeNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.dismissFlyout(.spaceChanged) }
        }
    }

    /// A press on the icon is left to its own action, which toggles the flyout.
    func pointerPressed(in window: NSWindow?, at point: NSPoint) {
        guard let flyout, window !== flyout, !isOnStatusItem(window: window, point: point) else { return }
        dismissFlyout(.outsideClick)
    }

    private func isOnStatusItem(window: NSWindow?, point: NSPoint) -> Bool {
        if let window, window === statusItem?.button?.window { return true }
        return statusItemAnchor()?.button.contains(point) == true
    }

    /// Another window took the keyboard, such as an SSH request or an app switched to with Command-Tab.
    func windowDidResignKey(_ notification: Notification) {
        guard NSEvent.pressedMouseButtons == 0 || !isOnStatusItem(window: nil, point: NSEvent.mouseLocation) else { return }
        dismissFlyout(.focusLost)
    }
}
