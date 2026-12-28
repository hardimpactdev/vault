import AppKit
import DesignKit
import Observation
import SwiftUI

/// Everything SSH grace shows under Vault's menu bar icon.
///
/// It has one surface at a time. With the flyout closed, follow-ups appear in a popover anchored to
/// the icon. An open flyout takes over the waiting ones in its own band. A Touch ID panel closes both
/// when it opens. After that they work as before, so grace for one key stays visible and can be ended
/// while the panel for another is undecided. The popover can never become key, so it leaves the
/// keyboard with the app that is in use.
@MainActor @Observable final class SSHGraceSurface {
    static let toastLifetime: Duration = .seconds(6)
    static let noticeLifetime: Duration = .milliseconds(3600)
    /// The agent holds at most eight requests at once: one in the header and seven below it.
    static let itemLimit = 8

    let agent: MacSSHAgent
    @ObservationIgnored let menuBar: VaultMenuBarController
    /// What the popover or the flyout's band shows, in order of arrival.
    private(set) var items: [SSHFollowUp] = []
    /// The item in the header. It stays until another one waits and it does not.
    private(set) var primary: SSHFollowUp?
    var rows: [SSHFollowUp] { items.filter { $0.id != primary?.id } }
    private(set) var caretX: CGFloat = 0
    @ObservationIgnored private(set) var panel: SSHPopoverPanel?

    /// The icon's place on the screen. The demo has no icon and sets its own.
    @ObservationIgnored var place: () -> (button: NSRect, visible: NSRect)?
    @ObservationIgnored var pointer: () -> NSPoint = { NSEvent.mouseLocation }
    @ObservationIgnored var toastLifetime = SSHGraceSurface.toastLifetime
    @ObservationIgnored var noticeLifetime = SSHGraceSurface.noticeLifetime

    private struct Closing {
        var left: Duration
        var since: ContinuousClock.Instant
        let pausesOnHover: Bool
    }
    @ObservationIgnored private var closing: Closing?
    @ObservationIgnored private var closeTask: Task<Void, Never>?
    @ObservationIgnored private var hovering = false
    /// Whether the last update saw a Touch ID panel, to act only when one opens.
    @ObservationIgnored private var wasApproving = false
    @ObservationIgnored private var contentHeight: CGFloat = 0
    /// Whether the popover will close by itself. Nothing is scheduled once it is gone.
    var closesByItself: Bool { closeTask != nil }

    init(agent: MacSSHAgent, menuBar: VaultMenuBarController) {
        self.agent = agent
        self.menuBar = menuBar
        place = { [weak menuBar] in menuBar?.iconPlace }
        menuBar.graceChip = AnyView(SSHGraceChip(agent: agent))
        menuBar.flyoutVisibilityChanged = { [weak self] _ in self?.sync() }
        agent.onEvent = { [weak self] in self?.receive($0) }
        sync()
    }

    func stop() {
        agent.onEvent = nil
        menuBar.flyoutVisibilityChanged = nil
        items = []
        sync()
        menuBar.graceFraction = nil
        menuBar.graceChip = nil
    }

    // MARK: Events

    func receive(_ event: SSHGraceEvent) {
        switch event {
        case .tick:
            menuBar.graceFraction = agent.graceFraction
            return
        case .changed: break
        // Older notices are about the grace that this one replaced. Their button would end the new one.
        case .started: items.removeAll { $0.state != .waiting }
        case .waiting(let item):
            add(item)
            stopClosing()
        case .settled(let settled):
            settle(settled)
            // A client that only went away leaves a notice that is already closing as it was.
            let unchanged = closing != nil && settled.allSatisfy { $0.state == .withdrawn }
            if !unchanged, !items.contains(where: { $0.state == .waiting }) {
                let toast = settled.contains { $0.veto == nil && $0.state == .signed }
                close(after: toast ? toastLifetime : noticeLifetime, pausesOnHover: toast)
            }
        case .ended(let ended):
            settle(ended)
            close(after: noticeLifetime, pausesOnHover: false)
        case .locked: items = []
        }
        sync()
    }

    /// A request whose client went away leaves without a notice.
    private func settle(_ settled: [SSHFollowUp]) {
        for item in settled {
            if item.state == .withdrawn { items.removeAll { $0.id == item.id } } else { add(item) }
        }
    }

    private func add(_ item: SSHFollowUp) {
        if let index = items.firstIndex(where: { $0.id == item.id }) { items[index] = item } else { items.append(item) }
        while items.count > Self.itemLimit,
              let oldest = items.firstIndex(where: { $0.state != .waiting && $0.id != primary?.id }) { items.remove(at: oldest) }
    }

    /// Brings the icon, the flyout and the popover in line with the agent.
    private func sync() {
        let opensApproval = agent.isApproving && !wasApproving
        wasApproving = agent.isApproving
        if opensApproval {
            items.removeAll { $0.state != .waiting }
            menuBar.closeFlyout(.approval)
        }
        let covered = menuBar.isFlyoutVisible
        if !menuBar.isUnlocked { items = [] }
        // A notice that is out of sight is over. A waiting request is not.
        if covered { items.removeAll { $0.state != .waiting } }
        let current = items.first { $0.id == primary?.id }
        let waiting = items.first { $0.state == .waiting }
        primary = current?.state == .waiting ? current : waiting ?? current ?? items.first

        menuBar.graceFraction = agent.graceFraction
        if waiting == nil { menuBar.focalBand = nil }
        else if menuBar.focalBand == nil { menuBar.focalBand = AnyView(SSHGraceBand(surface: self)) }
        if items.isEmpty || covered { hidePanel() } else { showPanel() }
        menuBar.highlightsButton = panel != nil && waiting != nil
    }

    // MARK: Closing

    private func close(after left: Duration, pausesOnHover: Bool) {
        stopClosing()
        guard !items.isEmpty else { return }
        closing = Closing(left: left, since: .now, pausesOnHover: pausesOnHover)
        if !(pausesOnHover && hovering) { startClosing() }
    }

    /// Replaces the scheduled close, so there is never a second one that nothing can cancel.
    private func startClosing() {
        guard let left = closing?.left else { return }
        closeTask?.cancel()
        closing?.since = .now
        closeTask = Task { [weak self] in
            try? await Task.sleep(for: left)
            guard !Task.isCancelled, let self else { return }
            items = []
            sync()
        }
    }

    private func stopClosing() {
        closeTask?.cancel(); closeTask = nil
        closing = nil
    }

    func hover(_ inside: Bool) {
        guard inside != hovering else { return }
        hovering = inside
        guard let closing, closing.pausesOnHover else { return }
        if inside {
            closeTask?.cancel(); closeTask = nil
            self.closing?.left = max(.zero, closing.left - (.now - closing.since))
        } else { startClosing() }
    }

    // MARK: Popover

    private func showPanel() {
        guard panel == nil, place() != nil else { return }
        let panel = SSHPopoverPanel(contentRect: NSRect(x: 0, y: 0, width: Kit.Flyout.width, height: 1),
                                    styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        panel.isReleasedWhenClosed = false
        panel.isOpaque = false; panel.backgroundColor = .clear; panel.hasShadow = true
        panel.level = .statusBar
        panel.hidesOnDeactivate = false
        // Shown while Vault is hidden too, without bringing its windows back.
        panel.canHide = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        panel.animationBehavior = .none
        panel.isExcludedFromWindowsMenu = true
        let host = SSHPopoverHost(rootView: AnyView(SSHPopoverView(surface: self)
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { [weak self] height in
                self?.contentHeight = height
                // Outside SwiftUI's layout pass.
                DispatchQueue.main.async { self?.fit() }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)))
        host.sizingOptions = []
        host.safeAreaRegions = []
        host.hovered = { [weak self] in self?.hover($0) }
        panel.contentView = host
        self.panel = panel
        contentHeight = SSHPopoverView.estimatedHeight
        fit()
        // Measure before it is shown, so it opens at its final size.
        for _ in 0..<2 { host.needsLayout = true; host.layoutSubtreeIfNeeded() }
        fit()
        // It can open under a pointer that never moves. That is a hover like any other.
        hover(panel.frame.contains(pointer()))
        panel.orderFrontRegardless()
    }

    private func hidePanel() {
        stopClosing()
        hovering = false
        guard let panel else { return }
        self.panel = nil
        panel.orderOut(nil)
        panel.contentView = nil
    }

    /// The top edge stays under the icon. New rows only move the bottom edge.
    private func fit() {
        guard let panel, let place = place(), contentHeight.isFinite, contentHeight > 0 else { return }
        let frame = VaultMenuBarController.flyoutFrame(height: ceil(contentHeight), below: place.button, visibleFrame: place.visible)
        let caretX = SSHPopoverShape.caretX(pointingAt: place.button.midX, from: frame)
        if self.caretX != caretX { self.caretX = caretX }
        guard panel.frame != frame else { return }
        panel.setFrame(frame, display: true)
        panel.invalidateShadow()
    }
}

/// Never key and never main, so a click on it leaves the app in front, and its keyboard focus, alone.
/// It is not a `RequestWindow` and never claims the popup activation scope.
final class SSHPopoverPanel: NSPanel {
    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
}

/// Takes the first click and follows the pointer, both of which AppKit reserves for key windows.
private final class SSHPopoverHost: NSHostingView<AnyView> {
    var hovered: ((Bool) -> Void)?
    private var area: NSTrackingArea?

    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let area { removeTrackingArea(area) }
        let area = NSTrackingArea(rect: .zero, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect], owner: self)
        addTrackingArea(area)
        self.area = area
    }
    override func mouseEntered(with event: NSEvent) {
        super.mouseEntered(with: event)
        if event.trackingArea === area { hovered?(true) }
    }
    override func mouseExited(with event: NSEvent) {
        super.mouseExited(with: event)
        if event.trackingArea === area { hovered?(false) }
    }
}
