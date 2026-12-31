import AppKit
import Observation
import SwiftUI
import DesignKit
import VaultCore

/// Extension-owned geometry. It is presentation state, never signing authority.
struct ChromePanelState: Codable, Equatable, Sendable {
    var windowID: Int
    var tabID: Int
    var revision: Int
    var left: Double
    var top: Double
    var width: Double
    var height: Double
    var contentInset: Double
    var visible: Bool
    var activeTab: Bool = true
    var minimized: Bool = false

    var isValid: Bool {
        windowID >= 0 && tabID >= 0 && revision >= 0 &&
        [left, top, width, height, contentInset].allSatisfy { $0.isFinite && abs($0) < 100_000 } &&
        width >= 100 && height >= 100 && contentInset >= 0 && contentInset < height
    }

    /// On whole points. Chrome's page zoom makes `contentInset` fractional
    /// (87.8 at 110%), and the window server keeps a window's frame on whole
    /// points, so a fractional target never matches the window's frame. The top
    /// edge rounds first, so a height change keeps it in place.
    func frame(panelHeight: CGFloat, desktopTop: CGFloat) -> NSRect {
        let top = (desktopTop - top - contentInset - 16).rounded()
        return NSRect(x: (left + width - ChromePasskeyView.width - 16).rounded(), y: top - panelHeight,
                      width: ChromePasskeyView.width, height: panelHeight)
    }
}

/// Where Conn's passkey window opens when the request carries an anchor: the top-right
/// corner of Conn's browser content, over it. Placement only; it decides nothing else.
enum ConnPasskeyPlacement {
    /// The gap between the anchor's top and right edges and the window.
    static let inset: CGFloat = 12

    /// A display in AppKit's global coordinates (bottom-left origin, y up).
    struct Screen: Equatable {
        var frame: NSRect
        var visibleFrame: NSRect
    }

    @MainActor static var screens: [Screen] { NSScreen.screens.map { Screen(frame: $0.frame, visibleFrame: $0.visibleFrame) } }

    /// The display that holds most of the anchor. Nil when the anchor touches none.
    static func screen(for anchor: NSRect, in screens: [Screen]) -> Screen? {
        var best: (screen: Screen, area: CGFloat)?
        for screen in screens {
            let overlap = screen.frame.intersection(anchor)
            guard !overlap.isNull, overlap.width > 0, overlap.height > 0 else { continue }
            let area = overlap.width * overlap.height
            if area > (best?.area ?? 0) { best = (screen, area) }
        }
        return best?.screen
    }

    /// The window frame for `size`, or nil when the anchor is missing or off every screen.
    /// Whole points, inside the visible frame (menu bar and Dock stay clear).
    static func frame(anchor: VaultPasskeyAnchor?, size: CGSize, screens: [Screen]) -> NSRect? {
        guard let anchor, anchor.isValid, size.width > 0, size.height > 0,
              let screen = screen(for: anchor.rect, in: screens) else { return nil }
        let visible = screen.visibleFrame
        let right = anchor.rect.maxX - inset, top = anchor.rect.maxY - inset
        // The size never changes. On a display smaller than the panel, the left and top edges stay in view.
        let x = max(min(right - size.width, visible.maxX - size.width), visible.minX)
        let y = min(max(top - size.height, visible.minY), visible.maxY - size.height)
        return NSRect(x: x.rounded(), y: y.rounded(), width: size.width, height: size.height)
    }
}

/// One window for one ceremony. A short lease fails hidden when Chrome stops sending state.
@MainActor @Observable final class ChromePasskeyPanel: NSObject, NSWindowDelegate {
    private(set) var state: ChromePanelState?
    /// On screen for this ceremony, through brief blips. Prompts live while it holds.
    private(set) var visible = false
    private(set) var window: NSWindow?
    #if DEBUG
    var demoFingerprint = false
    #endif
    @ObservationIgnored weak var controller: ChromeFillController?
    @ObservationIgnored private var receivedAt: ContinuousClock.Instant?
    @ObservationIgnored private var timer: Task<Void, Never>?
    @ObservationIgnored private var observers: [NSObjectProtocol] = []
    @ObservationIgnored var browserIsFrontmost: (@MainActor (ChromePanelState) -> Bool)?
    @ObservationIgnored var browserBundleIdentifier = "com.google.Chrome"
    @ObservationIgnored private var browserWindowID: Int?
    @ObservationIgnored private var browserFrame: CGRect?
    @ObservationIgnored private var hasPresented = false
    @ObservationIgnored private var tookKey = false
    /// Conn's ceremony: no browser tab to follow. The panel sits at the top centre of the
    /// screen under the pointer, and is current whenever it is on screen. It never signs
    /// for a hidden panel, and the Touch ID check of the ceremony still applies.
    @ObservationIgnored var standalone = false
    @ObservationIgnored private var standaloneTop: CGFloat?
    /// Conn's browser content, when the request said where it is. The panel then opens at its
    /// top-right corner. Nil, or off every screen, keeps the top-centre placement.
    @ObservationIgnored var anchor: VaultPasskeyAnchor?
    @ObservationIgnored var anchorScreens: @MainActor () -> [ConnPasskeyPlacement.Screen] = { ConnPasskeyPlacement.screens }
    /// The screen the panel opens on, injectable for fixtures.
    @ObservationIgnored var standaloneScreen: @MainActor () -> NSRect = {
        let pointer = NSEvent.mouseLocation
        return (NSScreen.screens.first { NSMouseInRect(pointer, $0.frame, false) } ?? NSScreen.main ?? NSScreen.screens.first)?.visibleFrame
            ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
    }
    @ObservationIgnored var present: @MainActor (NSWindow, Bool) -> Void = { window, takingKey in
        MacPopupWindow.present(window, takingKey: takingKey)
    }
    /// Gives the keyboard back to the browser, injectable for fixtures.
    @ObservationIgnored var activateBrowser: @MainActor (String) -> Void = { bundleIdentifier in
        guard !MacVaultCoordinator.isTestHost else { return }
        NSRunningApplication.runningApplications(withBundleIdentifier: bundleIdentifier).first?.activate()
    }
    /// The move draws nothing new, so it asks for no redisplay. Tests count moves here.
    @ObservationIgnored var move: @MainActor (NSWindow, NSRect) -> Void = { window, frame in
        window.setFrame(frame, display: false)
    }

    /// How long a lost focus or window order may last before it counts as hidden.
    /// Brief blips keep the same panel, prompt and Touch ID control on screen.
    static let hideGrace: Duration = .milliseconds(600)
    /// Chrome's own popups (link status bubble, tab hover card, tooltips) are
    /// separate windows above the browser window, within this margin of its frame.
    static let popupMargin: CGFloat = 8

    private enum Presence { case current, interrupted, hidden }
    @ObservationIgnored private var interruptedSince: ContinuousClock.Instant?

    /// True only while this panel's tab is on screen right now. Signing checks it.
    var current: Bool { standalone ? window?.isVisible == true : presence == .current }

    /// Wait through the same grace period used for presentation. Never sign
    /// on the strength of the grace period itself.
    func awaitCurrent() async -> Bool {
        let deadline = ContinuousClock.now + Self.hideGrace
        while visible, presence == .interrupted, ContinuousClock.now < deadline, !Task.isCancelled {
            try? await Task.sleep(for: .milliseconds(25))
        }
        return !Task.isCancelled && visible && current
    }

    /// A hidden tab, minimized window or lapsed lease hides at once. Focus and
    /// window order can blip, so the panel waits `hideGrace` before hiding for them.
    private var presence: Presence {
        if standalone { return window == nil ? .hidden : .current }
        guard let state, state.activeTab, !state.minimized, let receivedAt,
              receivedAt.duration(to: .now) < .seconds(2) else { return .hidden }
        // Non-key presentation relies on Chrome's focused-window state. Only a
        // visible panel actually holding key focus may cover Chrome's focus loss;
        // native browser-window ownership still applies.
        guard state.visible || (window?.isVisible == true && window?.isKeyWindow == true) else { return .interrupted }
        if let browserIsFrontmost { return browserIsFrontmost(state) ? .current : .interrupted }
        guard let windows = Self.browserWindows(bundleIdentifier: browserBundleIdentifier),
              let front = Self.frontmost(windows, boundID: browserWindowID, state: state) else { return .interrupted }
        browserWindowID = front.id
        browserFrame = front.frame
        return .current
    }

    func update(_ state: ChromePanelState) {
        guard state.isValid else { return }
        if let old = self.state {
            guard state.windowID == old.windowID, state.tabID == old.tabID, state.revision > old.revision else { return }
        }
        self.state = state
        receivedAt = .now
        refresh()
    }

    func show(controller: ChromeFillController) {
        self.controller = controller
        guard window == nil else { refresh(); return }
        let window = MacPopupWindow.make(width: ChromePasskeyView.width, delegate: self,
            rootView: ChromePasskeyView(controller: controller, panel: self),
            escape: { [weak controller] in controller?.passkeyEscape() })
        window.isOpaque = false
        window.backgroundColor = .clear
        window.isMovableByWindowBackground = false
        window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary]
        window.contentView?.wantsLayer = true
        window.contentView?.layer?.cornerRadius = MacPopupWindow.cornerRadius
        window.contentView?.layer?.masksToBounds = true
        self.window = window
        let center = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.didActivateApplicationNotification, NSWorkspace.activeSpaceDidChangeNotification] {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.refresh() }
            })
        }
        timer = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(100))
                guard !Task.isCancelled else { return }
                self?.refresh()
            }
        }
        refresh()
    }

    func refresh() {
        guard let window, standalone || state != nil else { return }
        let presence = presence
        if presence == .interrupted { interruptedSince = interruptedSince ?? .now } else { interruptedSince = nil }
        let show = presence == .current || (visible && presence == .interrupted &&
            interruptedSince.map { $0.duration(to: .now) < Self.hideGrace } == true)
        if presence == .current {
            let frame: NSRect
            if standalone, let anchored = ConnPasskeyPlacement.frame(anchor: anchor,
                size: CGSize(width: ChromePasskeyView.width, height: window.frame.height), screens: anchorScreens()) {
                // The top-right corner stays on the anchor, so the panel grows downward.
                frame = anchored
            } else if standalone {
                // The top edge is fixed at first show, so the panel grows downward.
                let screen = standaloneScreen()
                let top = standaloneTop ?? (screen.maxY - 120)
                standaloneTop = top
                frame = NSRect(x: (screen.midX - ChromePasskeyView.width / 2).rounded(), y: top - window.frame.height,
                               width: ChromePasskeyView.width, height: window.frame.height)
            } else if let state {
                // Chrome commits extension bounds after a drag. The bound native
                // window's live frame keeps this panel moving during the drag too.
                var geometry = state
                if let browserFrame {
                    geometry.left = browserFrame.minX; geometry.top = browserFrame.minY
                    geometry.width = browserFrame.width; geometry.height = browserFrame.height
                }
                frame = geometry.frame(panelHeight: window.frame.height, desktopTop: NSScreen.screens.first?.frame.maxY ?? 0)
            } else { return }
            // Only a real move. The 100 ms refresh once moved the window ten times a
            // second when the target was a fraction of a point off (a zoomed page).
            if Self.needsMove(window.frame, to: frame) { move(window, frame) }
            if !window.isVisible {
                // Conditional mediation can offer a passkey alongside a login
                // without taking keyboard focus from the password picker.
                let takingKey = !hasPresented && controller?.request?.focusPanel != false
                hasPresented = true
                tookKey = tookKey || takingKey
                present(window, takingKey)
            }
        } else if !show {
            interruptedSince = nil
            if window.isVisible { window.orderOut(nil) }
        }
        if visible != show {
            visible = show
            controller?.passkeyVisibilityChanged(show)
        }
    }

    /// The user chose to type here. A panel that opened without the keyboard takes it now.
    func takeFocus() {
        guard let window, window.isVisible, !window.isKeyWindow else { return }
        tookKey = true
        present(window, true)
    }

    /// Less than half a point is the window server's rounding, not a move.
    static func needsMove(_ current: NSRect, to target: NSRect) -> Bool {
        abs(current.minX - target.minX) >= 0.5 || abs(current.minY - target.minY) >= 0.5 ||
            abs(current.width - target.width) >= 0.5 || abs(current.height - target.height) >= 0.5
    }

    func resize(_ size: CGSize) {
        guard size.height.isFinite, size.height > 0 else { return }
        DispatchQueue.main.async { [weak self] in
            guard let self, let window else { return }
            MacPopupWindow.fit(window, width: ChromePasskeyView.width, height: size.height)
            refresh()
        }
    }

    func close() {
        // A click can make a passive panel key without `takeFocus`.
        let returnFocus = (tookKey || controller?.isConditional == true) && window?.isKeyWindow == true
        tookKey = false
        timer?.cancel(); timer = nil
        for observer in observers { NSWorkspace.shared.notificationCenter.removeObserver(observer) }
        observers = []
        visible = false
        window?.orderOut(nil); window?.contentView = nil; window = nil
        controller = nil
        hasPresented = false
        // Give the keyboard back to the browser. Never raise Vault's own window.
        if returnFocus { activateBrowser(browserBundleIdentifier) }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool { controller?.finish(); return false }

    /// Bounds and owner PID are public window-server metadata, even without screen recording.
    static func chromeIsFrontmost(_ state: ChromePanelState) -> Bool {
        windowIsFrontmost(state, bundleIdentifier: "com.google.Chrome")
    }

    static func windowIsFrontmost(_ state: ChromePanelState, bundleIdentifier: String) -> Bool {
        guard let windows = browserWindows(bundleIdentifier: bundleIdentifier) else { return false }
        return frontmost(windows, boundID: nil, state: state) != nil
    }

    /// The browser window that holds the tab, when it is the front window of its
    /// app. `windows` run front to back. Before binding, the window must match
    /// the extension's bounds; after binding, its window number. Windows above it
    /// within its frame are the browser's own popups and do not cover the tab.
    static func frontmost(_ windows: [(id: Int, frame: CGRect)], boundID: Int?,
                          state: ChromePanelState) -> (id: Int, frame: CGRect)? {
        guard let index = windows.firstIndex(where: { window in
            if let boundID { return window.id == boundID }
            return matches(window.frame, state)
        }) else { return nil }
        let browser = windows[index]
        let area = browser.frame.insetBy(dx: -popupMargin, dy: -popupMargin)
        guard windows[..<index].allSatisfy({ area.contains($0.frame) }) else { return nil }
        return browser
    }

    private static func matches(_ frame: CGRect, _ state: ChromePanelState) -> Bool {
        abs(frame.minX - state.left) < 3 && abs(frame.minY - state.top) < 3 &&
            abs(frame.width - state.width) < 3 && abs(frame.height - state.height) < 3
    }

    /// The frontmost app's normal windows, front to back, when it is the browser.
    private static func browserWindows(bundleIdentifier: String) -> [(id: Int, frame: CGRect)]? {
        guard let app = NSWorkspace.shared.frontmostApplication, app.bundleIdentifier == bundleIdentifier,
              let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]]
        else { return nil }
        return windows.compactMap { window in
            guard (window[kCGWindowOwnerPID as String] as? Int32) == app.processIdentifier,
                  (window[kCGWindowLayer as String] as? Int) == 0,
                  let id = window[kCGWindowNumber as String] as? Int,
                  let bounds = window[kCGWindowBounds as String] as? [String: CGFloat],
                  let x = bounds["X"], let y = bounds["Y"], let width = bounds["Width"], let height = bounds["Height"]
            else { return nil }
            return (id, CGRect(x: x, y: y, width: width, height: height))
        }
    }

}

struct ChromePasskeyView: View {
    @Bindable var controller: ChromeFillController
    @Bindable var panel: ChromePasskeyPanel
    static let width: CGFloat = 360
    /// One left edge for every line: header, identity, Touch ID and footer.
    static let inset: CGFloat = 20
    /// The icon column. Identity icons and the Touch ID control share it, so
    /// every row's text starts at the same x.
    static let icon: CGFloat = 26
    static let iconGap: CGFloat = 10
    /// The header's capitals start one side inset (20 pt) from the top edge.
    static let topInset: CGFloat = 16
    /// Lists keep their rounded surface but sit outside the edge, so their
    /// icons and text land on it: BrowserRequestList's 4 pt plus the row inset.
    private static let listBleed: CGFloat = 4 + Kit.rowInset - 4
    #if DEBUG
    var fixtureFingerprint = false
    #endif

    /// One step of the ceremony. Each step has one clear action.
    enum Step { case setup, locked, loading, choose, verifying, signing, failed, none }

    var step: Step {
        guard controller.vault?.cache != nil else { return .setup }
        guard controller.vault?.isUnlocked == true else { return .locked }
        // The Touch ID or master password check for this one sign-in.
        if controller.usingPasskey, controller.activeApproval != nil { return .verifying }
        if controller.usingPasskey { return .signing }
        switch controller.passkeyLookup {
        case .pending, .loading, .finished: return .loading
        case .failed: return .failed
        case .loaded:
            guard controller.offerRevision == controller.vault?.authorizationGeneration else { return .loading }
            if controller.message != nil { return .failed }
            return controller.browserPasskeys.isEmpty ? .none : .choose
        }
    }

    private var host: String { controller.request?.host ?? "this website" }

    private var status: String {
        switch step {
        case .setup: "Vault needs to sync first"
        case .locked: "Vault is locked"
        case .loading: "Looking for passkeys"
        case .choose: "Choose an identity"
        case .verifying: "Confirm it is you"
        case .signing: "Signing in…"
        case .failed: "Sign-in did not finish"
        case .none: "No passkey in Vault"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header.padding(.bottom, 14)
            VStack(alignment: .leading, spacing: 12) { content }
            if step != .none { footer }
        }
        // No title-bar row: the header's capitals sit one side inset from the top.
        .padding(.horizontal, Self.inset).padding(.top, Self.topInset)
        .padding(.bottom, step == .none ? Self.inset : 0)
        .frame(width: Self.width).fixedSize(horizontal: false, vertical: true)
        .background(ApprovalSurfaceBackground())
        .clipShape(RoundedRectangle(cornerRadius: MacPopupWindow.cornerRadius))
        .overlay { RoundedRectangle(cornerRadius: MacPopupWindow.cornerRadius).strokeBorder(Color.kitBorder, lineWidth: 0.5).allowsHitTesting(false) }
        .kitAppearance().vaultPrivate()
        .onGeometryChange(for: CGSize.self) { $0.size } action: { panel.resize($0) }
    }

    /// Title on the shared left edge; close at the top right, on the title's line.
    private var header: some View {
        HStack(alignment: .top, spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: "Sign in to \(host)").font(.kitTitle).lineLimit(1).truncationMode(.middle)
                Text(status).font(.kitDetail).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 0)
            // Centred on the title's 17 pt line. The 22 pt circle reaches past the
            // text edge, so the × glyph itself sits on the rows' trailing edge.
            PopupCloseButton { controller.finish() }
                .padding(.top, -(PopupCloseButton.size - 17) / 2)
                .padding(.trailing, -(PopupCloseButton.size - 10) / 2)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder private var content: some View {
        switch step {
        case .setup:
            Text("Sign in to Vault and sync, then try again.").font(.kitBody).foregroundStyle(.secondary)
        case .locked:
            if let approval = controller.activeApproval {
                confirmation(approval, prompt: "Touch ID to unlock and sign in",
                    passwordPrompt: "Enter your master password to unlock Vault and sign in.")
            } else if controller.passkeyCancelled { stopped } else { progress("Unlocking Vault…") }
        case .loading:
            progress("Looking for a passkey for \(host)…")
        case .choose:
            identities(controller.browserPasskeys)
        case .verifying:
            if let key = controller.selectedPasskey {
                selected(key) { EmptyView() }
            }
            if let approval = controller.activeApproval {
                confirmation(approval, prompt: "Touch ID to sign in",
                    passwordPrompt: "Enter your master password to sign in.")
            }
        case .signing:
            if let key = controller.selectedPasskey { choice(key) } else { progress("Signing in…") }
        case .failed:
            KitGroup { KitNotice(controller.message ?? "", icon: .alert, tone: .error) }
                .padding(.horizontal, -Self.listBleed)
            if let key = controller.selectedPasskey {
                selected(key) {
                    Button("Try again") { controller.retryPasskey() }.buttonStyle(.kit)
                        .accessibilityIdentifier("chrome-passkey-retry")
                }
                let others = controller.browserPasskeys.filter { $0.id != key.id }
                if !others.isEmpty {
                    Text("Other identities").font(.kitDetail).foregroundStyle(.secondary).padding(.bottom, -4)
                    identities(others)
                }
            } else if controller.passkeyLookup == .failed {
                Button("Try again") { controller.retryPasskey() }.buttonStyle(.kit)
                    .accessibilityIdentifier("chrome-passkey-retry")
            } else if !controller.browserPasskeys.isEmpty {
                identities(controller.browserPasskeys)
            }
        case .none:
            Text("Vault has no passkey saved for \(host).")
                .font(.kitBody).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            // Conn has no other provider: the request just ends.
            Button(controller.ceremonyPolicy.standalone ? "Close" : "Use another provider") { controller.useBrowser() }.buttonStyle(.kit)
                .accessibilityIdentifier(controller.ceremonyPolicy.standalone ? "chrome-passkey-close" : "chrome-passkey-another-provider")
        }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 0) {
            Rectangle().fill(Color.kitSeparator).frame(height: 0.5).padding(.horizontal, -Self.inset)
            Button(controller.ceremonyPolicy.standalone ? "Cancel" : "Use another provider") { controller.useBrowser() }
                .buttonStyle(.plain).font(.kitDetail).foregroundStyle(.secondary)
                .frame(height: 40)
                .accessibilityIdentifier(controller.ceremonyPolicy.standalone ? "chrome-passkey-cancel" : "chrome-passkey-another-provider")
        }
        .padding(.top, 14)
    }

    /// The identity that signs, marked with a check. With several matches every
    /// identity stays in view; clicks wait until this sign-in ends.
    @ViewBuilder private func choice(_ key: VaultPasskey) -> some View {
        let keys = controller.browserPasskeys.contains { $0.id == key.id } ? controller.browserPasskeys : [key]
        BrowserRequestList(count: keys.count) {
            ForEach(keys) { other in
                let isSelected = other.id == key.id
                Button {
                    if !isSelected { controller.choosePasskey(other) }
                } label: {
                    identity(other) {
                        if isSelected {
                            KitIconImage(.check, size: 11, weight: .semibold).foregroundStyle(.primary)
                        }
                    }
                    // One identity: the list frame and its check suffice. A fill inside
                    // that frame would read as a second, nested container.
                    .background(isSelected && keys.count > 1 ? Color.kitSelection : .clear,
                                in: RoundedRectangle(cornerRadius: Kit.Radius.row, style: .continuous))
                    .contentShape(RoundedRectangle(cornerRadius: Kit.Radius.row, style: .continuous))
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
                .accessibilityIdentifier(isSelected ? "chrome-passkey-selected" : "chrome-passkey-other")
            }
        }
        .padding(.horizontal, -Self.listBleed)
        .accessibilityElement(children: .contain)
    }

    /// The unlock's Touch ID stopped. Try again asks with Touch ID; the password stays one click away.
    private var stopped: some View {
        row {
            KitIconImage(.touchID, size: 20).foregroundStyle(.tertiary)
        } text: {
            Text(controller.passkeyStopReason).font(.kitBody)
            passwordLink
        } trailing: {
            Button("Try again") { controller.retryPasskey() }.buttonStyle(.kit)
                .accessibilityIdentifier("chrome-passkey-retry")
        }
    }

    private var passwordLink: some View {
        Button("Use master password") { controller.passkeyPassword() }
            .buttonStyle(.plain).font(.kitDetail).foregroundStyle(.secondary)
            .accessibilityIdentifier("chrome-passkey-use-password")
    }

    /// A row on the shared edge: icon column, text, optional trailing control.
    private func row<Icon: View, Label: View, Trailing: View>(@ViewBuilder icon: () -> Icon,
        @ViewBuilder text: () -> Label, @ViewBuilder trailing: () -> Trailing) -> some View {
        HStack(spacing: Self.iconGap) {
            icon().frame(width: Self.icon, height: Self.icon)
            VStack(alignment: .leading, spacing: 1) { text() }
            Spacer(minLength: 8)
            trailing()
        }
        .frame(minHeight: BrowserRequestRow.height)
    }

    private func identities(_ keys: [VaultPasskey]) -> some View {
        BrowserRequestList(count: keys.count) {
            ForEach(keys) { key in
                BrowserRequestRow(item: item(key), server: controller.vault?.cache?.server,
                    title: key.title, detail: key.info.userNameForUi ?? "") {
                    controller.choosePasskey(key)
                }
            }
        }
        .padding(.horizontal, -Self.listBleed)
    }

    /// The picked identity, kept in view after a failed sign-in.
    private func selected<Trailing: View>(_ key: VaultPasskey, @ViewBuilder trailing: () -> Trailing) -> some View {
        BrowserRequestList(count: 1) { identity(key, trailing: trailing) }
            .padding(.horizontal, -Self.listBleed)
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("chrome-passkey-selected")
    }

    /// One identity row: icon, name and username, a trailing control.
    private func identity<Trailing: View>(_ key: VaultPasskey, @ViewBuilder trailing: () -> Trailing) -> some View {
        HStack(spacing: Self.iconGap) {
            if let item = item(key) { ItemIcon(item: item, server: controller.vault?.cache?.server, size: Self.icon) }
            else {
                KitIconImage(.key, size: 13).foregroundStyle(.secondary).frame(width: Self.icon, height: Self.icon)
                    .background(Color.kitTile, in: RoundedRectangle(cornerRadius: Self.icon * 0.24, style: .continuous))
            }
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: key.title).font(.kitBody).lineLimit(1)
                if let user = key.info.userNameForUi, !user.isEmpty {
                    Text(verbatim: user).font(.kitDetail).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            Spacer(minLength: 8)
            trailing()
        }
        .padding(.horizontal, Kit.rowInset - 4)
        .frame(height: BrowserRequestRow.height)
    }

    /// Touch ID in the icon column with the master password one click away, or the password field.
    @ViewBuilder private func confirmation(_ approval: SSHApproval, prompt: String, passwordPrompt: String) -> some View {
        if approval.mode == .biometric {
            row {
                authentication(approval)
            } text: {
                Text(prompt).font(.kitBody)
                passwordLink
            } trailing: { EmptyView() }
        } else {
            VStack(alignment: .leading, spacing: 8) {
                Text(passwordPrompt).font(.kitDetail).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                authentication(approval)
            }
        }
    }

    private func progress(_ text: String) -> some View {
        row {
            ProgressView().controlSize(.small)
        } text: {
            Text(text).font(.kitBody).foregroundStyle(.secondary).lineLimit(1)
        } trailing: { EmptyView() }
    }

    private func item(_ key: VaultPasskey) -> VaultItem? {
        controller.vault?.items.first { $0.id == key.info.cipherId }
    }

    private func authentication(_ approval: SSHApproval) -> some View {
        var view = ApprovalAuthenticationView(approval: approval, focusRevision: controller.passkeyPasswordRevision,
            clearPassword: { controller.clearPasskeyPassword() }, isCurrent: { controller.activeApproval === approval },
            startsAuthentication: panel.visible, accessibilityPrefix: "chrome-passkey", compactSize: Self.icon)
        #if DEBUG
        view.fixtureFingerprint = fixtureFingerprint || panel.demoFingerprint
        #endif
        return view
    }
}
