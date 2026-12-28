import AppKit
import DesignKit
import Observation
import SwiftUI

/// A DesignKit pop-up window: titled and frosted, with no title and no traffic lights.
/// Each panel draws its one close control, a quiet `PopupCloseButton` at the top right.
/// It takes its SwiftUI view's height and keeps its top edge as that height changes.
@MainActor enum MacPopupWindow {
    /// The corner radius of panels that draw their own shape. The window's layer uses it too.
    static let cornerRadius: CGFloat = 20

    static func make<Content: View>(width: CGFloat, delegate: NSWindowDelegate?, rootView: Content,
                                    escape: (() -> Void)? = nil) -> NSWindow {
        let host = NSHostingView(rootView: rootView)
        // Minimum/maximum constraints can retain a previous state's size.
        // The root view reports its complete laid-out size instead.
        host.sizingOptions = []
        // The view reaches under the transparent title bar; its own padding clears the close button.
        host.safeAreaRegions = []
        // Keep AppKit from adding title-bar height to the hosting view's
        // ideal size during later layout/appearance updates.
        let container = NSView(frame: NSRect(x: 0, y: 0, width: width, height: 200))
        host.frame = container.bounds
        host.autoresizingMask = [.width, .height]
        container.addSubview(host)
        let mask: NSWindow.StyleMask = [.titled, .closable, .fullSizeContentView, .nonactivatingPanel]
        let window = RequestWindow(contentRect: container.bounds, styleMask: mask, backing: .buffered, defer: false)
        window.escape = escape
        window.hidesOnDeactivate = false
        window.level = .floating
        window.titleVisibility = .hidden; window.titlebarAppearsTransparent = true
        window.isRestorable = false; window.delegate = delegate; window.isReleasedWhenClosed = false
        window.isMovableByWindowBackground = true
        // The panel's own PopupCloseButton replaces the traffic lights. The window stays
        // closable, so performClose and Command-W still reach the delegate's windowShouldClose.
        for button in [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton] {
            window.standardWindowButton(button)?.isHidden = true
        }
        window.contentView = container
        window.center()
        return window
    }

    /// A non-activating window for content that draws its own shape, such as the menu bar flyout.
    /// It hangs above other apps on any space, including a full-screen one.
    static func makeBorderless<Content: View>(rootView: Content, escape: @escaping () -> Void) -> NSWindow {
        let host = NSHostingView(rootView: rootView)
        host.sizingOptions = []
        host.safeAreaRegions = []
        let window = RequestWindow(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        window.escape = escape
        window.hidesOnDeactivate = false
        window.level = .statusBar
        window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient, .ignoresCycle]
        window.isOpaque = false; window.backgroundColor = .clear; window.hasShadow = true
        window.isRestorable = false; window.isReleasedWhenClosed = false
        window.contentView = host
        return window
    }

    /// Key request panels do not represent desktop intent, even when AppKit
    /// reports this process active. All desktop consumers consult this scope.
    static let activationChanged = Notification.Name("VaultPopupActivationChanged")
    static var ownsActivation: Bool {
        NSApp.windows.contains { ($0 as? RequestWindow)?.ownsActivation == true }
    }

    static func present(_ window: NSWindow) {
        present(window, takingKey: true)
    }

    static func present(_ window: NSWindow, takingKey: Bool) {
        // Clear AppKit's hidden-window restoration only for windows already
        // hidden. A visible desktop stays in its existing position behind Chrome.
        // canBecomeMain itself becomes false while a window is hidden. A minimized
        // window stays minimized when the app unhides, so it keeps its place in the Dock.
        let hiddenDesktops = NSApp.windows.filter {
            !($0 is NSPanel) && $0.styleMask.contains(.titled) && !$0.isVisible && !$0.isMiniaturized
        }
        hiddenDesktops.forEach { $0.orderOut(nil) }
        (window as? RequestWindow)?.ownsActivation = true
        if NSApp.isHidden {
            NSApp.unhideWithoutActivation()
            // Unhide can restore the application's previously visible windows.
            // Retire that restoration before ordering the request, in this same turn.
            hiddenDesktops.forEach { $0.orderOut(nil) }
        }
        if takingKey { window.makeKeyAndOrderFront(nil) }
        else { window.orderFrontRegardless() }
    }

    /// Call outside SwiftUI's layout pass.
    static func fit(_ window: NSWindow, width: CGFloat, height: CGFloat) {
        let height = ceil(height)
        guard abs((window.contentView?.bounds.height ?? 0) - height) > 0.5 else { return }
        let top = window.frame.maxY
        // Full-size content extends through the title bar: its measured
        // height is the whole frame, not AppKit's title-bar-excluded size.
        window.setFrame(NSRect(x: window.frame.minX, y: top - height, width: width, height: height), display: true)
    }
}

/// Consume Escape before the field editor/SwiftUI sees it. Each physical key press
/// reaches the same panel action once, including with the secure field focused.
private final class RequestWindow: NSPanel {
    var ownsActivation = false {
        didSet {
            if ownsActivation != oldValue {
                NotificationCenter.default.post(name: MacPopupWindow.activationChanged, object: nil)
            }
        }
    }
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
    override func orderOut(_ sender: Any?) {
        super.orderOut(sender)
        ownsActivation = false
    }
    // close() need not go through orderOut(_:). A waiting desktop lock starts
    // Touch ID on this change, so every way out must post it.
    override func close() {
        super.close()
        ownsActivation = false
    }
    var escape: (() -> Void)?
    override func sendEvent(_ event: NSEvent) {
        if escape != nil, event.type == .keyDown, event.keyCode == 53 {
            if !event.isARepeat { escape?() }
            return
        }
        super.sendEvent(event)
    }
    override func cancelOperation(_ sender: Any?) {
        if let escape { escape() } else { super.cancelOperation(sender) }
    }
}

/// Content-sized SSH panel. Its request owns authentication and cancellation.
@MainActor @Observable final class AccessRequestPanel: NSObject, NSWindowDelegate {
    struct Request: Equatable {
        var requester: AccessRequester
        var title: String
    }
    static let shared = AccessRequestPanel()
    private(set) var request: Request?
    private(set) var approval: SSHApproval?
    private(set) var visible = false
    @ObservationIgnored private(set) var useAnotherProvider: (() -> Void)?
    private(set) var passwordFocusRevision = 0
    @ObservationIgnored var startsAuthentication = true
    #if DEBUG
    var demoFingerprint = false
    #endif
    @ObservationIgnored private var window: NSWindow?
    @ObservationIgnored private var windowVisibility: NSKeyValueObservation?
    @ObservationIgnored private var previous: NSRunningApplication?
    @ObservationIgnored var present: @MainActor (NSWindow) -> Void = { window in
        MacPopupWindow.present(window)
    }

    @discardableResult
    func show(_ request: Request, approval: SSHApproval, useAnotherProvider: (() -> Void)? = nil) -> Bool {
        guard self.request == nil else { return false }
        self.request = request; self.approval = approval; self.useAnotherProvider = useAnotherProvider
        if !NSApp.isActive, !MacVaultCoordinator.isTestHost { previous = NSWorkspace.shared.frontmostApplication }
        let window = MacPopupWindow.make(width: AccessRequestView.width, delegate: self,
                                        rootView: AccessRequestView(panel: self), escape: { [weak self] in self?.handleEscape() })
        window.isOpaque = false; window.backgroundColor = .clear
        window.contentView?.wantsLayer = true
        window.contentView?.layer?.cornerRadius = MacPopupWindow.cornerRadius
        window.contentView?.layer?.masksToBounds = true
        self.window = window
        windowVisibility = window.observe(\.isVisible, options: [.new]) { [weak self] _, _ in
            MainActor.assumeIsolated { self?.updateVisibility() }
        }
        present(window)
        updateVisibility()
        return true
    }

    #if VAULT_STUDIO
    /// Prepare the production view without creating a window or starting authentication.
    func prepareStudio(_ request: Request, approval: SSHApproval, browser: Bool, fallback: @escaping () -> Void = {}) {
        self.request = request
        self.approval = approval
        self.useAnotherProvider = browser ? fallback : nil
        startsAuthentication = false
        demoFingerprint = true
    }
    #endif

    func cancel() { approval?.cancel(); close() }

    /// Shared by the native window, cancelOperation and SwiftUI's exit command.
    func handleEscape() {
        if !clearPassword() { cancel() }
    }

    @discardableResult
    func clearPassword() -> Bool {
        guard let approval, approval.mode == .password, !approval.working,
              approval.result == nil, !approval.password.isEmpty else { return false }
        approval.password = ""
        passwordFocusRevision += 1
        return true
    }

    /// Closes after a final outcome and returns focus to the requesting app.
    func close() {
        approval?.cancel()
        visible = false
        windowVisibility = nil
        window?.orderOut(nil); window?.contentView = nil
        window = nil; request = nil; approval = nil; useAnotherProvider = nil
        let visible = NSApp.windows.contains { $0.isVisible && $0.canBecomeMain }
        if let previous, !visible, NSApp.isActive, NSWorkspace.shared.frontmostApplication != previous {
            MacVaultCoordinator.shared.returningFocus = true
            previous.activate()
        }
        previous = nil
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool { cancel(); return false }
    func windowDidChangeOcclusionState(_ notification: Notification) { updateVisibility() }
    private func updateVisibility() {
        visible = window?.isVisible == true && window?.occlusionState.contains(.visible) == true && !NSApp.isHidden
    }

    func resize(to size: CGSize) {
        guard size.height.isFinite, size.height > 0 else { return }
        DispatchQueue.main.async { [weak self] in
            guard let window = self?.window else { return }
            MacPopupWindow.fit(window, width: AccessRequestView.width, height: size.height)
            window.center()
        }
    }
}

struct AccessRequestView: View {
    @Bindable var panel: AccessRequestPanel
    @Environment(\.colorScheme) private var scheme
    static let width: CGFloat = 360
    // AccessRequesterIcon already enlarges system assets by 1.18. Compensate once,
    // retaining the accepted 52 pt canvas and its visible optical top inset.
    private let opticalPadding = 18 + 52.0 * 13 / 128
    /// The visible gap above the icon art equals the gap from the art to the title's
    /// capitals (25.5 pt each, measured in Studio captures): the icon's transparent
    /// margin plus 18 pt, plus the title's ascender space above its capitals.
    static let topPadding: CGFloat = 21

    var body: some View {
        VStack(spacing: 0) {
            if let request = panel.request, let approval = panel.approval {
                AccessRequesterIcon(requester: request.requester, size: 52 / 1.18, badge: false)
                    .frame(width: 52, height: 52).padding(.bottom, 18)
                Text(verbatim: request.title).font(.system(size: 17, weight: .semibold))
                    .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                if let detail = Self.detail(request.requester) {
                    Text(verbatim: detail).font(.system(size: 13)).foregroundStyle(.secondary)
                        .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 5)
                }
                authentication(approval).padding(.top, 24)
                if let useAnotherProvider = panel.useAnotherProvider {
                    Button("Use another provider", action: useAnotherProvider)
                        .buttonStyle(.plain).font(.system(size: 13)).foregroundStyle(.secondary)
                        .padding(.top, 16)
                }
            }
        }
        .padding(.horizontal, panel.approval?.mode == .password ? opticalPadding : 18)
        .padding(.top, Self.topPadding).padding(.bottom, opticalPadding)
        .frame(width: Self.width).fixedSize(horizontal: false, vertical: true)
        // The centred column leaves the top-right corner to the close control.
        .overlay(alignment: .topTrailing) {
            PopupCloseButton { panel.cancel() }.padding(PopupCloseButton.cornerInset)
        }
        .background(ApprovalSurfaceBackground())
        .clipShape(RoundedRectangle(cornerRadius: MacPopupWindow.cornerRadius))
        .overlay { RoundedRectangle(cornerRadius: MacPopupWindow.cornerRadius).strokeBorder(Color.kitBorder, lineWidth: 0.5).allowsHitTesting(false) }
        .kitAppearance()
        .onExitCommand { panel.handleEscape() }
        .onGeometryChange(for: CGSize.self) { $0.size } action: { panel.resize(to: $0) }
    }

    private func authentication(_ approval: SSHApproval) -> some View {
        var view = ApprovalAuthenticationView(approval: approval, focusRevision: panel.passwordFocusRevision,
            clearPassword: { panel.clearPassword() }, isCurrent: { panel.approval === approval },
            startsAuthentication: panel.startsAuthentication)
        #if DEBUG
        view.fixtureFingerprint = panel.demoFingerprint
        #endif
        return view
    }

    static func detail(_ requester: AccessRequester) -> String? {
        let guess = requester.guessed && !requester.forwarding ? "Vault could not trace this request; this is the app in front." : nil
        return [requester.detail, guess].compactMap { $0 }.joined(separator: "\n").nilIfEmpty
    }
}

/// A pop-up panel's one close control: a quiet × at the top right, in place of the red
/// traffic light. It closes through the same path as Escape and Cancel.
struct PopupCloseButton: View {
    let action: () -> Void
    @State private var hovering = false
    static let size: CGFloat = 22
    /// From a centred panel's top-right corner.
    static let cornerInset: CGFloat = 10

    var body: some View {
        Button(action: action) {
            KitIconImage(.close, size: 10, weight: .semibold)
                .foregroundStyle(hovering ? AnyShapeStyle(.secondary) : AnyShapeStyle(.tertiary))
                .frame(width: Self.size, height: Self.size)
                .background(hovering ? Color.kitHover : .clear, in: Circle())
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
        .help("Close")
        .accessibilityLabel("Close")
        .accessibilityIdentifier("popup-close")
    }
}

/// The Touch ID glyph in the system's colours, without an evaluation behind it.
struct TouchIDGlyph: View {
    var size: CGFloat
    var thin = true
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        Image(systemName: "touchid").font(.system(size: size, weight: thin ? .ultraLight : .regular))
            .foregroundStyle(scheme == .dark ? Color(red: 1, green: 55/255, blue: 95/255)
                                           : Color(red: 223/255, green: 40/255, blue: 85/255))
    }
}

/// The same real Apple control and secure capsule serve request panels and the
/// desktop lock surface. No parent should disable the native control while busy.
struct ApprovalAuthenticationView: View {
    @Bindable var approval: SSHApproval
    var focusRevision: Int
    var clearPassword: () -> Void
    var isCurrent: () -> Bool
    var startsAuthentication = true
    var authenticationDetached: (() -> Void)?
    var accessibilityPrefix = "ssh"
    var showsError = true
    /// A row-sized control without the glass circle, for list-style panels.
    var compactSize: CGFloat?
    var unifiedLock = false
    #if DEBUG
    var fixtureFingerprint = false
    #endif
    @FocusState private var passwordFocused: Bool
    /// LAAuthenticationView's fixed size at `.small`.
    static let nativeSmallSize: CGFloat = 32
    /// The native control attached before the panel was allowed to start.
    @State private var attachedWhileWaiting = false

    @ViewBuilder var body: some View {
        if approval.mode == .biometric {
            Group {
                if let compactSize {
                    // Apple's small control is a fixed 32 pt. Laid out at the 26 pt icon
                    // column, it cancels each evaluation ("invalid dimensions"), and the
                    // panel rebuilds it: the fingerprint flickers. Keep its own size and
                    // let it overhang the column; the drawn glyph is smaller than 32 pt.
                    let native = unifiedLock ? compactSize : max(compactSize, Self.nativeSmallSize)
                    fingerprint(approval)
                        .frame(width: native, height: native)
                        .frame(width: compactSize, height: compactSize)
                } else {
                    fingerprint(approval)
                        .frame(width: 30, height: 30).padding(8)
                        .glassEffect(.regular, in: Circle())
                }
            }
            // The control's one attach notice can arrive before the panel is
            // visible. Start then, instead of leaving Touch ID idle.
            .onChange(of: startsAuthentication) { _, starts in
                if starts, attachedWhileWaiting, isCurrent() { attachedWhileWaiting = false; approval.attached() }
            }
        } else {
            VStack(spacing: 10) {
                passwordSurface
                    .disabled(approval.working)
                if showsError, let error = approval.error {
                    KitGroup { KitNotice(error, tone: .error) { EmptyView() } }
                }
            }
            // List-style panels: the capsule's 12 pt text inset lands on the panel edge.
            .padding(.horizontal, unifiedLock || compactSize == nil ? 0 : -12)
        }
    }

    @ViewBuilder private var passwordSurface: some View {
        if unifiedLock {
            // The lock screen's field matches the macOS login window: one glass capsule.
            passwordRow.padding(.horizontal, 9).frame(height: 40)
                .glassEffect(.regular.interactive(), in: Capsule())
        } else {
            passwordRow.padding(.horizontal, 12).padding(.vertical, 8)
                .glassEffect(.regular, in: Capsule())
        }
    }

    private var passwordRow: some View {
        HStack(spacing: 6) {
            // Balances the trailing submit arrow so the centred text sits in the middle.
            if unifiedLock { Color.clear.frame(width: 22, height: 22) }
            SecureField("Master password", text: $approval.password)
                .textFieldStyle(.plain).font(.system(size: 14))
                .multilineTextAlignment(unifiedLock ? .center : .leading)
                .focused($passwordFocused)
                .onSubmit { approval.submitPassword() }
                .onAppear { passwordFocused = true }
                .onChange(of: approval.working) { _, working in if !working { passwordFocused = true } }
                .onChange(of: focusRevision) {
                    // A mouse or accessibility press may have moved focus to X.
                    passwordFocused = false
                    Task { @MainActor in
                        await Task.yield()
                        guard isCurrent(), !approval.working else { return }
                        passwordFocused = true
                    }
                }
                .accessibilityLabel("Master password")
                .accessibilityIdentifier("\(accessibilityPrefix)-master-password")
            if unifiedLock {
                Button { approval.submitPassword() } label: {
                    Image(systemName: "arrow.right.circle.fill")
                        .font(.system(size: 22)).foregroundStyle(.secondary)
                        .frame(width: 22, height: 22).contentShape(Circle())
                }
                .buttonStyle(.plain)
                .opacity(approval.password.isEmpty ? 0 : 1)
                .disabled(approval.password.isEmpty)
                .accessibilityLabel("Unlock")
                .accessibilityIdentifier("\(accessibilityPrefix)-submit-password")
                .help("Unlock")
            } else if !approval.password.isEmpty {
                Button { clearPassword() } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 14)).foregroundStyle(.secondary)
                        .frame(width: 20, height: 18).contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Clear master password")
                .accessibilityIdentifier("\(accessibilityPrefix)-clear-password")
                .help("Clear master password")
            }
        }
    }

    @ViewBuilder private func fingerprint(_ approval: SSHApproval) -> some View {
        #if DEBUG
        if fixtureFingerprint {
            // Layout fixture only: a VM has no enrolled Touch ID sensor. This is
            // never used for production authentication or as hardware evidence.
            TouchIDGlyph(size: compactSize.map { unifiedLock ? $0 : $0 - 2 } ?? 28, thin: unifiedLock)
                .accessibilityLabel("Touch ID layout fixture")
        } else {
            embeddedFingerprint(approval)
        }
        #else
        embeddedFingerprint(approval)
        #endif
    }

    @ViewBuilder private func embeddedFingerprint(_ approval: SSHApproval) -> some View {
        if unifiedLock {
            // Never scale Apple's control. A scaled one lays out at fractional
            // points, reports "View did layout with invalid dimensions" and
            // cancels every evaluation (builds 123 to 125). The regular size
            // draws the large fingerprint at exactly its 64 pt frame.
            nativeFingerprint(approval, controlSize: .regular)
                .frame(width: compactSize ?? 64, height: compactSize ?? 64)
        } else { nativeFingerprint(approval) }
    }

    private func nativeFingerprint(_ approval: SSHApproval, controlSize: NSControl.ControlSize = .small) -> some View {
        EmbeddedSSHAuthentication(context: approval.request.context, controlSize: controlSize,
            isCurrent: { isCurrent() && approval.request.isValid && approval.result == nil },
            attached: {
                guard isCurrent() else { return }
                if startsAuthentication { approval.attached() } else { attachedWhileWaiting = true }
            },
            detached: {
                guard isCurrent(), approval.result == nil, approval.mode == .biometric else { return }
                if let authenticationDetached { authenticationDetached() }
                else { approval.cancel() }
            })
    }

}

/// An app's icon with a small Vault mark on its corner, like the system's own permission prompts.
/// A command without an app shows a terminal tile; an app that is not installed, a quiet tile.
struct AccessRequesterIcon: View {
    let requester: AccessRequester
    var size: CGFloat = 34
    var badge = true
    @State private var image: NSImage?
    @State private var loaded = false
    private var isApp: Bool { requester.bundleIdentifier != nil || requester.path?.hasSuffix(".app") == true }

    var body: some View {
        ZStack(alignment: .bottomTrailing) {
            Group {
                if let image {
                    // macOS icons carry a margin around their shape.
                    Image(nsImage: image).resizable().interpolation(.high).scaledToFit().scaleEffect(1.18)
                } else {
                    ZStack {
                        RoundedRectangle(cornerRadius: size * 0.24, style: .continuous).fill(Color.kitTile)
                        KitIconImage(isApp ? .allItems : .terminal, size: size / 2).foregroundStyle(.secondary)
                    }
                }
            }
            .frame(width: size, height: size)
            if badge {
                VaultMarkView(width: size * 0.26)
                    .padding(size * 0.07)
                    .background(Circle().fill(Color.kitSurface))
                    .overlay(Circle().strokeBorder(Color.kitSeparator, lineWidth: 0.5))
                    .offset(x: size * 0.14, y: size * 0.1)
            }
        }
        .frame(width: size, height: size)
        .accessibilityElement()
        .accessibilityLabel(Text(verbatim: requester.name))
        .onAppear {
            if !loaded {
                image = requester.icon
                #if DEBUG
                if MacDemo.enabled, let fixture = MacDemo.accessIconFixture { image = fixture }
                #endif
                loaded = true
            }
        }
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}

/// Accepted neutral approval surface, shared with the desktop locked window.
struct ApprovalSurfaceBackground: View {
    @Environment(\.colorScheme) private var scheme
    var body: some View {
        scheme == .dark
            ? Color(nsColor: NSColor(srgbRed: 41/255, green: 41/255, blue: 44/255, alpha: 1))
            : Color(nsColor: NSColor(srgbRed: 250/255, green: 250/255, blue: 251/255, alpha: 1))
    }
}
