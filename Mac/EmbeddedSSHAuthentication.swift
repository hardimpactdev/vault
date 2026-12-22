import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI

/// Apple's real accessible authentication control, bound before any evaluation/read.
struct EmbeddedSSHAuthentication: NSViewRepresentable {
    let context: LAContext
    /// Each size has fixed dimensions: small is 32 pt, regular 64 pt.
    var controlSize: NSControl.ControlSize = .small
    var isCurrent: () -> Bool = { true }
    var attached: () -> Void
    var detached: () -> Void = {}

    func makeNSView(context: Context) -> AuthenticationHost {
        AuthenticationHost(authenticationContext: self.context, controlSize: controlSize, isCurrent: isCurrent,
                           attached: attached, detached: detached)
    }
    func updateNSView(_ nsView: AuthenticationHost, context: Context) {
        nsView.update(authenticationContext: self.context, isCurrent: isCurrent, attached: attached, detached: detached)
    }
    static func dismantleNSView(_ nsView: AuthenticationHost, coordinator: ()) {
        nsView.dismantle()
    }

    final class AuthenticationHost: NSView {
        // SwiftUI may retain an outgoing host during a transition. Retire its
        // native control synchronously before another host mounts in this window.
        private static let owners = NSMapTable<NSWindow, AuthenticationHost>.weakToWeakObjects()
        private weak var owningWindow: NSWindow?
        private var authenticationContext: LAContext
        private let controlSize: NSControl.ControlSize
        private var isCurrent: () -> Bool
        private var attached: () -> Void
        private var detached: () -> Void
        private var control: LAAuthenticationView?
        /// A 1 pt, near-invisible layer under the control that never stops animating.
        /// On Touch ID hardware the render server reports the control's occlusion
        /// detector as covered for a frame once its window has been still for about
        /// a second. Apple's control then pauses the sensor match and redraws its
        /// glyph, which starts the next still second: the fingerprint flickers and
        /// a touch can land in a pause. A window that keeps animating never gets
        /// that report (measured on a MacBook Pro, macOS 27.2, build 133).
        private var keepAlive: NSView?
        static let keepAliveKey = "vault.touch-id.keep-alive"
        private var controlConstraints: [NSLayoutConstraint] = []
        private var revision = UUID()
        private var notified = false
        private var scheduled = false
        private var retired = false
        private var dismantled = false
        private var windowVisibility: NSKeyValueObservation?
        private var windowNotifications: [NSObjectProtocol] = []

        init(authenticationContext: LAContext, controlSize: NSControl.ControlSize = .small,
             isCurrent: @escaping () -> Bool = { true },
             attached: @escaping () -> Void, detached: @escaping () -> Void = {}) {
            self.authenticationContext = authenticationContext; self.controlSize = controlSize
            self.isCurrent = isCurrent; self.attached = attached; self.detached = detached
            super.init(frame: .zero)
        }
        required init?(coder: NSCoder) { fatalError("init(coder:) is unavailable") }

        func update(authenticationContext: LAContext, isCurrent: @escaping () -> Bool,
                    attached: @escaping () -> Void, detached: @escaping () -> Void = {}) {
            guard !dismantled else { return }
            if self.authenticationContext !== authenticationContext {
                retire()
                self.authenticationContext = authenticationContext
                retired = false
            }
            self.isCurrent = isCurrent; self.attached = attached; self.detached = detached
            if !isCurrent() { retire(); return }
            installIfNeeded()
            notifyWhenReady()
        }

        func dismantle() {
            dismantled = true
            retire()
            isCurrent = { false }; attached = {}; detached = {}
        }

        override func viewWillMove(toWindow newWindow: NSWindow?) {
            if let window, window !== newWindow {
                let wasLive = control != nil
                retire()
                let token = revision
                // Normal dismantling already has an owner lifecycle. A reparent
                // without dismantling must explicitly retire the current request.
                DispatchQueue.main.async { [weak self] in
                    guard let self, wasLive, !dismantled, revision == token, isCurrent() else { return }
                    detached()
                }
            }
            super.viewWillMove(toWindow: newWindow)
        }
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            installIfNeeded()
            notifyWhenReady()
        }
        override func layout() {
            super.layout()
            notifyWhenReady()
        }

        private func installIfNeeded() {
            guard !dismantled, !retired, control == nil, let window, isCurrent() else { return }
            if let previous = Self.owners.object(forKey: window), previous !== self {
                previous.retire()
            }
            Self.owners.setObject(self, forKey: window)
            owningWindow = window
            let control = LAAuthenticationView(context: authenticationContext, controlSize: controlSize)
            self.control = control
            windowVisibility = window.observe(\.isVisible, options: [.new]) { [weak self] _, _ in
                MainActor.assumeIsolated { self?.notifyWhenReady() }
            }
            for name in [NSWindow.didBecomeKeyNotification, NSWindow.didChangeOcclusionStateNotification,
                         NSWindow.didDeminiaturizeNotification] {
                windowNotifications.append(NotificationCenter.default.addObserver(
                    forName: name, object: window, queue: .main) { [weak self] _ in
                        MainActor.assumeIsolated { self?.notifyWhenReady() }
                    })
            }
            control.setAccessibilityLabel("Authenticate with Touch ID")
            control.translatesAutoresizingMaskIntoConstraints = false
            addSubview(control)
            let keepAlive = NSView(frame: NSRect(x: 0, y: 0, width: 1, height: 1))
            let pulse = CALayer()
            pulse.backgroundColor = NSColor.gray.cgColor
            pulse.opacity = 0.01
            keepAlive.layer = pulse
            keepAlive.wantsLayer = true
            keepAlive.setAccessibilityElement(false)
            // Below the control: nothing may sit above Apple's occlusion detector.
            addSubview(keepAlive, positioned: .below, relativeTo: control)
            self.keepAlive = keepAlive
            startKeepAlive()
            controlConstraints = [
                control.leadingAnchor.constraint(equalTo: leadingAnchor),
                control.trailingAnchor.constraint(equalTo: trailingAnchor),
                control.topAnchor.constraint(equalTo: topAnchor),
                control.bottomAnchor.constraint(equalTo: bottomAnchor)
            ]
            NSLayoutConstraint.activate(controlConstraints)
        }

        /// Layers drop their animations when a view leaves and re-enters a window,
        /// so every window and layout event asks again.
        private func startKeepAlive() {
            guard let layer = keepAlive?.layer, window != nil, layer.animation(forKey: Self.keepAliveKey) == nil else { return }
            let animation = CABasicAnimation(keyPath: "opacity")
            animation.fromValue = 0.01; animation.toValue = 0.02
            animation.duration = 1; animation.autoreverses = true; animation.repeatCount = .infinity
            // A few frames a second keep the window from going still; no more is needed.
            animation.preferredFrameRateRange = CAFrameRateRange(minimum: 4, maximum: 10, preferred: 5)
            layer.add(animation, forKey: Self.keepAliveKey)
        }

        #if DEBUG
        /// Tests: the layer that keeps the window from going still, and whether it runs.
        var keepAliveLayerForTesting: CALayer? { keepAlive?.layer }
        #endif

        isolated deinit {
            windowNotifications.forEach(NotificationCenter.default.removeObserver)
        }

        private func retire() {
            windowVisibility = nil
            windowNotifications.forEach(NotificationCenter.default.removeObserver)
            windowNotifications = []
            revision = UUID(); retired = true; notified = false; scheduled = false
            NSLayoutConstraint.deactivate(controlConstraints); controlConstraints = []
            // Detach before invalidate: delayed LA events must see no window.
            control?.removeFromSuperview(); control = nil
            keepAlive?.layer?.removeAllAnimations(); keepAlive?.removeFromSuperview(); keepAlive = nil
            if let owningWindow, Self.owners.object(forKey: owningWindow) === self {
                Self.owners.removeObject(forKey: owningWindow)
            }
            owningWindow = nil
            authenticationContext.invalidate()
        }

        /// Apple's control cancels its evaluation ("View did layout with invalid
        /// dimensions") at a size its control size does not have, such as a
        /// scaled one. Only a square, whole-point, untransformed layout starts it;
        /// a later layout pass retries.
        static func acceptsLayout(_ control: NSView) -> Bool {
            let frame = control.frame.size, bounds = control.bounds.size
            let onScreen = control.convert(control.bounds, to: nil).size
            return frame.width > 0 && frame.width == frame.height &&
                frame.width == frame.width.rounded() && frame.height == frame.height.rounded() &&
                bounds == frame && onScreen == frame
        }

        private func notifyWhenReady() {
            startKeepAlive()
            guard !dismantled, !retired, !notified, !scheduled, control != nil else { return }
            scheduled = true
            let token = revision
            DispatchQueue.main.async { [weak self] in
                guard let self, revision == token else { return }
                defer { if revision == token { scheduled = false } }
                guard !dismantled, !retired, !notified, isCurrent(),
                      let window, window.isVisible, owningWindow === window,
                      Self.owners.object(forKey: window) === self, let control else { return }
                layoutSubtreeIfNeeded()
                guard control.window === window, control.context === authenticationContext,
                      Self.acceptsLayout(control) else { return }
                #if DEBUG
                if MacDemo.enabled {
                    print("VAULT_AUTH_VIEW|attached|\(control.frame.width)x\(control.frame.height)|same-context")
                }
                #endif
                notified = true; attached()
            }
        }
    }
}
