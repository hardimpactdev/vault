import AppKit
import SwiftUI

/// Actual window visibility and an Escape intercept scoped to this locked view.
/// Removing the view after a commit is handled by the persistent desktop owner.
struct DesktopUnlockSurface: NSViewRepresentable {
    var visibility: (Bool) -> Void
    var escape: () -> Void
    var acceptsEscape: () -> Bool = { true }
    func makeNSView(context: Context) -> SurfaceView { SurfaceView(visibility: visibility, escape: escape, acceptsEscape: acceptsEscape) }
    func updateNSView(_ view: SurfaceView, context: Context) {
        view.visibility = visibility; view.escape = escape; view.acceptsEscape = acceptsEscape
        DispatchQueue.main.async { [weak view] in view?.updateVisibility() }
    }
    static func dismantleNSView(_ view: SurfaceView, coordinator: ()) { view.detach() }

    final class SurfaceView: NSView {
        var visibility: (Bool) -> Void
        var escape: () -> Void
        var acceptsEscape: () -> Bool
        private var observations: [NSObjectProtocol] = []
        private var windowVisibility: NSKeyValueObservation?
        private var keys: Any?
        init(visibility: @escaping (Bool) -> Void, escape: @escaping () -> Void, acceptsEscape: @escaping () -> Bool) {
            self.visibility = visibility; self.escape = escape; self.acceptsEscape = acceptsEscape
            super.init(frame: .zero)
        }
        required init?(coder: NSCoder) { fatalError("init(coder:) is unavailable") }
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow(); detach()
            guard let window else { return }
            windowVisibility = window.observe(\.isVisible, options: [.new]) { [weak self] _, _ in
                MainActor.assumeIsolated { self?.updateVisibility() }
            }
            for name in [NSWindow.didChangeOcclusionStateNotification, NSWindow.didMiniaturizeNotification,
                         NSWindow.didDeminiaturizeNotification] {
                observations.append(NotificationCenter.default.addObserver(forName: name, object: window, queue: .main) { [weak self] _ in
                    MainActor.assumeIsolated { self?.updateVisibility() }
                })
            }
            for name in [NSApplication.didHideNotification, NSApplication.didUnhideNotification] {
                observations.append(NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                    MainActor.assumeIsolated { self?.updateVisibility() }
                })
            }
            keys = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self, weak window] event in
                guard let self, let window, event.window === window, event.keyCode == 53, self.acceptsEscape() else { return event }
                if !event.isARepeat { self.escape() }
                return nil
            }
            DispatchQueue.main.async { [weak self] in self?.updateVisibility() }
        }
        func updateVisibility() {
            visibility(window?.isVisible == true && window?.occlusionState.contains(.visible) == true && !NSApp.isHidden)
        }
        func detach() {
            windowVisibility = nil
            observations.forEach(NotificationCenter.default.removeObserver); observations = []
            if let keys { NSEvent.removeMonitor(keys); self.keys = nil }
        }
        isolated deinit {
            observations.forEach(NotificationCenter.default.removeObserver)
            if let keys { NSEvent.removeMonitor(keys) }
        }
    }
}
