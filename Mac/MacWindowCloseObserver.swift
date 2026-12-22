import AppKit
import SwiftUI

/// SwiftUI can retain a closed window's view without calling onDisappear.
struct MacWindowCloseObserver: NSViewRepresentable {
    var onClose: () -> Void

    func makeNSView(context: Context) -> CloseView { CloseView(onClose: onClose) }
    func updateNSView(_ view: CloseView, context: Context) { view.onClose = onClose }

    final class CloseView: NSView {
        var onClose: () -> Void
        init(onClose: @escaping () -> Void) {
            self.onClose = onClose
            super.init(frame: .zero)
        }
        required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            NotificationCenter.default.removeObserver(self, name: NSWindow.willCloseNotification, object: nil)
            if let window {
                NotificationCenter.default.addObserver(self, selector: #selector(willClose),
                    name: NSWindow.willCloseNotification, object: window)
            }
        }
        @objc private func willClose(_ notification: Notification) { onClose() }
    }
}
