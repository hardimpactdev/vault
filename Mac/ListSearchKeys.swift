import AppKit
import SwiftUI

/// Window-scoped shortcuts. Plain slash must remain text while an editor owns focus.
struct ListSearchKeys: NSViewRepresentable {
    let searching: Bool
    let open: () -> Void
    let close: () -> Void

    func makeNSView(context: Context) -> KeyView { KeyView() }
    func updateNSView(_ view: KeyView, context: Context) {
        view.searching = searching
        view.open = open
        view.close = close
    }
    static func dismantleNSView(_ view: KeyView, coordinator: ()) { view.stop() }

    final class KeyView: NSView {
        var searching = false
        var open: () -> Void = {}
        var close: () -> Void = {}
        private var monitor: Any?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            stop()
            guard window != nil else { return }
            monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
                guard let self, let window = self.window, window.isKeyWindow,
                      event.window === window, window.attachedSheet == nil,
                      !self.isHiddenOrHasHiddenAncestor,
                      event.modifierFlags.intersection([.command, .control, .option]).isEmpty else { return event }
                if event.keyCode == 53, self.searching {
                    window.makeFirstResponder(nil)
                    self.close()
                    return nil
                }
                guard event.characters == "/", !(window.firstResponder is NSTextView),
                      !(window.firstResponder is NSTextField) else { return event }
                self.open()
                return nil
            }
        }
        func stop() {
            if let monitor { NSEvent.removeMonitor(monitor) }
            monitor = nil
        }
    }
}
