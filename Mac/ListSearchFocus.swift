import AppKit
import SwiftUI

/// Complete the focus request after SwiftUI has attached and laid out the header.
/// `onAppear` can run before its native text field is ready to become first responder.
struct ListSearchFocus: NSViewRepresentable {
    let prompt: String

    func makeNSView(context: Context) -> FocusView { FocusView() }
    func updateNSView(_ view: FocusView, context: Context) {
        view.prompt = prompt
        view.requestFocus()
    }

    final class FocusView: NSView {
        var prompt = ""
        private var completed = false
        private var scheduled = false

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            requestFocus()
        }

        override func layout() {
            super.layout()
            requestFocus()
        }

        func requestFocus() {
            guard !completed, !scheduled, window != nil else { return }
            scheduled = true
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.scheduled = false
                guard !self.completed, let window = self.window, window.isKeyWindow,
                      window.attachedSheet == nil else { return }
                // Search only the nearest containing subtree with this header's field.
                var ancestor = self.superview
                while let container = ancestor {
                    if let field = self.searchField(in: container) {
                        self.completed = window.makeFirstResponder(field)
                        return
                    }
                    ancestor = container.superview
                }
            }
        }

        private func searchField(in view: NSView) -> NSTextField? {
            if let field = view as? NSTextField, field.isEditable, field.isEnabled,
               !field.isHiddenOrHasHiddenAncestor, field.placeholderString == prompt {
                return field
            }
            for child in view.subviews {
                if let field = searchField(in: child) { return field }
            }
            return nil
        }
    }
}
