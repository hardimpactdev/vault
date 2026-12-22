import AppKit
import SwiftUI

/// Reports the laid-out SwiftUI content size to the system extension host.
/// Measuring the constrained AppKit view can otherwise preserve the initial short height.
@MainActor final class ContentSizedHostingController: NSHostingController<AnyView> {
    init<Content: View>(content: Content) {
        super.init(rootView: AnyView(EmptyView()))
        sizingOptions = []
        rootView = AnyView(content
            .fixedSize(horizontal: false, vertical: true)
            .onGeometryChange(for: CGSize.self) { $0.size } action: { [weak self] size in
                guard size.width.isFinite, size.height.isFinite, size.width > 0, size.height > 0 else { return }
                DispatchQueue.main.async { [weak self] in
                    guard let self else { return }
                    let measured = NSSize(width: ceil(size.width), height: ceil(size.height))
                    if self.preferredContentSize != measured { self.preferredContentSize = measured }
                }
            })
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("init(coder:) is unavailable") }
}
