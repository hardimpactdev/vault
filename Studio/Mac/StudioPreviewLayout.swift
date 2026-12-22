import AppKit
import SwiftUI
import DesignKit

/// A catalog size is a proposal, not a crop. Fixed-size production sheets can
/// return a different width/height; request panels choose their content height.
struct StudioPreviewLayout: Layout {
    let surface: StudioSurface
    private var proposal: ProposedViewSize {
        return ProposedViewSize(width: surface.width,
            height: ["Access", "Browser", "AutoFill"].contains(surface.group) ? nil : surface.height)
    }
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let size = subviews[0].sizeThatFits(self.proposal)
        return CGSize(width: ceil(size.width), height: ceil(size.height))
    }
    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        subviews[0].place(at: bounds.origin, anchor: .topLeading, proposal: self.proposal)
    }
}

struct StudioPreviewSurface: View {
    let fixture: StudioFixture
    var body: some View {
        StudioPreviewLayout(surface: fixture.surface) { StudioMacPreview(fixture: fixture) }
    }
}

@MainActor final class StudioCanvasMetrics {
    var nativeSize = CGSize.zero
    var contentFrame = CGRect.zero
    var viewport = CGSize.zero
}

/// Fit uses the actual view size. Zoomed content owns scrollable space instead
/// of being enlarged inside an unchanged, clipped frame.
struct StudioPreviewCanvas: View {
    /// Production views that clip and stroke their own MacPopupWindow shape.
    static let selfShaped: Set<String> = ["ssh-approval", "browser-unlock", "chrome-passkey"]
    let fixture: StudioFixture
    let zoom: Double
    var metrics: StudioCanvasMetrics? = nil
    @State private var nativeSize: CGSize

    init(fixture: StudioFixture, zoom: Double, metrics: StudioCanvasMetrics? = nil) {
        self.fixture = fixture; self.zoom = zoom; self.metrics = metrics
        _nativeSize = State(initialValue: CGSize(width: fixture.surface.width, height: fixture.surface.height))
    }
    var body: some View {
        GeometryReader { geometry in
            let fit = min(max(1, geometry.size.width - 48) / max(1, nativeSize.width),
                          max(1, geometry.size.height - 48) / max(1, nativeSize.height), 1)
            let scale = fit * zoom
            // Panels that draw their own rounded surface and border keep them. A second
            // frame with another radius would show a double edge at their corners.
            let shaped = Self.selfShaped.contains(fixture.surface.id)
            let radius = shaped ? MacPopupWindow.cornerRadius : 14
            ScrollView([.horizontal, .vertical]) {
                StudioPreviewSurface(fixture: fixture)
                    .background(shaped ? Color.clear : Color.kitContent)
                    .clipShape(RoundedRectangle(cornerRadius: radius))
                    .overlay {
                        if !shaped {
                            RoundedRectangle(cornerRadius: radius).strokeBorder(Color.kitBorder, lineWidth: 0.5).allowsHitTesting(false)
                        }
                    }
                    .shadow(color: .black.opacity(0.15), radius: 20, y: 8)
                    .onGeometryChange(for: CGSize.self) { $0.size } action: { size in
                        nativeSize = size; metrics?.nativeSize = size
                    }
                    .onGeometryChange(for: CGRect.self) { $0.frame(in: .named("studioCanvas")) } action: { rect in
                        metrics?.contentFrame = rect
                    }
                    .scaleEffect(scale, anchor: .topLeading)
                    .frame(width: nativeSize.width * scale, height: nativeSize.height * scale, alignment: .topLeading)
                    .padding(24)
                    .frame(minWidth: geometry.size.width, minHeight: geometry.size.height)
            }
            .coordinateSpace(name: "studioCanvas")
            .onGeometryChange(for: CGSize.self) { $0.size } action: { metrics?.viewport = $0 }
        }
    }
}

@MainActor enum StudioPreviewWindows {
    static func make(fixture: StudioFixture, appearance: String, borderless: Bool = false) -> NSWindow {
        let root = StudioPreviewSurface(fixture: fixture)
            .preferredColorScheme(appearance == "light" ? .light : .dark)
        let host = NSHostingView(rootView: AnyView(root))
        host.safeAreaRegions = []
        // The layout above supplies a finite native size, including fixed sheet bars.
        let size = host.fittingSize
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size),
            styleMask: borderless ? [.borderless] : [.titled, .closable, .resizable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.appearance = NSAppearance(named: appearance == "light" ? .aqua : .darkAqua)
        window.title = fixture.surface.title + " · " + fixture.state
        window.contentView = host
        window.setContentSize(size)
        window.contentMinSize = size
        // Provider heights can change after their first content measurement.
        host.rootView = AnyView(root.onGeometryChange(for: CGSize.self) { $0.size } action: { [weak window] size in
            guard let window, window.contentView?.bounds.size != size else { return }
            window.contentMinSize = size
            window.setContentSize(size)
        })
        window.center()
        return window
    }
}
