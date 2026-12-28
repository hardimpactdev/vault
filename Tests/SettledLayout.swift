import SwiftUI
#if os(macOS)
import AppKit
typealias HostedView = NSView
#else
import UIKit
typealias HostedView = UIView
#endif

/// Lays out a hosted view and returns once it has stopped changing: three identical frames in a
/// row. A view that keeps animating, such as a spinner, returns at `limit`, the fixed wait this
/// replaces. The view must already be in a visible window.
@MainActor func settleLayout(_ view: HostedView, limit: Duration = .milliseconds(200)) async throws {
    let deadline = ContinuousClock.now + limit
    var previous: Data?
    var unchanged = 0
    while unchanged < 2, ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(16))
        let frame = renderedFrame(view)
        unchanged = frame != nil && frame == previous ? unchanged + 1 : 0
        previous = frame
    }
    #if os(macOS)
    view.layoutSubtreeIfNeeded()
    #else
    view.layoutIfNeeded()
    #endif
}

@MainActor private func renderedFrame(_ view: HostedView) -> Data? {
    #if os(macOS)
    view.layoutSubtreeIfNeeded()
    guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return nil }
    view.cacheDisplay(in: view.bounds, to: bitmap)
    guard let pixels = bitmap.bitmapData else { return nil }
    return Data(bytes: pixels, count: bitmap.bytesPerRow * bitmap.pixelsHigh)
    #else
    view.layoutIfNeeded()
    let format = UIGraphicsImageRendererFormat()
    format.scale = 1 // Enough to notice a change, and cheaper than a full-size capture.
    let image = UIGraphicsImageRenderer(bounds: view.bounds, format: format).image { _ in
        view.drawHierarchy(in: view.bounds, afterScreenUpdates: false)
    }
    return image.cgImage?.dataProvider?.data as Data?
    #endif
}
