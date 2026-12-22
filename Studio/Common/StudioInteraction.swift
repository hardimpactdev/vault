import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif

private struct StudioDismissKey: EnvironmentKey {
    static let defaultValue: (@MainActor @Sendable () -> Void)? = nil
}

extension EnvironmentValues {
    var studioDismiss: (@MainActor @Sendable () -> Void)? {
        get { self[StudioDismissKey.self] }
        set { self[StudioDismissKey.self] = newValue }
    }
}

/// A presented child uses SwiftUI dismissal. An embedded catalog root instead
/// closes its fixture. This wrapper is compiled only into Studio.
@propertyWrapper struct StudioDismiss: DynamicProperty {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.studioDismiss) private var closeFixture
    var wrappedValue: @MainActor () -> Void {
        {
            // NavigationSplitView's detail also reports isPresented. Only a
            // native child presentation should use the system dismiss action.
            #if os(macOS)
            let nested = NSApp.keyWindow?.sheetParent != nil
            #else
            let root = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
                .flatMap(\.windows).first(where: \.isKeyWindow)?.rootViewController
            let nested = root?.presentedViewController?.presentedViewController != nil
            #endif
            if !nested, let closeFixture { closeFixture() } else { dismiss() }
        }
    }
}

struct StudioInteraction: ViewModifier {
    let fixture: StudioFixture
    @State private var generation = UUID()
    func body(content: Content) -> some View {
        Group {
            if fixture.closed {
                VStack(spacing: 16) {
                    Text(fixture.completed ?? "Preview closed").font(.headline)
                    Button("Reopen preview") {
                        #if os(macOS)
                        fixture.prepareMac()
                        #endif
                        fixture.closed = false; fixture.completed = nil; generation = UUID()
                    }
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                content.id(generation).environment(\.studioDismiss) { fixture.closed = true }
            }
        }
    }
}
