import SwiftUI

struct VaultFieldRow: View {
    let name: String
    let value: String?
    let hidden: Bool
    let linked: Bool
    let authorized: () -> Bool
    var copyable = false
    @State private var reveal = false
    @State private var copied = false

    private func copy() {
        guard authorized(), let value else { return }
        #if os(macOS)
        MacClipboard.copy(value, lifetime: 60)
        #else
        UIPasteboard.general.setItems([["public.utf8-plain-text": value]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)])
        #endif
        copied = true
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(verbatim: name).font(.caption).foregroundStyle(.secondary)
            if linked && value == nil {
                Text("Linked field — see the corresponding item field.").foregroundStyle(.secondary)
            } else {
                if copyable {
                    Button(action: copy) {
                        Text(verbatim: copied ? "Copied" : (hidden && !reveal ? "••••••••" : (value ?? "Empty")))
                            .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
                    }.buttonStyle(.plain).accessibilityLabel("Copy \(name)")
                } else {
                    Text(verbatim: hidden && !reveal ? "••••••••" : (value ?? "Empty")).textSelection(.enabled)
                }
                if hidden { Button(reveal ? "Hide value" : "Show value") { if reveal || authorized() { reveal.toggle() } } }
            }
        }
        .task(id: copied) {
            guard copied else { return }
            try? await Task.sleep(for: .seconds(2)); copied = false
        }
        .onDisappear { reveal = false; copied = false }
    }
}
