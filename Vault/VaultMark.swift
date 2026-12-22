import SwiftUI

struct VaultMark: View {
    var body: some View {
        Image("VaultMark")
            .renderingMode(.template)
            .resizable()
            .scaledToFit()
            .frame(width: 90, height: 86)
            .foregroundStyle(.primary)
            .unredacted()
            .accessibilityLabel("Vault")
    }
}

/// Match LaunchScreen.storyboard: center the mark in the full window, including
/// the status-bar and home-indicator areas, rather than the safe-area content.
struct VaultSplash: View {
    var body: some View {
        ZStack {
            Color(uiColor: .systemBackground)
            VaultMark()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .ignoresSafeArea()
    }
}
