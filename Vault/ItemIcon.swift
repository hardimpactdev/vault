import SwiftUI
import ImageIO
import DesignKit
import VaultCore

extension VaultItem {
    var kitIcon: KitIcon {
        if database != nil { return .database }
        return switch type {
        case .login: .key
        case .card: .card
        case .identity: .identity
        case .secureNote: .note
        case .sshKey: .terminal
        default: .note
        }
    }
}

struct WebsiteIconSettings: View {
    @AppStorage(WebsiteIconPreference.key, store: WebsiteIconPreference.defaults) private var enabled = false
    var body: some View {
        KitGroup("Privacy", footer: "Loading icons sends website domains to your vault server.") {
            KitRow("Load website icons") {
                KitSwitch("Load website icons", isOn: $enabled)
            }
        }
        .onChange(of: enabled) { _, allow in if !allow { WebsiteIconCache.shared.clear() } }
    }
}

/// A website icon from the vault server when there is one; otherwise a neutral tile with the type's icon.
struct ItemIcon: View {
    let item: VaultItem
    let server: String?
    let size: CGFloat
    @AppStorage(WebsiteIconPreference.key, store: WebsiteIconPreference.defaults) private var enabled = false
    @State private var image: PlatformImage?

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
        ZStack {
            if let image {
                shape.fill(.white)
                Image(platformImage: image).resizable().scaledToFit().padding(size * 0.14)
            } else {
                shape.fill(Color.kitTile)
                KitIconImage(item.kitIcon, size: size * 0.5).foregroundStyle(.secondary)
            }
        }
        .frame(width: size, height: size)
        .clipShape(shape)
        .overlay(shape.strokeBorder(Color.primary.opacity(image == nil ? 0 : 0.12), lineWidth: 0.5))
        .accessibilityHidden(true)
        .task(id: (enabled ? "1" : "0") + (server ?? "") + "|" + (WebsiteIconDomain.host(for: item) ?? "")) {
            image = nil
            guard enabled, let server, let host = WebsiteIconDomain.host(for: item) else { return }
            do {
                guard let data = try await WebsiteIconCache.shared.data(server: server, host: host) else { return }
                try Task.checkCancellation()
                guard let source = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary),
                      let thumbnail = CGImageSourceCreateThumbnailAtIndex(source, 0, [
                        kCGImageSourceCreateThumbnailFromImageAlways: true,
                        kCGImageSourceCreateThumbnailWithTransform: true,
                        kCGImageSourceThumbnailMaxPixelSize: Int(size * 2),
                        kCGImageSourceShouldCache: false
                      ] as CFDictionary) else { return }
                image = PlatformImage.make(thumbnail)
            } catch { /* Offline, blocked or missing icons keep the tile. */ }
        }
        .onDisappear { image = nil }
    }
}

/// The Vault mark, drawn in the text colour.
struct VaultMarkView: View {
    var width: CGFloat = 40
    var body: some View {
        Image("VaultMark")
            .renderingMode(.template)
            .resizable()
            .scaledToFit()
            .frame(width: width)
            .foregroundStyle(.primary)
            .accessibilityHidden(true)
    }
}
