import Foundation
import ImageIO
import UniformTypeIdentifiers
import VaultCore

/// Small website icons for Conn's `list-login` reply.
///
/// Chrome streams icons after the rows. Conn's relay sends one reply, so the icons ride in it,
/// inside strict limits. An icon is a PNG thumbnail of the icon the Vaultwarden server already
/// serves to the app and to Chrome. It is metadata, not a secret. It is sent only for a login
/// that matches the exact HTTPS site Conn asked about. The server's icon address never leaves Vault.
enum ConnLoginIcons {
    /// Longest side, in pixels. Chrome gets the same size.
    static let maxPixels = 40
    /// One PNG. Chrome allows 12,000; Conn's whole reply must fit in 64 KiB, so this is tighter.
    static let maxPNGBytes = 6_000
    /// All icons in one reply, as base64 text. The rest of the reply (up to 40 rows) keeps the remainder.
    static let maxTotalBase64 = 36_000
    /// The reply never waits longer than this for icons the cache does not hold yet.
    static let deadline: Duration = .milliseconds(1_200)

    /// A bounded PNG thumbnail, or nil when the bytes are not an image or the PNG is too large.
    static func thumbnail(from data: Data, maxBytes: Int = maxPNGBytes) -> Data? {
        guard !data.isEmpty, data.count <= 256 * 1_024,
              let source = CGImageSourceCreateWithData(data as CFData, nil),
              let image = CGImageSourceCreateThumbnailAtIndex(source, 0, [
                kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceCreateThumbnailWithTransform: true,
                kCGImageSourceThumbnailMaxPixelSize: maxPixels
              ] as CFDictionary) else { return nil }
        let png = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(png, UTType.png.identifier as CFString, 1, nil) else { return nil }
        CGImageDestinationAddImage(destination, image, nil)
        guard CGImageDestinationFinalize(destination), png.length <= maxBytes else { return nil }
        return png as Data
    }

    /// Collects thumbnails by host and wakes the waiter once, when all are in or time is up.
    @MainActor private final class Gather {
        var thumbnails: [String: Data] = [:]
        var remaining: Int
        private var waiter: CheckedContinuation<Void, Never>?
        private var done = false
        init(count: Int) { remaining = count }
        func finish() { done = true; waiter?.resume(); waiter = nil }
        func wait() async {
            if done || remaining == 0 { return }
            await withCheckedContinuation { waiter = $0 }
        }
        func add(_ host: String, _ png: Data?) {
            if let png { thumbnails[host] = png }
            remaining -= 1
            if remaining == 0 { finish() }
        }
    }

    /// Base64 PNGs keyed by item id, in `items` order, within the total budget. An item without an icon is absent.
    /// `fetch(server, host)` is the shared in-memory cache; it fetches only on a miss. When the deadline
    /// passes the reply goes with what is ready. Fetches in flight are not cancelled: they still fill the cache.
    @MainActor static func load(
        for items: [VaultItem], server: String?,
        fetch: @escaping @MainActor (String, String) async -> Data?,
        deadline: Duration = ConnLoginIcons.deadline
    ) async -> [String: String] {
        guard let server else { return [:] }
        let hosts = items.compactMap { item in WebsiteIconDomain.host(for: item).map { (id: item.id, host: $0) } }
        guard !hosts.isEmpty else { return [:] }
        let unique = Set(hosts.map(\.host))
        let gather = Gather(count: unique.count)
        for host in unique {
            Task { @MainActor in
                let data = await fetch(server, host)
                gather.add(host, data.flatMap { thumbnail(from: $0) })
            }
        }
        let timer = Task { @MainActor in
            try? await Task.sleep(for: deadline)
            if !Task.isCancelled { gather.finish() }
        }
        await gather.wait()
        timer.cancel()
        var icons: [String: String] = [:]
        var total = 0
        for (id, host) in hosts {
            guard let png = gather.thumbnails[host] else { continue }
            let encoded = png.base64EncodedString()
            guard total + encoded.utf8.count <= maxTotalBase64 else { continue }
            total += encoded.utf8.count
            icons[id] = encoded
        }
        return icons
    }
}
