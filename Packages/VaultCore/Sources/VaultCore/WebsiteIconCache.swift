import Foundation

public enum WebsiteIconPreference {
    public static let key = "vault.remoteWebsiteIcons"
    public static var defaults: UserDefaults? { UserDefaults(suiteName: VaultStorage.group) }
    static func enabled(in store: UserDefaults? = defaults) -> Bool {
        store?.bool(forKey: key) == true
    }
}

/// Bounded memory-only cache. Never persist website hosts or icon bytes.
@MainActor public final class WebsiteIconCache {
    public static let shared = WebsiteIconCache()
    private let enabled: () -> Bool
    private struct Key: Hashable { let server: String; let host: String }
    private struct Entry { let data: Data?; let expires: Date }
    private let fetch: @Sendable (String, String) async throws -> Data
    private let capacity: Int
    private var entries: [Key: Entry] = [:]
    private var order: [Key] = []
    private var pending: [Key: Task<Data, Error>] = [:]
    private var generation = UUID()

    init(capacity: Int = 128, enabled: @escaping () -> Bool = { WebsiteIconPreference.enabled() },
         fetch: @escaping @Sendable (String, String) async throws -> Data = { server, host in
        let api = try VaultAPI(server: server)
        defer { api.close() }
        return try await api.websiteIcon(host: host)
    }) {
        self.enabled = enabled
        self.capacity = max(1, capacity); self.fetch = fetch
    }

    public func data(server: String, host: String) async throws -> Data? {
        guard enabled() else { clear(); return nil }
        let key = Key(server: server, host: host)
        if let entry = entries[key], entry.expires > .now {
            order.removeAll { $0 == key }; order.append(key)
            return entry.data
        }
        let operation = generation
        let task: Task<Data, Error>
        if let active = pending[key] { task = active }
        else {
            let fetch = fetch
            task = Task { try await fetch(server, host) }
            pending[key] = task
        }
        let result = await task.result
        guard operation == generation else { throw CancellationError() }
        guard enabled() else { clear(); throw CancellationError() }
        pending[key] = nil
        let bytes = try? result.get()
        // The transport caps each icon at 256 KB; 128 entries cap memory at 32 MB.
        entries[key] = Entry(data: bytes, expires: Date().addingTimeInterval(bytes == nil ? 30 : 300))
        order.removeAll { $0 == key }; order.append(key)
        while order.count > capacity { entries.removeValue(forKey: order.removeFirst()) }
        try Task.checkCancellation()
        return bytes
    }

    public func clear() {
        generation = UUID()
        pending.values.forEach { $0.cancel() }; pending.removeAll()
        entries.removeAll(); order.removeAll()
    }
}
