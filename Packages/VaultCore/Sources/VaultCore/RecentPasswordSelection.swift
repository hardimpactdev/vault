import Foundation

/// The ID, origin and time stay in the extension's own preferences. The app
/// invalidates hints across processes by rotating an opaque App Group nonce.
public enum RecentPasswordSelection {
    private static let key = "recentPasswordSelection"
    private static let nonceKey = "recentPasswordSelection.epoch"
    private static func epoch(_ defaults: UserDefaults) -> String {
        let group = defaults === UserDefaults.standard ? UserDefaults(suiteName: VaultStorage.group) : defaults
        return group?.string(forKey: nonceKey) ?? "initial"
    }
    static func invalidate(in group: UserDefaults) {
        group.set(UUID().uuidString, forKey: nonceKey)
        clear(defaults: group)
    }
    public static func remember(_ id: String, services: [String] = [], defaults: UserDefaults = .standard, now: Date = .now) {
        guard UUID(uuidString: id) != nil else { return }
        guard let origin = requestOrigin(services) else { clear(defaults: defaults); return }
        defaults.set(["id": id.lowercased(), "time": now.timeIntervalSince1970, "origin": origin, "epoch": epoch(defaults)], forKey: key)
    }
    /// The provider may be reused without a selection read. Remove stale hints
    /// on activation too, without consuming a live continuation for another step.
    public static func purgeExpired(defaults: UserDefaults = .standard, now: Date = .now) {
        _ = current(defaults: defaults, now: now)
    }

    private static func current(defaults: UserDefaults, now: Date) -> (id: String, origin: String)? {
        guard defaults.object(forKey: key) != nil else { return nil }
        guard let value = defaults.dictionary(forKey: key), let id = value["id"] as? String,
              value["epoch"] as? String == epoch(defaults),
              let time = value["time"] as? Double, UUID(uuidString: id) != nil,
              let savedOrigin = value["origin"] as? String, origin(savedOrigin) == savedOrigin,
              now.timeIntervalSince1970 >= time, now.timeIntervalSince1970 - time < 300 else {
            clear(defaults: defaults); return nil
        }
        return (id, savedOrigin)
    }

    static func read(services: [String] = [], defaults: UserDefaults = .standard, now: Date = .now) -> String? {
        guard let selection = current(defaults: defaults, now: now) else { return nil }
        guard requestOrigin(services) == selection.origin else { clear(defaults: defaults); return nil }
        return selection.id
    }

    // AuthenticationServices orders identifiers from most to least specific,
    // e.g. [id.example.com, example.com]. Only the first identifies the origin
    // for continuation. Never fall back past an invalid/insecure first entry.
    static func requestOrigin(_ services: [String]) -> String? {
        services.first.flatMap(origin)
    }

    public static func continuation(in items: [VaultItem], services: [String], oneTimeCode: Bool,
                             defaults: UserDefaults = .standard, now: Date = .now) -> VaultItem? {
        guard let service = services.first,
              let id = read(services: services, defaults: defaults, now: now) else { return nil }
        return items.first {
            $0.id.lowercased() == id && $0.isLogin && $0.canViewSecrets && !$0.requiresMasterPassword &&
            (oneTimeCode ? !($0.totp ?? "").isEmpty : ($0.username != nil && $0.password != nil)) &&
            DomainMatcher.matches($0, services: [service])
        }
    }
    public static func origin(_ service: String) -> String? {
        guard let url = URLComponents(string: service.contains("://") ? service : "https://" + service),
              url.scheme?.lowercased() == "https", url.user == nil, url.password == nil,
              let host = url.host?.lowercased(), !host.isEmpty else { return nil }
        var origin = URLComponents(); origin.scheme = "https"; origin.host = host
        origin.port = url.port == 443 ? nil : url.port
        return origin.string
    }
    public static func clear(defaults: UserDefaults = .standard) { defaults.removeObject(forKey: key) }
}
