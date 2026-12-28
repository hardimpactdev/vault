import Foundation

/// Ranking only. Persist the requested hostname and opaque item ID, never URL
/// paths, usernames or credentials. Eligibility is always checked after unlock.
public enum WebsiteLoginPreference {
    private static let key = "websiteLoginPreferences"
    public static var defaults: UserDefaults? { UserDefaults(suiteName: VaultStorage.group) }

    public static func host(_ service: String) -> String? {
        guard let url = URLComponents(string: service.contains("://") ? service : "https://" + service),
              url.scheme?.lowercased() == "https",
              url.user == nil, url.password == nil, let host = url.host, !host.isEmpty else { return nil }
        return host.lowercased()
    }
    public static func remember(_ id: String, services: [String], in defaults: UserDefaults? = defaults) {
        guard UUID(uuidString: id) != nil else { return }
        var entries = defaults?.array(forKey: key) as? [[String: String]] ?? []
        for hostname in Set(services.compactMap(host)) {
            entries.removeAll { $0["host"] == hostname }
            entries.insert(["host": hostname, "id": id.lowercased()], at: 0)
        }
        defaults?.set(Array(entries.prefix(100)), forKey: key)
    }
    public static func preferredID(services: [String], in defaults: UserDefaults? = defaults) -> String? {
        let hosts = Set(services.compactMap(host))
        let entries = defaults?.array(forKey: key) as? [[String: String]] ?? []
        return entries.first { hosts.contains($0["host"] ?? "") }?["id"]
    }
    static func clear(in defaults: UserDefaults? = defaults) { defaults?.removeObject(forKey: key) }
}

public struct LoginMatchGroups: Sendable {
    public let exact: [VaultItem]
    public let related: [VaultItem]
    public init(items: [VaultItem], services: [String], preferredID: String?) {
        let matches = items.filter { DomainMatcher.matches($0, services: services) }
        func ordered(_ values: [VaultItem]) -> [VaultItem] {
            values.sorted {
                let lhs = $0.id.lowercased() == preferredID?.lowercased()
                let rhs = $1.id.lowercased() == preferredID?.lowercased()
                if lhs != rhs { return lhs }
                let comparison = $0.name.localizedCaseInsensitiveCompare($1.name)
                return comparison == .orderedSame ? $0.id < $1.id : comparison == .orderedAscending
            }
        }
        exact = ordered(matches.filter { DomainMatcher.matches($0, services: services, exactHostOnly: true) })
        related = ordered(matches.filter { !DomainMatcher.matches($0, services: services, exactHostOnly: true) })
    }
}
