import Foundation

/// The inline login list that Chrome's and Safari's native hosts share. Callers pass
/// exact-host logins only. The query narrows all of them before the wire budget cuts the
/// rows, so a login that does not fit in one reply can still be found by typing.
public enum InlineLoginSearch {
    static let maxQueryBytes = 256
    /// Encoded rows in one reply. The rest of the 64 KiB frame is room for the other fields.
    static let maxRowBytes = ChromeFraming.limit - 4 * 1024

    public static func isValid(_ query: String) -> Bool { query.utf8.count <= maxQueryBytes }

    /// A nil or blank query keeps every login, in the same order.
    public static func filter(_ logins: [VaultItem], query: String?) -> [VaultItem] {
        let query = (query ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return logins }
        return logins.filter { item in
            [item.username ?? "", item.name].contains { $0.range(of: query, options: .caseInsensitive) != nil }
        }
    }

    /// Step 2 of a login: only the logins with exactly the step-1 username, ignoring case and
    /// surrounding whitespace. A nil or blank username keeps every login.
    public static func matching(_ logins: [VaultItem], username: String?) -> [VaultItem] {
        func trimmed(_ value: String?) -> String { (value ?? "").trimmingCharacters(in: .whitespacesAndNewlines) }
        let username = trimmed(username)
        guard !username.isEmpty else { return logins }
        return logins.filter { trimmed($0.username).caseInsensitiveCompare(username) == .orderedSame }
    }

    /// The one login whose password an automatic step 2 may fill (security-review/71), or nil.
    /// The step-1 username comes from Vault's pick (`itemID`) or from the user (`username`).
    /// Every usable login of this exact host counts, also one without a password: a second
    /// login with the username leaves the choice to the user.
    public static func automaticPassword(in items: [VaultItem], service: String, itemID: String?, username: String?) -> VaultItem? {
        guard (itemID == nil) != (username == nil) else { return nil }
        let logins = items.filter {
            $0.isLogin && $0.deletedAt == nil && $0.canViewSecrets && !$0.requiresMasterPassword &&
            DomainMatcher.matches($0, services: [service], exactHostOnly: true)
        }
        let username = username ?? logins.first { $0.id == itemID }?.username
        guard let username, !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return nil }
        let matches = matching(logins, username: username)
        guard matches.count == 1, let item = matches.first, itemID == nil || item.id == itemID,
              !(item.password ?? "").isEmpty else { return nil }
        return item
    }

    /// The leading rows whose JSON fits the budget. Sizes are measured, because escaping
    /// can make a label several times longer than its text.
    public static func rows<Row: Encodable>(_ items: [VaultItem], _ row: (VaultItem) -> Row) throws -> [Row] {
        let encoder = JSONEncoder()
        var rows: [Row] = [], bytes = 0
        for item in items {
            let next = row(item)
            bytes += try encoder.encode(next).count + 1 // The separating comma.
            guard bytes <= maxRowBytes else { break }
            rows.append(next)
        }
        return rows
    }

    /// One character can hold any number of combining marks, so a character count alone
    /// does not bound a label's size.
    static func label(_ value: String, characters: Int) -> String {
        var bytes = 0
        return String(value.prefix(characters).prefix { bytes += $0.utf8.count; return bytes <= characters * 4 })
    }
}
