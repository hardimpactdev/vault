import Foundation

/// The inline login list that Chrome's and Safari's native hosts share. Callers pass
/// exact-host logins only. The query narrows all of them before the wire budget cuts the
/// rows, so a login that does not fit in one reply can still be found by typing.
enum InlineLoginSearch {
    static let maxQueryBytes = 256
    /// Encoded rows in one reply. The rest of the 64 KiB frame is room for the other fields.
    static let maxRowBytes = ChromeFraming.limit - 4 * 1024

    static func isValid(_ query: String) -> Bool { query.utf8.count <= maxQueryBytes }

    /// A nil or blank query keeps every login, in the same order.
    static func filter(_ logins: [VaultItem], query: String?) -> [VaultItem] {
        let query = (query ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return logins }
        return logins.filter { item in
            [item.username ?? "", item.name].contains { $0.range(of: query, options: .caseInsensitive) != nil }
        }
    }

    /// The logins of the account that step 1 of a login named, when `logins` has others too.
    /// Nil if there is nothing to narrow. An account without a login here gives no rows.
    static func narrow(_ logins: [VaultItem], to username: String?) -> [VaultItem]? {
        func trim(_ value: String?) -> String { (value ?? "").trimmingCharacters(in: .whitespacesAndNewlines) }
        let account = trim(username)
        guard !account.isEmpty else { return nil }
        let matches = logins.filter { trim($0.username).compare(account, options: .caseInsensitive) == .orderedSame }
        return matches.count < logins.count ? matches : nil
    }

    /// The leading rows whose JSON fits the budget. Sizes are measured, because escaping
    /// can make a label several times longer than its text.
    static func rows<Row: Encodable>(_ items: [VaultItem], _ row: (VaultItem) -> Row) throws -> [Row] {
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
