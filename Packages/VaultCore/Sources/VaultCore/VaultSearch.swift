import Foundation

public enum VaultSearch {
    public static func matches(_ item: VaultItem, query: String) -> Bool {
        let terms = query.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        guard !terms.isEmpty else { return true }
        var values = [item.name, item.typeLabel]
        // Reprompt must not leak protected fields through search results.
        if !item.requiresMasterPassword {
            values += [item.username, item.card?.cardholderName, item.identity?.firstName,
                       item.identity?.lastName, item.identity?.company, item.identity?.email].compactMap { $0 }
            if let database = item.database {
                values += [database.driver, database.host, database.database, database.username]
            }
            values += item.uris.compactMap { $0.uri }
        }
        return terms.allSatisfy { term in values.contains { $0.localizedStandardContains(term) } }
    }
}
