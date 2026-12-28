import Foundation
import Security

/// One TablePlus connection that can become a Database entry. TablePlus keeps the settings in
/// its `Connections.plist` and each database password in the login keychain, under service
/// `com.tableplus.TablePlus` and account `<connection id>_database`.
public struct TablePlusConnection: Equatable, Sendable {
    public let id: String
    public let name: String
    /// The Database entry it becomes, without its password; nil when it cannot become one.
    public let connection: DatabaseConnection?
    /// Why it cannot be imported, shown next to it.
    public let problem: String?
    /// `host/database` or `database via ssh-host`, for the list.
    public let summary: String

    public init(id: String, name: String, connection: DatabaseConnection?, problem: String?, summary: String) {
        self.id = id; self.name = name; self.connection = connection; self.problem = problem; self.summary = summary
    }

    static let keychainService = "com.tableplus.TablePlus"

    /// The MySQL, MariaDB and PostgreSQL connections in a `Connections.plist`. Other drivers are left out.
    public static func parse(_ data: Data) throws -> [Self] {
        guard let list = try PropertyListSerialization.propertyList(from: data, format: nil) as? [[String: Any]] else {
            throw VaultError.message("This is not a TablePlus connections file.")
        }
        // TablePlus keys passwords by ID across drivers. A duplicate makes
        // every use ambiguous, even if one of the drivers is filtered out.
        var seen = Set<String>()
        var duplicates = Set<String>()
        for entry in list {
            guard let raw = entry["ID"] as? String else { continue }
            let id = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !seen.insert(id).inserted { duplicates.insert(id) }
        }
        return list.compactMap { entry in
            guard let row = connection(entry) else { return nil }
            guard duplicates.contains(row.id) else { return row }
            return Self(id: row.id, name: row.name, connection: nil,
                        problem: "Duplicate connection ID. Give each connection a unique ID in TablePlus.", summary: row.summary)
        }
    }

    // A blank plist string means the default. A present, invalid value must
    // never redirect an import to a different port.
    private static func port(_ raw: Any?, default fallback: UInt16) -> UInt16? {
        guard let raw else { return fallback }
        let text: String
        if let string = raw as? String {
            text = string.trimmingCharacters(in: .whitespacesAndNewlines)
            if text.isEmpty { return fallback }
        } else if let number = raw as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() {
            text = number.stringValue
        } else { return nil }
        guard text.utf8.allSatisfy({ (48...57).contains($0) }), let port = UInt16(text), port > 0 else { return nil }
        return port
    }

    private static func connection(_ entry: [String: Any]) -> Self? {
        let text = { (key: String) in (entry[key] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "" }
        let driver: String
        switch text("Driver").lowercased() {
        case "mysql", "mariadb": driver = "mysql"
        case "postgresql": driver = "postgresql"
        default: return nil
        }
        let id = text("ID"), name = entry["ConnectionName"] as? String ?? ""
        guard !id.isEmpty else { return nil }
        let overSSH = entry["isOverSSH"] as? Bool == true
        var host = text("DatabaseHost")
        if host.isEmpty || (!overSSH && host == "localhost") { host = "127.0.0.1" }
        let defaultPort: UInt16 = driver == "postgresql" ? 5432 : 3306
        guard let port = Self.port(entry["DatabasePort"], default: defaultPort) else {
            return Self(id: id, name: name, connection: nil, problem: "Invalid database port. Use 1–65535.", summary: host)
        }
        // These are literal SQL identifiers. Only trim to detect empty input.
        let database = entry["DatabaseName"] as? String ?? ""
        let username = entry["DatabaseUser"] as? String ?? ""
        // Driver-specific numeric menu indexes are undocumented. Reject unknown
        // modes instead of silently turning certificate verification off.
        if overSSH && text("ServerAddress").isEmpty {
            return Self(id: id, name: name, connection: nil, problem: "Missing SSH host", summary: host)
        }
        let modes = entry.filter { ["tlsmode", "sslmode", "ssl-mode", "ssl_mode"].contains($0.key.lowercased()) }
        var tls = overSSH ? "disabled" : DatabaseURLFields.defaultTLS(host)
        if let mode = modes.first {
            let raw = String(describing: mode.value)
            guard modes.count == 1, (mode.value is String || raw == "0"),
                  let parsed = DatabaseURLFields.tlsMode(raw) else {
                return Self(id: id, name: name, connection: nil, problem: "Check TLS mode in TablePlus", summary: host)
            }
            if parsed != "disabled" { tls = parsed }
        }
        var value = DatabaseConnection(driver: driver, host: host, port: port, database: database,
                                       username: username, password: "", tls: tls)
        if overSSH {
            value.sshHost = text("ServerAddress")
            guard let sshPort = Self.port(entry["ServerPort"], default: 22) else {
                return Self(id: id, name: name, connection: nil, problem: "Invalid SSH port. Use 1–65535.", summary: host)
            }
            if sshPort != 22 { value.sshPort = sshPort }
            value.sshUser = text("ServerUser").isEmpty ? nil : text("ServerUser")
        }
        let summary = value.sshHost.map { "\(database.isEmpty ? "—" : database) via \($0)" } ?? "\(host):\(port)/\(database)"
        let problem: String?
        if text("DatabaseName").isEmpty { problem = "No database name" }
        else if text("DatabaseUser").isEmpty { problem = "No username" }
        else { problem = nil }
        // The same rules Vault applies when it reads the entry back.
        let valid = problem == nil ? DatabaseConnection.parse(type: .secureNote, fields: value.fields) : nil
        return Self(id: id, name: text("ConnectionName").isEmpty ? database : name, connection: valid,
                    problem: problem ?? (valid == nil ? "Unsupported values" : nil), summary: summary)
    }

    /// The database password from TablePlus's keychain item. macOS asks the user to allow this.
    /// An empty password when the item is missing.
    public static func password(for id: String) throws -> String {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                    kSecAttrService as String: keychainService,
                                    kSecAttrAccount as String: "\(id)_database",
                                    kSecReturnData as String: true,
                                    kSecUseDataProtectionKeychain as String: false]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return "" }
        guard status == errSecSuccess, let data = result as? Data, let password = String(data: data, encoding: .utf8) else {
            throw VaultError.message(status == errSecUserCanceled || status == errSecAuthFailed
                ? "Keychain access was not allowed."
                : "The password could not be read from the keychain (\(status)).")
        }
        return password
    }
}

public struct TablePlusImportBatch: Sendable {
    var existingNames: Set<String>

    public init(existingNames: Set<String>) {
        self.existingNames = existingNames
    }

    @MainActor public mutating func importConnection(_ item: TablePlusConnection,
                                              save: (DatabaseConnection) async throws -> Void) async throws -> String {
        guard let connection = item.connection else { return item.problem ?? "Unsupported values" }
        guard !existingNames.contains(item.name) else { return "Skipped: already in Vault" }
        try await save(connection)
        existingNames.insert(item.name)
        return "Imported"
    }
}
