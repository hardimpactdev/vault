import Foundation
import Darwin
import BitwardenSdk

/// Versioned convention inside standard SDK-encrypted secure-note custom fields.
/// This value exists only in the unlocked session; it is never a disk cache model.
public struct DatabaseConnection: Equatable, Sendable {
    static let fieldNames: Set<String> = ["vault.schema", "type", "driver", "host", "port", "database", "username", "password", "tls",
                                          "ssh.host", "ssh.port", "ssh.user"]
    let type = "database"
    public let driver: String
    public let host: String
    public let port: UInt16
    public let database: String
    public let username: String
    @ExactPassword public private(set) var password: String
    public let tls: String
    /// Optional SSH jump: an `~/.ssh/config` alias or address. `host` and `port` are then as the
    /// SSH server sees them, usually 127.0.0.1. The SSH key comes from Vault's SSH agent.
    public var sshHost: String? = nil
    public var sshPort: UInt16? = nil
    public var sshUser: String? = nil

    public init(driver: String, host: String, port: UInt16, database: String, username: String, password: String,
                tls: String, sshHost: String? = nil, sshPort: UInt16? = nil, sshUser: String? = nil) {
        self.driver = driver; self.host = host; self.port = port; self.database = database; self.username = username
        self.password = password; self.tls = tls; self.sshHost = sshHost; self.sshPort = sshPort
        self.sshUser = sshUser
    }

    /// The stored driver and TLS keys with the names Vault shows for them.
    public static let driverOptions: [(value: String, title: String)] = [("mysql", "MySQL / MariaDB"), ("postgresql", "PostgreSQL")]
    public static let tlsOptions: [(value: String, title: String)] = [("disabled", "Off"), ("required", "Required"),
                                                               ("verify-ca", "Verify CA"), ("verify-full", "Verify CA and host")]
    public var driverTitle: String { driver == "postgresql" ? "PostgreSQL" : "MySQL" }
    public var tlsTitle: String { Self.tlsOptions.first { $0.value == tls }?.title ?? tls }

    public static func parse(type: CipherType, fields: [FieldView]) -> Self? {
        guard type == .secureNote, fields.count <= 128 else { return nil }
        var values: [String: FieldView] = [:]
        for field in fields {
            guard let name = field.name, fieldNames.contains(name) else { continue }
            guard values[name] == nil, field.type == (name == "password" ? .hidden : .text),
                  field.linkedId == nil, let value = field.value, value.utf8.count <= 8192 else { return nil }
            values[name] = field
        }
        func text(_ name: String) -> String? {
            values[name]?.value
        }
        guard text("vault.schema") == "1", text("type") == "database",
              let driver = text("driver"), ["mysql", "postgresql"].contains(driver),
              let host = text("host"), !host.isEmpty, host.utf8.count <= 253,
              !host.contains(where: { $0.isWhitespace }),
              !host.contains("/"), !host.contains("@"), !host.contains("?"), !host.contains("#"),
              let portText = text("port"), let port = UInt16(portText), port > 0,
              let database = text("database"), !database.isEmpty,
              let username = text("username"), !username.isEmpty,
              let password = values["password"]?.value,
              let tls = text("tls"), ["disabled", "required", "verify-ca", "verify-full"].contains(tls) else { return nil }
        var connection = Self(driver: driver, host: host, port: port, database: database, username: username, password: password, tls: tls)
        if values["ssh.host"] != nil || values["ssh.port"] != nil || values["ssh.user"] != nil {
            guard let sshHost = text("ssh.host"), !sshHost.isEmpty else { return nil }
            // The values reach `ssh` as arguments: no option-like or whitespace values.
            guard safeSSHWord(sshHost), safeURLHost(sshHost) else { return nil }
            connection.sshHost = sshHost
            if let portText = text("ssh.port") {
                guard let sshPort = UInt16(portText), sshPort > 0 else { return nil }
                connection.sshPort = sshPort
            }
            if let sshUser = text("ssh.user") {
                guard !sshUser.isEmpty, safeSSHWord(sshUser), sshUser.utf8.count <= 64, !sshUser.contains("@") else { return nil }
                connection.sshUser = sshUser
            }
        }
        return connection
    }

    static func safeURLHost(_ value: String) -> Bool {
        guard !value.isEmpty, value.utf8.count <= 253,
              value.rangeOfCharacter(from: .controlCharacters.union(.whitespacesAndNewlines)) == nil,
              value.rangeOfCharacter(from: CharacterSet(charactersIn: "@/\\?#%!$&'()*+,;=")) == nil else { return false }
        if value.contains(":") {
            let host = value.hasPrefix("[") && value.hasSuffix("]") ? String(value.dropFirst().dropLast()) : value
            var address = in6_addr()
            return inet_pton(AF_INET6, host, &address) == 1
        }
        return !value.contains("[") && !value.contains("]")
    }

    private static func safeSSHWord(_ value: String) -> Bool {
        !value.hasPrefix("-") && value.rangeOfCharacter(from: .controlCharacters.union(.whitespacesAndNewlines)) == nil
    }

    public var fields: [FieldView] {
        let base: [(String, String)] = [("vault.schema", "1"), ("type", type), ("driver", driver), ("host", host),
            ("port", String(port)), ("database", database), ("username", username),
            ("password", password), ("tls", tls)]
        let ssh: [(String, String)] = [("ssh.host", sshHost), ("ssh.port", sshPort.map(String.init)), ("ssh.user", sshUser)]
            .compactMap { name, value in value.map { (name, $0) } }
        return (base + ssh).map {
            FieldView(name: $0.0, value: $0.1, type: $0.0 == "password" ? .hidden : .text, linkedId: nil)
        }
    }
}
