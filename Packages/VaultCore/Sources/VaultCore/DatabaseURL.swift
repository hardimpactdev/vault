import Foundation
import Darwin

/// Fields for the Database editor from a connection URL, such as the link Laravel Cloud or
/// TablePlus gives: `mysql://user:pass@host:3306/database?name=Label&sslmode=require`.
/// Only fills the form; the user reviews it, and the editor validates it before saving.
public struct DatabaseURLFields: Equatable, Sendable {
    public var name = ""
    public var driver = "mysql"
    public var host = ""
    public var port = ""
    public var database = ""
    public var username = ""
    @ExactPassword public var password = ""
    public var tls = "disabled"
    public var explicitTLS = false

    private static let drivers = ["mysql": "mysql", "mariadb": "mysql",
                                  "postgres": "postgresql", "postgresql": "postgresql", "pgsql": "postgresql"]

    /// Nil when the text is not a MySQL, MariaDB or PostgreSQL URL with a host.
    public static func parse(_ text: String) -> Self? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.utf8.count <= 4096, let parts = URLComponents(string: trimmed),
              let driver = parts.scheme.flatMap({ drivers[$0.lowercased()] }),
              let host = parts.host, !host.isEmpty else { return nil }
        let decode = { (value: String?) in value?.removingPercentEncoding ?? value ?? "" }
        var fields = Self()
        fields.driver = driver
        fields.host = unbracket(host)
        fields.port = parts.port.map(String.init) ?? ""
        fields.username = decode(parts.percentEncodedUser)
        fields.password = decode(parts.percentEncodedPassword)
        fields.database = decode(String(parts.percentEncodedPath.drop(while: { $0 == "/" })))
        let query = Dictionary((parts.queryItems ?? []).map { ($0.name.lowercased(), $0.value ?? "") },
                               uniquingKeysWith: { first, _ in first })
        fields.name = query["name"] ?? ""
        if fields.database.isEmpty { fields.database = query["database"] ?? query["dbname"] ?? "" }
        let keys = ["sslmode", "ssl-mode", "ssl_mode", "ssl", "tlsmode", "tls"]
        let modes = (parts.queryItems ?? []).filter { keys.contains($0.name.lowercased()) }.map { $0.value ?? "" }
        if !modes.isEmpty {
            guard modes.count == 1, let tls = tlsMode(modes[0]) else { return nil }
            fields.tls = tls
            fields.explicitTLS = true
        } else { fields.tls = defaultTLS(host) }
        return fields
    }

    static func tlsMode(_ value: String) -> String? {
        switch value.lowercased().replacingOccurrences(of: "_", with: "-") {
        case "disable", "disabled", "false", "0": "disabled"
        case "require", "required", "true", "1", "prefer", "preferred": "required"
        case "verify-ca": "verify-ca"
        case "verify-full", "verify-identity": "verify-full"
        default: nil
        }
    }

    static func defaultTLS(_ host: String) -> String { isLocalOrPrivate(host) ? "disabled" : "required" }

    private static func unbracket(_ value: String) -> String {
        if value.hasPrefix("["), value.hasSuffix("]"), value.contains(":") {
            return String(value.dropFirst().dropLast())
        }
        return value
    }

    static func isLocalOrPrivate(_ host: String) -> Bool {
        let lower = host.lowercased()
        guard !lower.utf8.contains(0) else { return false }
        if lower == "localhost" || lower.hasSuffix(".local") { return true }
        var ipv4 = in_addr()
        let octets = lower.split(separator: ".", omittingEmptySubsequences: false)
        if octets.count == 4, octets.allSatisfy({ $0.count == 1 || $0.first != "0" }),
           inet_pton(AF_INET, lower, &ipv4) == 1 {
            let bytes = withUnsafeBytes(of: ipv4) { Array($0) }
            switch (bytes[0], bytes[1]) {
            case (127, _), (10, _), (192, 168), (172, 16...31), (100, 64...127), (169, 254): return true
            default: return false
            }
        }
        var ipv6 = in6_addr()
        guard inet_pton(AF_INET6, unbracket(lower), &ipv6) == 1 else { return false }
        let bytes = withUnsafeBytes(of: ipv6) { Array($0) }
        return (bytes.dropLast().allSatisfy { $0 == 0 } && bytes.last == 1)
            || bytes[0] & 0xfe == 0xfc || (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80)
    }
}

/// A saved setting applies to its original host. Never weaken verification after a host edit.
public struct DatabaseTLSPolicy: Sendable {
    var originalHost: String?
    var originalMode: String?
    public var selection: String?

    public init(originalHost: String? = nil, originalMode: String? = nil, selection: String? = nil) {
        self.originalHost = originalHost; self.originalMode = originalMode; self.selection = selection
    }

    public func mode(host: String) -> String {
        if let selection { return selection }
        if let originalMode, originalHost == host || originalMode != "disabled" { return originalMode }
        return DatabaseURLFields.defaultTLS(host)
    }

    public func warns(host: String, sshHost: String) -> Bool {
        !host.isEmpty && mode(host: host) == "disabled" && !DatabaseURLFields.isLocalOrPrivate(host)
            && sshHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
}

extension DatabaseConnection {
    /// Open in database client sends non-secret metadata to the registered URL handler.
    /// Any app can register. It sees the entry name, driver, host, port, database name,
    /// TLS parameters, username and, for tunnels, the SSH host, port and username.
    /// The URL never includes passwords. Vault copies the database password only to
    /// the local-only clipboard for 60 seconds and marks it concealed on macOS.
    func handOff(name: String, copy: (String, TimeInterval) -> Void, open: (URL) -> Void) {
        guard let url = clientURL(name: name) else { return }
        if !password.isEmpty { copy(password, 60) }
        open(url)
    }

    func clientURL(name: String) -> URL? {
        guard Self.safeURLHost(host), sshHost.map({ !$0.hasPrefix("-") && Self.safeURLHost($0) }) ?? true else { return nil }
        let scheme = driver == "postgresql" ? "postgresql" : "mysql"
        let database = "\(encode(username))@\(hostPart(host)):\(port)/\(encode(self.database))"
        var query = [("name", name)]
        switch (driver, tls) {
        case ("postgresql", "disabled"): query.append(("sslmode", "disable"))
        case ("postgresql", "required"): query.append(("sslmode", "require"))
        case ("postgresql", _): query.append(("sslmode", tls))
        case (_, "disabled"): query.append(("ssl-mode", "DISABLED"))
        case (_, "required"): query.append(("ssl-mode", "REQUIRED"))
        case (_, "verify-ca"): query.append(("ssl-mode", "VERIFY_CA"))
        default: query.append(("ssl-mode", "VERIFY_IDENTITY"))
        }
        let text: String
        if let sshHost {
            query.append(("usePrivateKey", "true"))
            let user = sshUser.map { "\(encode($0))@" } ?? ""
            text = "\(scheme)+ssh://\(user)\(hostPart(sshHost)):\(sshPort ?? 22)/\(database)"
        } else {
            text = "\(scheme)://\(database)"
        }
        let queryString = query.map { "\($0.0)=\(encode($0.1))" }.joined(separator: "&")
        guard let url = URL(string: text + "?" + queryString),
              let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              parts.host == hostPart(sshHost ?? host),
              parts.port == Int(sshHost == nil ? port : sshPort ?? 22),
              parts.user == (sshHost == nil ? username : sshUser),
              parts.password == nil, parts.fragment == nil else { return nil }
        return url
    }

    /// Only unreserved characters stay literal, so `@ : / ? # & =` in a value cannot change the URL.
    private func encode(_ value: String) -> String {
        value.addingPercentEncoding(withAllowedCharacters: Self.unreserved) ?? ""
    }

    private func hostPart(_ host: String) -> String { host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host }

    private static let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
}
