import Foundation
import Observation
import os

enum AccessOperation: String, Codable, Sendable {
    case pair, revoke, removeApp, pickLogin, pickDatabase, unauthorized
    case unlock, login, otp, card, database, passkeySignIn, passkeyCreate, sshUnlock, sshSign

    var title: String {
        switch self {
        case .pair: "Pairing"
        case .revoke: "Revoke access"
        case .removeApp: "Remove app"
        case .pickLogin: "Share login"
        case .pickDatabase: "Share database"
        case .unauthorized: "Unsupported request"
        case .unlock: "Unlock"
        case .login: "Login"
        case .otp: "One-time code"
        case .card: "Card"
        case .database: "Database password"
        case .passkeySignIn: "Passkey sign-in"
        case .passkeyCreate: "Passkey creation"
        case .sshUnlock: "SSH unlock"
        case .sshSign: "SSH signature"
        }
    }
}

enum AccessOutcome: String, Codable, Sendable {
    case allowed, denied, cancelled, failed, rateLimited
    var title: String { self == .rateLimited ? "Rate limited" : rawValue.capitalized }
}

/// A closed set of identities. Never encode a request, process trace, path or prompt.
enum AccessClient: Codable, Equatable, Sendable {
    case vault, chrome, safari, autofill
    case ssh(AccessRequester.Signer?, sourceAppName: String? = nil)
    // A verified signing identifier can itself contain a hostname. Store
    // only Vault's random registration ID for generic apps and servers.
    case paired(id: String, server: Bool)
    case connectedApp(id: String, signer: AccessRequester.Signer?)

    var requester: AccessRequester {
        switch self {
        case .vault: return .vault
        case .chrome: return .chrome
        case .safari: return .safari
        case .autofill: return .passkeySheet
        case .ssh(let signer, let sourceAppName):
            guard let signer else { return AccessRequester(name: "An unverified SSH client") }
            if signer.isAppleSSH {
                return AccessRequester(name: sourceAppName ?? "Apple ssh", signer: signer)
            }
            let id = signer.signingIdentifier
            return AccessRequester(name: id == "com.apple.Terminal" ? "Terminal" : id,
                                   bundleIdentifier: id, signer: signer)
        case .paired(_, let server): return AccessRequester(name: server ? "Connected server" : "Connected app")
        case .connectedApp(let id, let signer):
            let app = ConnectedApp.registrations.first { $0.id == id }
            return AccessRequester(name: app?.displayName ?? "Connected app",
                                   bundleIdentifier: signer?.signingIdentifier ?? id, signer: signer)
        }
    }
}

struct AccessEntry: Codable, Identifiable, Equatable, Sendable {
    let id: UUID
    let date: Date
    let client: AccessClient
    let operation: AccessOperation
    let outcome: AccessOutcome

    var requester: AccessRequester { client.requester }
    var name: String { requester.name }
    var detail: String {
        let context = client == .chrome || client == .safari ? "Browser extension · " : ""
        return "\(context)\(operation.title) · \(outcome.title)"
    }

    init(date: Date, client: AccessClient, operation: AccessOperation, outcome: AccessOutcome) {
        id = UUID()
        self.date = date
        self.client = client
        self.operation = operation
        self.outcome = outcome
    }

    private enum Legacy: String, CodingKey { case name, kind, bundleIdentifier }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        id = try fields.decode(UUID.self, forKey: .id)
        date = try fields.decode(Date.self, forKey: .date)
        outcome = try fields.decode(AccessOutcome.self, forKey: .outcome)
        let old = try decoder.container(keyedBy: Legacy.self)
        let kind = try old.decodeIfPresent(String.self, forKey: .kind)
        // The old browser, Safari, login and database records were unlock attempts.
        // Do not turn them into evidence that credentials were released.
        if let value = try fields.decodeIfPresent(AccessOperation.self, forKey: .operation) {
            operation = value
        } else {
            switch kind {
            case "passkey": operation = .passkeySignIn
            case "passkeyCreate": operation = .passkeyCreate
            case "sshUnlock": operation = .sshUnlock
            case "sshSign": operation = .sshSign
            default: operation = .unlock
            }
        }
        if let value = try fields.decodeIfPresent(AccessClient.self, forKey: .client) {
            if case .connectedApp(ConnectedApp.retiredConnID, _) = value {
                // The recorded signer names the retired identity. Drop it instead of
                // rewriting it into a signature Vault never verified.
                client = .connectedApp(id: ConnectedApp.conn.id, signer: nil)
            } else { client = value }
        } else {
            let bundle = try old.decodeIfPresent(String.self, forKey: .bundleIdentifier)
            let label = try old.decodeIfPresent(String.self, forKey: .name)
            if operation == .sshUnlock || operation == .sshSign { client = .ssh(nil) }
            else if kind == "safari" || bundle == "com.apple.Safari" { client = .safari }
            else if label == "macOS passkey sheet" { client = .autofill }
            else if kind == "database" || kind == "login" || label == "Conn" ||
                        bundle == ConnectedApp.conn.id || bundle == ConnectedApp.retiredConnID {
                client = .connectedApp(id: ConnectedApp.conn.id, signer: nil)
            } else if kind == "unlock" { client = .vault }
            else { client = .chrome }
        }
    }
}

/// The last requests from other apps, kept in this app's own defaults, not the App Group.
@MainActor @Observable final class AccessHistory {
    static let shared = AccessHistory()
    static let limit = 50
    static let log = Logger(subsystem: "com.nckrtl.vault", category: "access")
    private static let key = "vault.mac.accessHistory"
    private(set) var entries: [AccessEntry] = []
    private let defaults: UserDefaults?
    @ObservationIgnored private var generation = UUID()

    init(defaults: UserDefaults? = MacVaultCoordinator.isTestHost ? nil : .standard) {
        #if DEBUG
        if MacDemo.enabled { self.defaults = nil; entries = MacDemo.accessHistory; return }
        #endif
        self.defaults = defaults
        if let data = defaults?.data(forKey: Self.key),
           let stored = try? JSONDecoder().decode([AccessEntry].self, from: data) {
            entries = Array(stored.prefix(Self.limit))
            // On first load, discard legacy process paths and command names, and
            // store entries for Conn's retired identifier under its current one.
            if [#""kind""#, "\"\(ConnectedApp.retiredConnID)\""].contains(where: { data.range(of: Data($0.utf8)) != nil }) { save() }
        }
    }

    /// The latest SSH signatures and unlocks, newest first, for the menu bar.
    func recentSSH(limit: Int = 3) -> [AccessEntry] {
        Array(entries.lazy.filter { $0.operation == .sshSign || $0.operation == .sshUnlock }.prefix(limit))
    }

    func record(_ client: AccessClient, operation: AccessOperation, outcome: AccessOutcome, date: Date = .now) {
        Self.log.notice("\(operation.rawValue, privacy: .public): \(outcome.rawValue, privacy: .public)")
        entries.insert(AccessEntry(date: date, client: client, operation: operation, outcome: outcome), at: 0)
        if entries.count > Self.limit { entries.removeLast(entries.count - Self.limit) }
        save()
    }

    /// Lock and sign-out can dismiss an outstanding panel asynchronously.
    /// Its completion must not repopulate a history that was just cleared.
    typealias Recorder = @MainActor (AccessOperation, AccessOutcome) -> Void
    func recorder(for client: AccessClient) -> Recorder {
        let start = generation
        return { [weak self] operation, outcome in
            guard let self, self.generation == start else { return }
            self.record(client, operation: operation, outcome: outcome)
        }
    }

    func clear() { generation = UUID(); entries = []; save() }

    private func save() {
        guard let defaults else { return }
        if entries.isEmpty { defaults.removeObject(forKey: Self.key) }
        else if let data = try? JSONEncoder().encode(entries) { defaults.set(data, forKey: Self.key) }
    }
}
