import Foundation
import VaultCore

/// Deliberately separate from Conn's payload, which includes item and SSH metadata.
struct ConnectedDatabaseFields: Codable, Sendable {
    let driver: String
    let host: String
    let port: Int
    let database: String
    let username: String
    let password: String
    let tls: String
}

struct ConnectedPickRequest: Decodable, Sendable {
    enum Field: String, Decodable, Sendable { case username, password, otp }
    let id: String
    let kind: String
    let mode: String
    var fields: [Field]?
    var context: String?
    var clientItemRef: String?

    var database: Bool { mode == "pick-database" }
    var requested: [Field] { fields ?? [.username, .password] }
    var capability: ConnectedAppCapability { database ? .pickDatabase : .pickLogin }
    var summary: String {
        if database { return "Driver, host, port, database, TLS, username and password" }
        return requested.map { $0 == .otp ? "one-time code" : $0.rawValue }.formatted(.list(type: .and))
    }

    static func decode(_ data: Data, app: ConnectedApp) throws -> Self {
        let request = try JSONDecoder().decode(Self.self, from: data)
        let keys = ["id", "version", "kind", "mode", "fields", "context", "clientItemRef"]
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(object.keys).isSubset(of: keys),
              request.context.map({ ConnectedPairRequest.validLabel($0, limit: 128) }) ?? true,
              request.clientItemRef.map({ app.clientKind == .server && UUID(uuidString: $0) != nil }) ?? true,
              app.permittedCapabilities.contains(request.capability),
              (request.database && request.kind == "database" && object["fields"] == nil) ||
                (request.kind == "login" && request.mode == "pick-login" &&
                 (object["fields"] == nil || request.fields != nil) &&
                 !request.requested.isEmpty && Set(request.requested).count == request.requested.count)
        else { throw VaultLocalSocket.Failure.untrusted }
        return request
    }

    func eligible(_ item: VaultItem) -> Bool {
        guard item.deletedAt == nil, item.canViewSecrets, !item.requiresMasterPassword else { return false }
        if database { return item.database != nil }
        guard item.isLogin, item.database == nil else { return false }
        return requested.allSatisfy {
            switch $0 {
            case .username: item.username != nil
            case .password: item.password != nil
            case .otp: item.totp?.isEmpty == false
            }
        }
    }
}

struct ConnectedSelection {
    let reviewed: ReviewedItemRef
    let revision: UUID
}

extension ChromeFillController {
    func beginInteractive(_ id: String, operation: AccessOperation) -> Bool {
        requestID = id
        releaseOperation = operation
        guard case .xpc = transport, let app = connection.app, app.paired else {
            finish(outcome: .cancelled)
            return false
        }
        guard let permit = registry.limits.begin(client: app.signerKey, request: connection.id) else {
            finish(response: .init(id: id, status: "rate-limited"), outcome: .rateLimited)
            return false
        }
        promptPermit = permit
        guard authorized else { finish(outcome: .cancelled); return false }
        registry.register(self)
        observeLockAndTimeout()
        return true
    }

    func startPicker(_ value: ConnectedPickRequest) {
        pickRequest = value
        capability = value.capability
        guard beginInteractive(value.id, operation: value.database ? .pickDatabase : .pickLogin) else { return }
        // Opening a picker is never an unlock gesture, even with Touch ID enabled.
        showWindow()
    }

    func pickerItems(_ vault: VaultSession, search: String) -> [VaultItem] {
        guard vault.isUnlocked, let pickRequest, let app = connection.app else { return [] }
        let linked = pickRequest.clientItemRef.flatMap { registry.linkedItem($0, for: app) }
        return vault.items.filter { item in
            guard pickRequest.eligible(item), pickRequest.clientItemRef == nil || linked == item.id else { return false }
            return search.isEmpty || [item.name, item.username, item.database?.username, item.database?.host,
                                      item.database?.database].contains { $0?.localizedCaseInsensitiveContains(search) == true }
        }
    }

    func choose(_ id: String) {
        guard selection == nil, let vault, let session = vault.unlockedSessionID, authorized,
              let item = pickerItems(vault, search: "").first(where: { $0.id == id }) else { return }
        guard vault.canReleaseCredentials() else { finish(outcome: .cancelled); return }
        selection = ConnectedSelection(reviewed: ReviewedItemRef(item, in: session), revision: vault.authorizationGeneration)
        observeOffer(in: vault, revision: vault.authorizationGeneration)
    }

    func selectedItem(in vault: VaultSession) -> VaultItem? {
        guard let selection, vault.authorizationGeneration == selection.revision else { return nil }
        return pickerItems(vault, search: "").first { selection.reviewed.sessionGeneration == vault.unlockedSessionID && selection.reviewed.itemID == $0.id && reviewed($0.id) }
    }

    /// Called after encoding and window teardown, immediately before the XPC
    /// send. finish() already consumed this controller's one-use right.
    func mayDeliverInteractiveResult(_ status: String) -> Bool {
        guard let promptPermit, let vault, let app = connection.app,
              registry.limits.current(promptPermit), vault.canReleaseCredentials() else { return false }
        if let pairing {
            return status == "paired" && userVerified && registry.pairingController === self &&
                registry.accepts(pairing, in: vault) && app.accountBinding == pairing.binding
        }
        guard status == "ok", let pickRequest, registry.authorizes(connection, pickRequest.capability),
              selectedItem(in: vault) != nil else { return false }
        return true
    }

    func shareSelection(link: Bool) {
        guard !finished, let vault, let pickRequest, let app = connection.app else { return }
        guard authorized, !vault.busy, vault.canReleaseCredentials(),
              let item = selectedItem(in: vault) else { finish(outcome: .cancelled); return }
        var result = ChromeFillResponse(id: pickRequest.id, status: "ok")
        if pickRequest.database, let db = item.database {
            result.pickedDatabase = .init(driver: db.driver, host: db.host, port: Int(db.port),
                database: db.database, username: db.username, password: db.password, tls: db.tls)
        } else {
            var fields = ChromeFillResponse.Credential(mode: "pick-login")
            for field in pickRequest.requested {
                switch field {
                case .username: fields.username = item.username
                case .password: fields.password = item.password
                case .otp:
                    guard freshCode(item, vault: vault, into: &fields, retry: { $0.shareSelection(link: link) }) else { return }
                }
            }
            result.credential = fields
        }
        guard authorized else { finish(outcome: .cancelled); return }
        if link && app.clientKind == .server { result.clientItemRef = registry.link(item.id, to: app) }
        finish(response: result)
    }
}
