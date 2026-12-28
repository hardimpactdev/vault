import Foundation
import BitwardenSdk

/// A captured comparison, kept in memory. Choices always refer to these versions.
public struct VaultConflict: Identifiable, Sendable {
    /// SDK decryption keeps order but may omit empty records. Never attach a
    /// raw policy to a visible URL after an index shift, or display an unknown
    /// server policy as the SDK's fail-closed "Never" fallback.
    public struct Websites: Equatable, Sendable {
        public struct Row: Equatable, Sendable {
            @ExactUTF8 public private(set) var address: String
            let policy: Int?
            public var label: String { LoginMatch.label(policy) ?? "Default" }
        }
        public let rows: [Row]
        public let unpairedPolicies: [Int?]?
        public let incomplete: Bool

        static func differ(_ a: VaultItem, _ b: VaultItem) -> Bool {
            // Require a choice when hidden records make equality unknowable.
            let local = Self(a), server = Self(b)
            return local.incomplete || server.incomplete || local != server
        }

        public init(_ item: VaultItem) {
            let raw = item.rawURIMatches
            let paired = raw.count == item.uris.count &&
                zip(raw, item.uris).allSatisfy { LoginMatch.sdk($0) == $1.match }
            unpairedPolicies = paired ? nil : raw
            rows = item.uris.enumerated().compactMap { index, uri in
                guard LoginDraft.WebsiteRow.editable(uri), let address = uri.uri else { return nil }
                return Row(address: address, policy: paired ? raw[index] : nil)
            }
            incomplete = !paired || rows.count != raw.count
        }
    }

    public enum Field: Hashable, Identifiable, Sendable {
        case name, username, password, totp, websites, notes, fields, tags, favorite, folder
        case card(String), identity(String), sshKey
        public var id: Self { self }
        public var recordField: RecordDraft.Field? {
            switch self {
            case .card(let key): RecordDraft.cardFields.first { $0.id == key }
            case .identity(let key): RecordDraft.identityFields.first { $0.id == key }
            default: nil
            }
        }
        public func recordValue(_ item: VaultItem) -> String? {
            switch self {
            case .card(let key): RecordDraft(kind: .card, item: item).values[key]
            case .identity(let key): RecordDraft(kind: .identity, item: item).values[key]
            default: nil
            }
        }
        public var title: String {
            switch self {
            case .name: "Name"
            case .username: "Username"
            case .password: "Password"
            case .totp: "Authenticator setup"
            case .websites: "Websites"
            case .notes: "Notes"
            case .fields: "Custom fields"
            case .tags: "Tags"
            case .favorite: "Favorite"
            case .folder: "Folder"
            case .card, .identity: recordField?.label ?? "Field"
            case .sshKey: "SSH key"
            }
        }
        func differs(_ a: VaultItem, _ b: VaultItem) -> Bool {
            switch self {
            case .name: !ExactUTF8.equal(a.name, b.name)
            case .username: !ExactUTF8.equal(a.username ?? "", b.username ?? "")
            case .password: !ExactPassword.equal(a.password ?? "", b.password ?? "")
            case .totp: !ExactUTF8.equal(a.totp ?? "", b.totp ?? "")
            case .websites: Websites.differ(a, b)
            case .notes: !ExactUTF8.equal(a.notes ?? "", b.notes ?? "")
            case .fields: !EntryProperties.fieldsEqual(a.fieldsWithoutTags, b.fieldsWithoutTags)
            case .tags: !EntryProperties.fieldsEqual(a.fields.filter { $0.name == VaultTags.fieldName },
                                                     b.fields.filter { $0.name == VaultTags.fieldName })
            case .favorite: a.favorite != b.favorite
            case .folder: a.folderID != b.folderID
            case .card, .identity: !ExactUTF8.equal(recordValue(a) ?? "", recordValue(b) ?? "")
            case .sshKey: a.sshPublicKey != b.sshPublicKey || a.sshFingerprint != b.sshFingerprint
            }
        }
    }
    public enum Side: String, Sendable { case local, server }
    public let pending: PendingVaultItem
    public let server: VaultItem
    public let serverPayload: Data
    public var id: UUID { pending.id }
    var sshCiphertextChanged = false

    public init(pending: PendingVaultItem, server: VaultItem, serverPayload: Data,
                sshCiphertextChanged: Bool = false) {
        self.pending = pending; self.server = server; self.serverPayload = serverPayload
        self.sshCiphertextChanged = sshCiphertextChanged
    }
    public var differences: [Field] {
        var fields: [Field] = [.name, .notes, .fields, .tags, .favorite, .folder]
        switch pending.item.type {
        case .login: fields.insert(contentsOf: [.username, .password, .totp, .websites], at: 1)
        case .card: fields.insert(contentsOf: RecordDraft.cardFields.map { .card($0.id) }, at: 1)
        case .identity: fields.insert(contentsOf: RecordDraft.identityFields.map { .identity($0.id) }, at: 1)
        case .sshKey: fields.insert(.sshKey, at: 1)
        default: break
        }
        return fields.filter { $0.differs(pending.item, server) || ($0 == .sshKey && sshCiphertextChanged) }
    }

    /// Compare both directions so unknown encrypted fields cannot be dropped.
    /// GET/sync transport metadata may differ; permissions are validated separately.
    public static func requireSameServer(_ fresh: Data, _ reviewed: Data) throws {
        let a = try VaultPendingChanges.validatePayload(fresh)
        let b = try VaultPendingChanges.validatePayload(reviewed)
        guard a.id == b.id, a.revisionDate == b.revisionDate, a.key == b.key else { throw changed }
        do {
            _ = try EntryProperties.verify(saved: fresh, payload: reviewed)
            _ = try EntryProperties.verify(saved: reviewed, payload: fresh)
        } catch { throw changed }
    }
    static var changed: VaultError {
        .message("This entry changed again. Refresh the comparison before choosing what to keep. Your local changes are still saved.")
    }

    /// Start from the latest server object. Copy only explicitly chosen encrypted
    /// fields under the same item key; the SDK creates any new password history.
    func payload(local: Data, fresh: Data, choices: [Field: Side], client: Client) async throws -> Data {
        let source = try VaultPendingChanges.validatePayload(local)
        let target = try VaultPendingChanges.validatePayload(fresh)
        guard source.id == target.id, source.key == target.key, source.type == target.type,
              differences.allSatisfy({ choices[$0] != nil }),
              Set(choices.keys).isSubset(of: Set(differences)) else { throw Self.changed }
        var result = try JSONSerialization.jsonObject(with: fresh) as? [String: Any] ?? [:]
        let draft = try JSONSerialization.jsonObject(with: local) as? [String: Any] ?? [:]
        var login = try LoginDraft.withoutLegacyWebsiteAlias(result["login"] as? [String: Any] ?? [:])
        let localLogin = draft["login"] as? [String: Any] ?? [:]
        if choices[.password] == .local {
            let passwordDraft = LoginDraft(name: server.name, username: server.username ?? "",
                password: pending.item.password ?? "", notes: server.notes ?? "",
                websites: server.uris.compactMap(\.uri).joined(separator: "\n"), totp: server.totp ?? "")
            let encrypted = try await LoginDraft.payload(raw: fresh, draft: passwordDraft, client: client)
            let updated = try JSONSerialization.jsonObject(with: encrypted) as? [String: Any] ?? [:]
            let updatedLogin = updated["login"] as? [String: Any] ?? [:]
            login["password"] = updatedLogin["password"] ?? NSNull()
            login["passwordRevisionDate"] = updatedLogin["passwordRevisionDate"] ?? NSNull()
            result["passwordHistory"] = updated["passwordHistory"] ?? NSNull()
        }
        for field in differences where choices[field] == .local {
            switch field {
            case .name: result["name"] = draft["name"] ?? NSNull()
            case .notes: result["notes"] = draft["notes"] ?? NSNull()
            case .fields, .tags: break
            case .favorite: result["favorite"] = draft["favorite"] ?? NSNull()
            case .folder: result["folderId"] = draft["folderId"] ?? NSNull()
            case .username: login["username"] = localLogin["username"] ?? NSNull()
            case .totp: login["totp"] = localLogin["totp"] ?? NSNull()
            case .card(let key), .identity(let key):
                let container = pending.item.type == .card ? "card" : "identity"
                var values = result[container] as? [String: Any] ?? [:]
                values[key] = (draft[container] as? [String: Any])?[key] ?? NSNull()
                result[container] = values
            case .sshKey:
                // Keys are an inseparable set; retain unrelated server metadata.
                var values = result["sshKey"] as? [String: Any] ?? [:]
                let localKey = draft["sshKey"] as? [String: Any] ?? [:]
                for key in ["privateKey", "publicKey", "keyFingerprint"] { values[key] = localKey[key] ?? NSNull() }
                result["sshKey"] = values
            case .websites: login["uris"] = localLogin["uris"] ?? NSNull()
            case .password: break
            }
        }
        if choices[.fields] == .local || choices[.tags] == .local {
            let localView = try await client.vault().ciphers().decrypt(cipher: source.sdkValue())
            let serverView = try await client.vault().ciphers().decrypt(cipher: target.sdkValue())
            let localRaw = draft["fields"] as? [[String: Any]] ?? []
            let serverRaw = result["fields"] as? [[String: Any]] ?? []
            guard localRaw.count == (localView.fields ?? []).count,
                  serverRaw.count == (serverView.fields ?? []).count else { throw Self.changed }
            func part(_ raw: [[String: Any]], _ fields: [FieldView], tags: Bool) -> [[String: Any]] {
                zip(raw, fields).filter { ($0.1.name == VaultTags.fieldName) == tags }.map { $0.0 }
            }
            // Preserve whole raw field objects and unknown metadata under the same
            // checked item key. Tags and ordinary fields are independent choices.
            result["fields"] = (choices[.fields] == .local ? part(localRaw, localView.fields ?? [], tags: false) : part(serverRaw, serverView.fields ?? [], tags: false))
                + (choices[.tags] == .local ? part(localRaw, localView.fields ?? [], tags: true) : part(serverRaw, serverView.fields ?? [], tags: true))
        }
        if target.type == 1 { result["login"] = login }
        result["lastKnownRevisionDate"] = target.revisionDate
        let payload = try JSONSerialization.data(withJSONObject: result)
        let checked = try VaultPendingChanges.validatePayload(payload)
        _ = try await client.vault().ciphers().decrypt(cipher: checked.sdkValue(includeHistory: true))
        return payload
    }
}
