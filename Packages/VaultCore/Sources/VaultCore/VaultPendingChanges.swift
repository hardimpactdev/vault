import Foundation
import CryptoKit
import BitwardenSdk

extension UUID {
    static let zero = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!
}

/// SDK-encrypted ciphers plus coordination metadata. Never store form values here.
public struct VaultPendingChanges: Sendable {
    public struct Change: Codable, Identifiable, Sendable {
        public enum State: String, Codable, Sendable { case queued, conflict, uncertain }
        enum Kind: Codable, Sendable {
            case create
            case update(itemID: String, revision: String, reviewedServer: Data? = nil)
        }
        public let id: UUID
        let kind: Kind
        var itemID: String? { if case .update(let id, _, _) = kind { id } else { nil } }
        var revision: String? { if case .update(_, let date, _) = kind { date } else { nil } }
        var reviewedServer: Data? { if case .update(_, _, let raw) = kind { raw } else { nil } }
        var payload: Data
        var editVersion = UUID()
        var state: State = .queued
        /// Confirmation dialogs retain only the reviewed identity, never the decrypted item.
        public struct Snapshot: Equatable, Sendable {
            let id: UUID
            let editVersion: UUID
            let state: State
            let sessionGeneration: UUID
            let reviewed: ReviewedItemRef?
        }
        func snapshot(in generation: UUID) -> Snapshot {
            .init(id: id, editVersion: editVersion, state: state, sessionGeneration: generation, reviewed: itemID.map {
                ReviewedItemRef(sessionGeneration: generation, itemID: $0, revisionDate: revision)
            })
        }

        /// Property edits use a local cipher as their base, even for an
        /// unsent create. Its local timestamp is not a server revision.
        static func preparedPayload(_ raw: Data, itemID: String?) throws -> Data {
            guard itemID == nil else { return raw }
            guard var object = try JSONSerialization.jsonObject(with: raw) as? [String: Any] else { throw PendingFailure.damaged }
            guard object.removeValue(forKey: "lastKnownRevisionDate") != nil else { return raw }
            return try JSONSerialization.data(withJSONObject: object)
        }

        func validateMetadata() throws {
            guard id != .zero, editVersion != .zero else { throw PendingFailure.damaged }
            if case .update(let id, let revision, _) = kind {
                guard UUID(uuidString: id).map({ $0 != .zero }) == true,
                      VaultPendingChanges.validDate(revision) else { throw PendingFailure.damaged }
            }
            // Unreadable ciphertext still goes through the SDK inspection path.
            guard let cipher = try? JSONDecoder().decode(EncryptedCipher.self, from: payload) else { return }
            guard VaultPendingChanges.validDate(cipher.revisionDate),
                  UUID(uuidString: cipher.id).map({ $0 != .zero }) == true,
                  let fields = try JSONSerialization.jsonObject(with: payload) as? [String: Any] else {
                throw PendingFailure.damaged
            }
            if let known = fields["lastKnownRevisionDate"], !(known is NSNull) {
                guard let date = known as? String, date == revision else { throw PendingFailure.damaged }
            }
            guard let itemID else { return }
            guard cipher.id == itemID, cipher.revisionDate == revision else { throw PendingFailure.damaged }
            // A corrupt comparison can be reviewed again. A readable comparison
            // for a different operation must never authorize this payload.
            if let reviewedServer, let server = try? JSONDecoder().decode(EncryptedCipher.self, from: reviewedServer) {
                guard server.id == itemID, server.revisionDate == revision,
                      server.type == cipher.type, server.key == cipher.key else { throw PendingFailure.damaged }
            }
        }
    }
    struct Account: Codable, Sendable {
        let version: Int
        let server: String
        let accountID: String
        let email: String
        var encryptedKey: String
        var userKeyID: String?
        var migrationDigest: Data?
    }
    static var full: VaultError { .message("Sync pending changes before saving more offline edits.") }
    var account: Account
    var changes: [Change] = []
    var folderDeletions: [PendingFolderDeletion] = []
    var reviews: [LegacyDraft] = []
    var isolated: [IsolatedPendingChange] = []
    var digests: [UUID: SHA256.Digest] = [:]
    var order: [UUID: Int] = [:]
    var staleWrappers: Set<UUID> = []
    var skipRewrap: Set<UUID> = []
    var isEmpty: Bool { changes.isEmpty && folderDeletions.isEmpty && isolated.isEmpty && reviews.isEmpty }
    var payloadSize: Int {
        changes.reduce(0) { $0 + $1.payload.count + ($1.reviewedServer?.count ?? 0) }
            + reviews.reduce(0) { $0 + $1.payload.count }
            + folderDeletions.reduce(0) { total, job in
                total + job.encryptedName.utf8.count + job.members.reduce(0) { $0 + $1.state.ciphers.reduce(0) { $0 + $1.count } }
            }
    }

    init(account: Account) { self.account = account }
    init(vault: EncryptedVault) throws {
        account = try Account(version: 1, server: vault.server, accountID: vault.response().profile.id,
                              email: vault.email, encryptedKey: vault.encryptedKey)
    }
    func validateAccount(vault: EncryptedVault) throws {
        guard try VaultAPI.canonicalServer(account.server) == VaultAPI.canonicalServer(vault.server),
              account.accountID == (try vault.response().profile.id),
              account.email.lowercased() == vault.email.lowercased() else {
            throw VaultError.message("Pending changes belong to another account. They have been kept on this device. Restore that account before syncing them.")
        }
    }
    func validate(vault: EncryptedVault) throws {
        try validateAccount(vault: vault)
        guard account.encryptedKey == vault.encryptedKey else { throw VaultPendingKeyError.changed }
    }
    static func keyID(client: Client) async throws -> String? {
        let crypto = client.crypto()
        return try await crypto.getKeyIdForSymmetricKey(key: crypto.getUserEncryptionKey())
    }

    static func validDate(_ value: String) -> Bool {
        !value.contains(where: \.isWhitespace) &&
            ((try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(value)) != nil ||
             (try? Date.ISO8601FormatStyle().parse(value)) != nil)
    }

    /// Check each record independently. Only the wrapper changes. A broken
    /// comparison requires fresh review, never the loss of the local payload.
    func rewrapped(to vault: EncryptedVault, client: Client) async throws -> VaultPendingChanges {
        try validateAccount(vault: vault)
        let review = try await inspect(client: client, vault: vault)
        var value = self
        value.skipRewrap = Set(review.isolated.filter { $0.reason != .legacy }.compactMap(\.id))
        value.staleWrappers.subtract(value.skipRewrap)
        if review.openedAny {
            value.account.encryptedKey = vault.encryptedKey
            value.account.userKeyID = try await Self.keyID(client: client)
        }
        for index in changes.indices {
            let change = changes[index]
            guard change.state == .queued, review.invalidReviews.contains(change.id),
                  review.items.contains(where: { $0.id == change.id }) else { continue }
            value.changes[index].state = .conflict
            value.changes[index].editVersion = UUID()
        }
        return value
    }

    struct Review {
        var items: [PendingVaultItem] = []
        var folders: [PendingFolderSummary] = []
        var isolated: [IsolatedPendingChange] = []
        var invalidReviews: Set<UUID> = []
        var openedAny = false
    }

    /// Recompute from the encrypted records, including after relaunch or an
    /// upgrade that adds support for a previously unreadable format.
    func inspect(client: Client, vault: EncryptedVault? = nil, generation: UUID = UUID()) async throws -> Review {
        var review = Review()
        review.isolated = isolated
        for draft in reviews {
            try Task.checkCancellation()
            var reason = PendingFailure.legacy
            do {
                _ = try await draft.open(client: client)
                review.openedAny = true
            } catch is CancellationError { throw CancellationError() }
            catch { reason = error as? PendingFailure ?? .damaged }
            review.isolated.append(issue(draft.id, reason: reason))
        }
        for change in changes {
            try Task.checkCancellation()
            do {
                try change.validateMetadata()
                let item = try await VaultReader.pendingItem(change.payload, client: client)
                review.openedAny = true
                guard change.itemID == nil || change.itemID == item.id else { throw PendingFailure.damaged }
                if let raw = change.reviewedServer {
                    do {
                        let server = try await VaultReader.pendingItem(raw, client: client)
                        if server.id != change.itemID { review.invalidReviews.insert(change.id) }
                    } catch is CancellationError { throw CancellationError() }
                    catch { review.invalidReviews.insert(change.id) }
                }
                review.items.append(.init(id: change.id, item: item, state: change.state,
                                          existingID: change.itemID, editVersion: change.editVersion,
                                          payloadDigest: SHA256.hash(data: change.payload), sessionGeneration: generation))
            } catch is CancellationError { throw CancellationError() }
            catch {
                let reason = error as? PendingFailure ?? .damaged
                if reason == .database { review.openedAny = true }
                review.isolated.append(issue(change.id, reason: reason, state: change.state, itemID: change.itemID))
            }
        }
        var objects: [String: Data]?
        for job in folderDeletions {
            try Task.checkCancellation()
            do {
                try job.validateMetadata()
                if job.members.contains(where: { $0.completed && !$0.alreadyTrashed }) {
                    guard let vault else { throw PendingFailure.damaged }
                    if objects == nil { objects = try PendingFolderDeletion.objects(vault) }
                    let folders = try vault.response().folders ?? []
                    let removed = job.state == .uncertain && !folders.contains { $0.id == job.folderID }
                    try job.validateReceipts(in: objects ?? [:], afterDeletion: removed)
                }
                let name = try await job.checkedName(client: client, openedAny: &review.openedAny)
                review.folders.append(.init(job: job, name: name))
            } catch is CancellationError { throw CancellationError() }
            catch {
                let reason = error as? PendingFailure ?? (error is DecodingError ? .damaged : .unreadable)
                review.isolated.append(issue(job.id, reason: reason, state: job.effectiveState, itemID: job.folderID, kind: .folder))
            }
        }
        // A corrupt ciphertext and a key mismatch can produce the same SDK
        // error. Require independent evidence before naming a rotated key.
        if review.isolated.contains(where: { $0.reason == .unreadable }) {
            var reason = PendingFailure.unreadable
            if review.openedAny { reason = .damaged }
            else if let userKeyID = account.userKeyID, let current = try await Self.keyID(client: client) {
                reason = current == userKeyID ? .damaged : .keyRotated
            }
            for index in review.isolated.indices where review.isolated[index].reason == .unreadable {
                review.isolated[index].reason = reason
            }
        }
        try Task.checkCancellation()
        return review
    }

    private func issue(_ id: UUID, reason: PendingFailure, state: Change.State? = nil,
                       itemID: String? = nil, kind: IsolatedPendingChange.Kind = .draft) -> IsolatedPendingChange {
        .init(filename: id.uuidString + ".json", digest: digests[id], reason: reason, kind: kind,
              id: id, editVersion: changes.first { $0.id == id }?.editVersion ?? folderDeletions.first { $0.id == id }?.editVersion,
              state: state, itemID: itemID)
    }

    static func validatePayload(_ payload: Data) throws -> EncryptedCipher {
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        let object = try JSONSerialization.jsonObject(with: payload) as? [String: Any] ?? [:]
        try EntryProperties.requireFullPayload(object)
        try EntryProperties.validate(cipher)
        guard [1, 2, 3, 4, 5].contains(cipher.type), (cipher.reprompt ?? 0) == 0,
              UUID(uuidString: cipher.id) != nil else {
            throw VaultError.message("Offline changes support personal logins, notes, cards, identities and SSH keys without master-password reprompt.")
        }
        return cipher
    }
    /// Give the queued copy a fresh local identity but retain the wrapped
    /// item key. Rebuilding from the display model loses filtered websites,
    /// unknown policies, field metadata and legacy TOTP values.
    static func copyPayload(_ raw: Data, itemID: String, folders: [VaultFolder], client: Client) async throws -> Data {
        let source = try validatePayload(raw)
        guard source.id == itemID, source.key?.isEmpty == false else {
            throw VaultError.message("This draft cannot be copied safely.")
        }
        let view = try await client.vault().ciphers().decrypt(cipher: source.sdkValue())
        let copy = try await EntryDuplicate.payload(raw: raw, name: view.name, notes: view.notes, login: nil, client: client)
        var object = try JSONSerialization.jsonObject(with: copy) as? [String: Any] ?? [:]
        if source.type == 1 {
            guard let login = object["login"] as? [String: Any], view.login != nil else {
                throw VaultError.message("Missing login.")
            }
            var content = try LoginDraft.withoutLegacyWebsiteAlias(login)
            content.removeValue(forKey: "fido2Credentials")
            object["login"] = content
        }
        // A deleted server folder would block publication of the new entry.
        if let folder = source.folderId, !folders.contains(where: { $0.id == folder }) {
            object.removeValue(forKey: "folderId")
        }
        object["id"] = UUID().uuidString
        object["revisionDate"] = Date().ISO8601Format()
        let payload = try JSONSerialization.data(withJSONObject: object)
        let result = try validatePayload(payload)
        let checked = try await client.vault().ciphers().decrypt(cipher: result.sdkValue())
        guard result.key == source.key, ExactUTF8.equal(checked.name, view.name), ExactUTF8.equal(checked.notes, view.notes),
              ExactPassword.equal(checked.login?.password, view.login?.password),
              ExactUTF8.equal(checked.login?.totp, view.login?.totp), checked.login?.uris == view.login?.uris,
              EntryProperties.fieldsEqual(checked.fields ?? [], view.fields ?? []) else { throw VaultError.message("Could not verify the new entry.") }
        return payload
    }

    /// Ciphertext equality allows recovery after the server saved but its reply was lost.
    static func confirmed(_ change: Change, in vault: EncryptedVault) throws -> String? {
        try change.validateMetadata()
        let root = try JSONSerialization.jsonObject(with: vault.sync) as? [String: Any]
        let candidates = root?["ciphers"] as? [[String: Any]] ?? []
        let expected = try validatePayload(change.payload)
        let matches = try candidates.compactMap { object -> String? in
            guard let id = object["id"] as? String, change.itemID == nil || id == change.itemID,
                  object["key"] as? String == expected.key else { return nil }
            let raw = try JSONSerialization.data(withJSONObject: object)
            guard let cipher = try? EntryProperties.verify(saved: raw, payload: change.payload),
                  (cipher.reprompt ?? 0) == 0 else { return nil }
            return id
        }
        return matches.count == 1 ? matches[0] : nil
    }
}

private extension PendingFolderDeletion {
    /// A folder job is one operation. Check every member before allowing
    /// any writes, including the saved confirmations used after a lost reply.
    func checkedName(client: Client, openedAny: inout Bool) async throws -> String {
        let name = try EncryptedFolder(id: folderID, name: encryptedName).decrypt(client: client).name
        openedAny = true
        for member in members {
            for raw in member.state.ciphers {
                try Task.checkCancellation()
                let cipher = try Self.cipher(raw)
                if cipher.deletedDate != nil {
                    _ = try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue())
                } else {
                    _ = try await VaultReader.pendingItem(raw, client: client)
                }
            }
        }
        return name
    }
}

enum VaultPendingKeyError: LocalizedError, Equatable {
    /// The account's wrapped key differs and Vault has not yet checked the queue with it.
    case changed
    var errorDescription: String? {
        "Your master password or encryption settings changed on another device. Sign in again so Vault can check your offline changes."
    }
}

public enum PendingFailure: LocalizedError, Hashable, Sendable {
    case unsupported, database, damaged, malformed, unreadable, keyRotated, legacy

    public var errorDescription: String? {
        switch self {
        case .unsupported: "Vault does not support this offline change."
        case .database: "Database entries cannot be saved offline."
        case .damaged: "The stored change is damaged."
        case .legacy: "An older draft needs review. Vault cannot tell whether it was a new entry or an edit. It will stay on this device until you decide."
        case .malformed: "Vault could not read this record’s format."
        case .unreadable: "Vault could not decrypt this change."
        case .keyRotated: "The account encryption key changed. The current key cannot open this change."
        }
    }
}

/// Bind even an undecodable record to its exact filename and on-disk bytes.
public struct IsolatedPendingChange: Hashable, Sendable {
    public enum Kind: String, Sendable { case draft = "Draft", folder = "Folder deletion", unknown = "Record" }
    let filename: String
    let digest: SHA256.Digest?
    // If the OS denied the read, still reject replacement during review.
    var unreadableFileID: UInt64?
    public var reason: PendingFailure
    public var kind: Kind = .unknown
    var id: UUID?
    public var editVersion: UUID?
    public var state: VaultPendingChanges.Change.State?
    public var itemID: String?

    public var identity: String {
        guard let digest else { return filename }
        return "\(filename) · SHA-256 " + digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }
}

public struct PendingVaultItem: Identifiable, Sendable {
    public let id: UUID
    public let item: VaultItem
    public let state: VaultPendingChanges.Change.State
    public let existingID: String?
    public let editVersion: UUID
    /// Bind recovery review to the exact ciphertext opened with the current key.
    var payloadDigest: SHA256.Digest?
    var sessionGeneration = UUID()

    public init(id: UUID, item: VaultItem, state: VaultPendingChanges.Change.State, existingID: String?,
                editVersion: UUID, payloadDigest: SHA256.Digest? = nil, sessionGeneration: UUID = UUID()) {
        self.id = id; self.item = item; self.state = state; self.existingID = existingID
        self.editVersion = editVersion; self.payloadDigest = payloadDigest; self.sessionGeneration = sessionGeneration
    }
    public var snapshot: VaultPendingChanges.Change.Snapshot {
        .init(id: id, editVersion: editVersion, state: state, sessionGeneration: sessionGeneration, reviewed: existingID.map {
            ReviewedItemRef(sessionGeneration: sessionGeneration, itemID: $0, revisionDate: item.cipherRevision)
        })
    }
    public var status: String {
        switch state {
        case .queued: "Saved on this device · waiting to sync"
        case .conflict: "Changed on the server · review needed"
        case .uncertain: "Save not confirmed · check the server version"
        }
    }
}
