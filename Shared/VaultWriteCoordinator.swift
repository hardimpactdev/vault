import Foundation
import BitwardenSdk

/// A single foreground write, or the batch of personal drafts after a sync.
/// VaultSession creates it on demand and never stores it between operations.
@MainActor
final class VaultWriteCoordinator {
    private let session: VaultSession
    private let client: Client
    private let initial: EncryptedVault
    private let generation: UUID
    private let recovery: VaultWriteRecovery
    private var progress = WriteProgress.notSubmitted

    init(session: VaultSession, client: Client, cache: EncryptedVault, recovery: VaultWriteRecovery) {
        self.session = session
        self.client = client
        initial = cache
        generation = session.sessionGeneration
        self.recovery = recovery
    }

    enum WriteProgress: Equatable {
        case notSubmitted
        case submittedUnverified
        case verifiedCachePending

        func message(fallback: String) -> String {
            switch self {
            case .notSubmitted: fallback
            case .submittedUnverified: "Vault could not verify the save. Unlock online and check the entry before retrying."
            case .verifiedCachePending: "Saved on the server, but the local cache could not be refreshed. Unlock online to check the entry."
            }
        }
    }

    struct Connection {
        let api: VaultAPI
        let token: String
    }

    func check() throws {
        guard session.unlockedSessionID == generation, !Task.isCancelled else { throw CancellationError() }
    }

    /// The publisher already has a fresh access token. Keep its lease across
    /// queue inspection and each independent commit, without recursive locking.
    func withLease<T>(using token: String? = nil, _ body: @MainActor (Connection) async throws -> T) async throws -> T {
        let lease = try recovery.acquire()
        defer { lease.release() }
        try check()
        guard !recovery.required else { throw VaultError.message("Sync and check the previous change before saving.") }
        let api = try session.authenticatedAPI(for: initial)
        defer { api.close() }
        let access: String
        if let token {
            access = token
        } else {
            access = try await session.writeToken(api: api, cache: initial, generation: generation)
        }
        try check()
        return try await body(Connection(api: api, token: access))
    }

    enum Kind { case editor, ssh, code, password, trash, pending }

    private enum Submission {
        case cipher(Data)
        case trash(source: Data, trashed: Bool)
    }

    /// The only remote commit boundary. All ID checks use the complete encrypted
    /// snapshot, including entries that the current reader scope cannot show.
    private func submit(_ action: Submission, id: String?, base: EncryptedVault, connection: Connection,
                        kind: Kind, afterPersist: () throws -> Void = {}) async throws -> String {
        try check()
        if progress == .notSubmitted { try mark(kind) }
        let savedID: String
        let updated: EncryptedVault
        let result: VaultReader.Result
        switch action {
        case .cipher(let payload):
            let response: Data
            if let id {
                response = try await connection.api.updateCipher(id: id, payload: payload, token: connection.token)
            } else {
                response = try await connection.api.createCipher(payload: payload, token: connection.token)
            }
            try check()
            let verified = try await EncryptedRecordMutation.verified(saved: response, payload: payload, client: client)
            savedID = verified.cipher.id
            try check()
            updated = try Self.merge(response, id: savedID, updating: id, into: base)
            result = try await session.decrypt(client, vault: updated)
        case .trash(let source, let trashed):
            guard let id else { throw CancellationError() }
            savedID = id
            try await connection.api.setTrashed(id: id, trashed: trashed, token: connection.token)
            try check()
            (updated, result) = try await sync(connection)
            let raw = try updated.cipherBytes(id)
            let confirmed = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
            guard confirmed.organizationId == nil, (confirmed.deletedDate != nil) == trashed,
                  try PendingFolderDeletion.same(source, raw, ignoring: ["revisionDate", "deletedDate"]),
                  (trashed ? result.trash : result.items).contains(where: { $0.id == id }) else {
                throw VaultError.message("The server did not confirm the requested Trash state.")
            }
        }
        try check()
        if kind != .trash && kind != .password {
            guard result.items.contains(where: { $0.id == savedID }) else {
                throw VaultError.message("The saved entry could not be opened.")
            }
        }
        progress = .verifiedCachePending
        try session.persistWrite(updated, replacing: kind == .password || kind == .trash ? initial : base)
        try afterPersist()
        try session.finishWrite(updated, result: result, kind: kind)
        progress = .notSubmitted
        return savedID
    }

    static func merge(_ response: Data, id: String, updating: String?, into base: EncryptedVault) throws -> EncryptedVault {
        guard var root = try JSONSerialization.jsonObject(with: base.sync) as? [String: Any],
              var records = root["ciphers"] as? [[String: Any]],
              let object = try JSONSerialization.jsonObject(with: response) as? [String: Any],
              object["id"] as? String == id else { throw VaultError.message("Unexpected saved entry.") }
        try VaultSession.validateSavedID(id, updating: updating, existing: records.compactMap { $0["id"] as? String })
        if updating != nil {
            let indexes = records.indices.filter { records[$0]["id"] as? String == id }
            guard indexes.count == 1, let index = indexes.first else { throw VaultError.message("Could not verify the entry.") }
            records[index] = object
        } else {
            records.append(object)
        }
        root["ciphers"] = records
        return EncryptedVault(version: base.version, server: base.server, email: base.email, kdf: base.kdf,
            encryptedKey: base.encryptedKey, encryptedPrivateKey: base.encryptedPrivateKey,
            sync: try JSONSerialization.data(withJSONObject: root), syncedAt: base.syncedAt, epoch: base.epoch)
    }

    private func mark(_ kind: Kind) throws {
        try session.beginServerWrite()
        progress = .submittedUnverified
        session.markReview(kind)
    }

    private func sync(_ connection: Connection) async throws -> (EncryptedVault, VaultReader.Result) {
        let raw = try await connection.api.sync(token: connection.token)
        let response = try await VaultSession.decodeSync(raw)
        try check()
        try await session.validateProfile(response.profile, for: initial)
        let vault = EncryptedVault(version: initial.version, server: initial.server, email: initial.email,
            kdf: initial.kdf, encryptedKey: initial.encryptedKey, encryptedPrivateKey: initial.encryptedPrivateKey,
            sync: raw, syncedAt: .now, epoch: initial.epoch)
        let read = try await session.decrypt(client, vault: vault, response: response)
        try check()
        return (vault, read)
    }

    private func source(_ id: String, connection: Connection) async throws -> Data {
        let raw = try await connection.api.cipher(id: id, token: connection.token)
        try check()
        return raw
    }

    typealias Prepare = @MainActor (Data?, Client) async throws -> Data

    func edit(id: String?, revision: String?, folder: String? = nil, offline: Bool = true,
              kind: Kind = .editor, authorize: @MainActor () throws -> Void, prepare: Prepare) async -> String? {
        await run(kind) {
            @MainActor func enqueue() async throws -> String {
                try self.check()
                try authorize()
                return try await self.session.enqueueOffline(itemID: id, revision: revision) { raw in
                    try await prepare(raw, self.client)
                }.uuidString
            }
            try authorize()
            try session.checkPendingEdit(id)
            if offline && session.syncIssue == .offline { return try await enqueue() }
            do {
                return try await withLease { connection in
                    try session.checkPendingEdit(id)
                    let base = try session.writeBase(initial, editing: id)
                    var raw: Data?
                    if let id {
                        let bytes = try await source(id, connection: connection)
                        let current = try JSONDecoder().decode(EncryptedCipher.self, from: bytes)
                        let cached = try JSONDecoder().decode(EncryptedCipher.self, from: base.cipherBytes(id))
                        guard current.id == id, (current.reprompt ?? 0) == (cached.reprompt ?? 0),
                              current.revisionDate == revision, cached.revisionDate == revision else {
                            if kind == .code { throw VaultError.message("This login changed. Cancel setup, sync, then choose the account again.") }
                            throw session.editingConflict()
                        }
                        raw = bytes
                    }
                    if let folder {
                        try await session.verifyFolder(folder, api: connection.api, token: connection.token, client: client)
                    }
                    try check()
                    let payload = try await prepare(raw, client)
                    try check()
                    try authorize()
                    try session.requireWriteBase(base)
                    return try await submit(.cipher(payload), id: id, base: base, connection: connection, kind: kind)
                }
            } catch {
                // withLease has released the cross-process lock. Never enqueue
                // after submission, including a lost reply or a failed cache write.
                guard offline, progress == .notSubmitted, VaultSyncIssue.classify(error) == .offline else { throw error }
                return try await enqueue()
            }
        }
    }

    func password(_ request: PasswordSaveRequest, choice: PasswordSaveChoice, explicitSelection: Bool) async -> Bool {
        let id = choice.reviewed?.itemID
        let changed = VaultError.message("This login changed. Cancel, then open the save request again.")
        @MainActor func checkReview() throws {
            guard choice.accessRevision == session.accessRevision, session.canReleaseCredentials() else { throw changed }
            if let ref = choice.reviewed {
                guard ref.revisionDate?.isEmpty == false,
                      let item = session.items.first(where: { ref.matches($0, in: session.accessRevision) }),
                      PasswordSave.eligible(item), explicitSelection || request.matches(item) else { throw changed }
            }
        }
        return await run(.password) {
            try checkReview()
            _ = try request.website
            return try await withLease { connection in
                let (fresh, current) = try await sync(connection)
                try checkReview()
                var existing: Data?
                if let id {
                    guard let revision = choice.reviewed?.revisionDate,
                          try initial.response().ciphers.first(where: { $0.id == id })?.revisionDate == revision,
                          let item = current.items.first(where: { $0.id == id }), item.cipherRevision == revision,
                          PasswordSave.eligible(item), explicitSelection || request.matches(item) else { throw changed }
                    existing = try fresh.cipherBytes(id)
                    if !explicitSelection && ExactPassword.equal(item.password, request.password) {
                        try session.adoptPasswordRefresh(fresh, current, replacing: initial)
                        return id
                    }
                } else if current.items.contains(where: { request.matches($0) }) {
                    try session.adoptPasswordRefresh(fresh, current, replacing: initial)
                    return nil // Refresh the sheet into update choices.
                }
                let payload = try await PasswordSave.payload(raw: existing, request: request, client: client,
                                                             explicitSelection: explicitSelection)
                try check()
                try checkReview()
                return try await submit(.cipher(payload), id: id, base: fresh, connection: connection, kind: .password)
            }
        } != nil
    }

    func trash(_ item: VaultItem, trashed: Bool) async -> Bool {
        await run(.trash) {
            try await withLease { connection in
                let id = item.id
                try session.requireWriteBase(initial)
                let raw = try await source(id, connection: connection)
                guard !trashed || session.canReveal(item) else { throw CancellationError() }
                // A failed Trash preflight invalidates the displayed secrets,
                // even if the request has not reached the mutation endpoint.
                try session.requireWriteBase(initial)
                try mark(.trash)
                let current = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
                guard current.id == id, current.organizationId == nil, current.edit != false,
                      (trashed ? current.permissions?.delete : current.permissions?.restore) != false,
                      current.archivedDate == nil, (current.deletedDate == nil) == trashed,
                      try PendingFolderDeletion.same(initial.cipherBytes(id), raw) else {
                    throw VaultError.message("This item changed or is read-only. Sync and try again.")
                }
                return try await submit(.trash(source: raw, trashed: trashed), id: id, base: initial,
                                        connection: connection, kind: .trash)
            }
        } != nil
    }

    /// Pending queue policy stays with the publisher. Validate the server
    /// source and folder before it durably changes this one draft to uncertain.
    enum Publication { case saved, conflict, editing }

    func publish(_ change: VaultPendingChanges.Change, base: EncryptedVault, connection: Connection,
                 markUncertain: () throws -> Bool, remove: () throws -> Void) async throws -> Publication {
        let cipher = try VaultPendingChanges.validatePayload(change.payload)
        if let id = change.itemID {
            let raw: Data
            do { raw = try await source(id, connection: connection) }
            catch let failure as VaultHTTPError where failure.status == 404 { return .conflict }
            let fresh = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
            guard fresh.id == id, fresh.revisionDate == change.revision, fresh.key == cipher.key,
                  fresh.type == cipher.type, (fresh.reprompt ?? 0) == 0,
                  change.reviewedServer.map({ (try? VaultConflict.requireSameServer(raw, $0)) != nil }) ?? true,
                  (try? VaultPendingChanges.validatePayload(raw)) != nil else { return .conflict }
        }
        if let folder = cipher.folderId {
            do { try await session.verifyFolder(folder, api: connection.api, token: connection.token, client: client) }
            catch let failure as VaultHTTPError where [403, 404].contains(failure.status) { return .conflict }
            catch is VaultError { return .conflict }
        }
        try check()
        try session.requireWriteBase(base)
        try change.validateMetadata()
        guard try markUncertain() else { return .editing }
        _ = try await submit(.cipher(change.payload), id: change.itemID, base: base, connection: connection,
                             kind: .pending, afterPersist: remove)
        return .saved
    }

    var needsRecovery: Bool { progress != .notSubmitted }

    private func run(_ kind: Kind, body: @MainActor () async throws -> String?) async -> String? {
        session.busy = true
        session.error = nil
        defer { session.busy = false }
        do {
            let id = try await body()
            if id != nil && session.syncIssue != .offline && (kind == .code || kind == .trash || kind == .editor) {
                await session.updateCodeSuggestions()
            }
            return id
        } catch {
            guard generation == session.sessionGeneration else { return nil }
            if needsRecovery {
                session.lock()
                switch kind {
                case .password: session.error = "Save could not be confirmed. The password may already be saved. Unlock online to refresh and check this login before trying again."
                case .trash: session.error = "The change could not be confirmed. Unlock online to sync and check Trash before trying again."
                default: session.error = progress.message(fallback: session.safeMessage(error))
                }
            } else if !(error is CancellationError) {
                session.error = session.safeMessage(error)
            }
            return nil
        }
    }
}
