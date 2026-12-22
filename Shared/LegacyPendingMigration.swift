import Foundation
import CryptoKit
import BitwardenSdk

/// A review-only operation cannot enter the draft publisher.
struct LegacyDraft: Codable, Sendable {
    let id: UUID
    let editVersion: UUID
    let payload: Data

    /// Older editors composed a local create with EntryProperties, which
    /// copied its local revision into the server precondition. A stripped
    /// update can look identical. This shape only permits manual review.
    func legacyCipher() throws -> EncryptedCipher {
        guard id != .zero, editVersion != .zero,
              let fields = try JSONSerialization.jsonObject(with: payload) as? [String: Any],
              let date = fields["lastKnownRevisionDate"] as? String, VaultPendingChanges.validDate(date) else {
            throw PendingFailure.damaged
        }
        let cipher = try VaultPendingChanges.validatePayload(payload)
        guard cipher.revisionDate == date, UUID(uuidString: cipher.id) != .zero,
              cipher.key?.isEmpty == false, cipher.name?.isEmpty == false,
              (cipher.attachments ?? []).isEmpty, (cipher.login?.fido2Credentials?.count ?? 0) == 0,
              [cipher.login != nil, cipher.secureNote != nil, cipher.card != nil,
               cipher.identity != nil, cipher.sshKey != nil].enumerated().allSatisfy({
                   $0.element == ($0.offset + 1 == Int(cipher.type))
               }) else { throw PendingFailure.damaged }
        return cipher
    }

    func open(client: Client) async throws -> VaultItem {
        let cipher = try legacyCipher()
        let item = try await VaultReader.pendingItem(payload, client: client)
        guard !item.historyUnavailable, !item.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              cipher.type != 5 || (item.sshPublicKey?.isEmpty == false && item.sshFingerprint?.isEmpty == false)
        else { throw PendingFailure.damaged }
        return item
    }
}

private typealias Change = VaultPendingChanges.Change
private typealias Job = PendingFolderDeletion

private struct OldChange: Decodable {
    let id, editVersion: UUID
    let itemID, revision: String?
    let payload: Data
    let reviewedServer: Data?
    let state: Change.State

    /// The last single-file writer could already have quarantined an older
    /// create. Only an intact review wrapper may regain the manual review action.
    static func reviewed(_ raw: Any) -> LegacyDraft? {
        guard let pair = raw as? [Any], pair.count == 2, let header = pair.first as? [String: Any],
              header["cause"] as? String == "legacy", header["kind"] as? String == "Draft",
              let fields = pair.last as? [String: Any], fields["server"] == nil,
              let data = try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys, .withoutEscapingSlashes]),
              header["sha256"] as? String == Data(SHA256.hash(data: data)).base64EncodedString(),
              case .legacyReview(let draft) = try? JSONDecoder().decode(Self.self, from: data).operation() else { return nil }
        return draft
    }

    func operation() throws -> PendingOperation {
        let kind: Change.Kind
        switch (itemID, revision) {
        case (let id?, let revision?): kind = .update(itemID: id, revision: revision, reviewedServer: reviewedServer)
        case (nil, nil) where reviewedServer == nil:
            let draft = LegacyDraft(id: id, editVersion: editVersion, payload: payload)
            if (try? draft.legacyCipher()) != nil { return .legacyReview(draft) }
            kind = .create
        default: throw PendingFailure.damaged
        }
        let change = Change(id: id, kind: kind, payload: payload, editVersion: editVersion, state: state)
        try change.validateMetadata()
        return .draft(change)
    }
}

private struct OldJob: Decodable {
    let id: UUID
    let editVersion: UUID?
    let folderID, encryptedName: String
    let destination: FolderEntryDestination
    let state: Change.State
    let emptyPreview: Bool?
    let members: [OldMember]

    struct OldMember: Decodable {
        let id: String
        let source: Data
        let payload, confirmed: Data?
        let alreadyTrashed: Bool
        let state: Change.State
        let receipt: Job.MemberReceipt?

        func convert(for job: OldJob) throws -> Job.Member {
            let value: Job.FolderMemberState
            guard state != .conflict, state == .queued || (confirmed == nil && receipt == nil && !alreadyTrashed) else {
                throw PendingFailure.damaged
            }
            if let receipt {
                guard !alreadyTrashed, source.isEmpty, confirmed == nil, payload == nil else { throw PendingFailure.damaged }
                value = .confirmed(receipt)
            } else if alreadyTrashed {
                let cipher = try Job.cipher(source)
                guard payload == nil, confirmed == nil, cipher.id == id, cipher.folderId == job.folderID,
                      cipher.deletedDate != nil else { throw PendingFailure.damaged }
                value = job.destination == .trash ? .alreadyTrashed(source: source) : .confirmed(try .init(source))
            } else if let payload {
                value = .pendingMove(source: source, destination: payload)
            } else {
                value = .pendingTrash(source: source)
            }
            return .init(id: id, state: value)
        }
    }

    func operation() throws -> PendingOperation {
        // The original version 2 writer stored only the member list.
        if let emptyPreview, emptyPreview != members.isEmpty { throw PendingFailure.damaged }
        let converted = try members.map { try $0.convert(for: self) }
        var job = Job(id: id, folderID: folderID, encryptedName: encryptedName, destination: destination,
                      members: converted, memberCount: members.count, editVersion: editVersion ?? id)
        try job.validateMetadata()
        for (index, member) in members.enumerated() {
            if let raw = member.confirmed {
                try job.submit(index)
                guard try job.confirm(index, raw: raw) else { throw PendingFailure.damaged }
            }
        }
        // Restore the in-flight write only after compacting any earlier full replies.
        for index in members.indices where members[index].state == .uncertain { try job.submit(index) }
        if state != .queued { try job.transition(to: state) }
        return .deleteFolder(job)
    }
}

extension VaultPendingStore {
    /// Login and unlock hold the write lease and supply the verified account.
    /// Rename the complete staging directory before removing the old file.
    func migrateIfNeeded(for vault: EncryptedVault?) throws {
        if vault != nil { try removeAbandonedStages() }
        let legacy = try ["pending-changes-v1.json", "pending.json"].map { try base.appendingPathComponent($0) }
            .filter { files.fileExists(atPath: $0.path) }
        guard let source = legacy.first else { return }
        guard legacy.count == 1, let vault else { throw PendingFailure.damaged }
        let bytes = try read(source)
        guard let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any],
              let version = object["version"] as? Int, [1, 2].contains(version),
              let server = object["server"] as? String, let id = object["accountID"] as? String,
              let key = object["encryptedKey"] as? String, !key.isEmpty,
              object["email"] == nil || object["email"] is String,
              object["userKeyID"] == nil || object["userKeyID"] is String || object["userKeyID"] is NSNull,
              let drafts = object["changes"] as? [Any] else { throw PendingFailure.damaged }
        let digest = Data(SHA256.hash(data: bytes))
        let account = VaultPendingChanges.Account(version: 1, server: server, accountID: id,
            email: object["email"] as? String ?? vault.email, encryptedKey: key,
            userKeyID: object["userKeyID"] as? String, migrationDigest: digest)
        try VaultPendingChanges(account: account).validateAccount(vault: vault)
        let destination = try root
        if files.fileExists(atPath: destination.path) {
            let data = try read(destination.appendingPathComponent("account.json"))
            guard try JSONDecoder().decode(VaultPendingChanges.Account.self, from: data).migrationDigest == digest else {
                throw PendingFailure.damaged
            }
        } else {
            let stage = try base.appendingPathComponent(".pending-\(UUID())")
            try create(stage)
            defer { try? files.removeItem(at: stage) }
            let directory = stage.appendingPathComponent("ops")
            try create(directory)
            let jobs = object["folderDeletions"] ?? []
            let quarantined = object["quarantined"] ?? []
            guard jobs is [Any] || jobs is NSNull, let quarantined = quarantined as? [Any] else { throw PendingFailure.damaged }
            let records = drafts + (jobs as? [Any] ?? [])
            let ids = records.compactMap { ($0 as? [String: Any])?["id"] as? String }.compactMap(UUID.init(uuidString:))
            let reviews = quarantined.map(OldChange.reviewed)
            let counts = Dictionary(grouping: ids + reviews.compactMap { $0?.id }, by: { $0 })
            for (index, raw) in (records + quarantined).enumerated() {
                let data = try JSONSerialization.data(withJSONObject: raw, options: [.fragmentsAllowed, .sortedKeys])
                let op: PendingOperation?
                if index < drafts.count, (raw as? [String: Any])?["server"] == nil {
                    op = try? JSONDecoder().decode(OldChange.self, from: data).operation()
                } else if index >= drafts.count, index < records.count, version == 2 {
                    op = try? JSONDecoder().decode(OldJob.self, from: data).operation()
                } else if index >= records.count, let draft = reviews[index - records.count] {
                    op = .legacyReview(draft)
                } else { op = nil }
                if let op, counts[op.id]?.count == 1 {
                    let record = Record(order: index, encryptedKey: key, operation: op)
                    try write(JSONEncoder().encode(record), to: directory.appendingPathComponent(op.id.uuidString + ".json"), durable: true)
                } else {
                    try write(data, to: directory.appendingPathComponent("isolated-\(UUID()).json"), durable: true)
                }
            }
            try write(JSONEncoder().encode(account), to: stage.appendingPathComponent("account.json"), durable: true)
            try files.moveItem(at: stage, to: destination)
        }
        try files.removeItem(at: source)
    }
}
