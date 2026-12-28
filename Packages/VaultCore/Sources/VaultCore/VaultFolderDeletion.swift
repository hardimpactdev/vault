import Foundation
import CryptoKit

/// Only ciphertext and coordination metadata are persisted. Preview names live in memory.
public enum FolderEntryDestination: String, Codable, CaseIterable, Sendable {
    case noFolder = "No folder", trash = "Trash"
}

public struct FolderDeletionPreview: Identifiable, Sendable {
    public struct Entry: Identifiable, Sendable {
        public let id: String
        public let name: String
        let source: Data
        public let alreadyTrashed: Bool
        public let issue: String?

        public init(id: String, name: String, source: Data, alreadyTrashed: Bool, issue: String?) {
            self.id = id; self.name = name; self.source = source
            self.alreadyTrashed = alreadyTrashed; self.issue = issue
        }
    }
    public let id = UUID()
    let session: UUID
    public let folder: VaultFolder
    public let entries: [Entry]

    public init(session: UUID, folder: VaultFolder, entries: [Entry]) {
        self.session = session; self.folder = folder; self.entries = entries
    }
    public var canApply: Bool { entries.allSatisfy { $0.issue == nil } }
}

public struct PendingFolderDeletion: Codable, Identifiable, Equatable, Sendable {
    struct MemberReceipt: Codable, Equatable, Sendable {
        let current: Data
        let unfiled: Data

        init(_ raw: Data) throws {
            current = try PendingFolderDeletion.digest(raw, afterDeletion: false)
            unfiled = try PendingFolderDeletion.digest(raw, afterDeletion: true)
        }
    }

    enum FolderMemberState: Codable, Equatable, Sendable {
        case pendingMove(source: Data, destination: Data)
        case pendingTrash(source: Data)
        case submittedMove(source: Data, destination: Data)
        case submittedTrash(source: Data)
        case confirmed(MemberReceipt)
        case alreadyTrashed(source: Data)

        var submitted: Bool {
            switch self {
            case .submittedMove, .submittedTrash: true
            default: false
            }
        }

        var ciphers: [Data] {
            switch self {
            case .pendingMove(let raw, let target), .submittedMove(let raw, let target): [raw, target]
            case .pendingTrash(let raw), .submittedTrash(let raw), .alreadyTrashed(let raw): [raw]
            case .confirmed: []
            }
        }
    }

    public struct Member: Codable, Equatable, Sendable {
        public let id: String
        var state: FolderMemberState
        /// Sent to the server but not confirmed yet.
        public var submitted: Bool { state.submitted }
        public var alreadyTrashed: Bool { if case .alreadyTrashed = state { true } else { false } }
        public var completed: Bool { if case .confirmed = state { true } else { alreadyTrashed } }

        func matches(_ raw: Data, afterDeletion: Bool = false) throws -> Bool {
            if afterDeletion && !completed { return false }
            if case .confirmed(let receipt) = state {
                return try PendingFolderDeletion.digest(raw, afterDeletion: afterDeletion) ==
                    (afterDeletion ? receipt.unfiled : receipt.current)
            }
            guard let source = state.ciphers.first else { return false }
            return try PendingFolderDeletion.same(raw, source, ignoring: afterDeletion ? ["folderId", "revisionDate"] : [])
        }
    }
    public let id: UUID
    let folderID: String
    let encryptedName: String
    public let destination: FolderEntryDestination
    public private(set) var members: [Member]
    let memberCount: Int
    private(set) var state: VaultPendingChanges.Change.State = .queued
    var editVersion = UUID()
    var completed: Int { members.filter(\.completed).count }
    public var effectiveState: VaultPendingChanges.Change.State {
        members.contains { $0.state.submitted } ? .uncertain : state
    }

    mutating func submit(_ index: Int) throws {
        guard effectiveState == .queued else { throw Self.changed }
        switch members[index].state {
        case .pendingMove(let source, let payload):
            members[index].state = .submittedMove(source: source, destination: payload)
        case .pendingTrash(let source): members[index].state = .submittedTrash(source: source)
        default: throw Self.changed
        }
    }

    mutating func transition(to next: VaultPendingChanges.Change.State) throws {
        guard !members.contains(where: { $0.state.submitted }),
              next != .uncertain || completed == members.count else { throw Self.changed }
        state = next
    }

    public var status: String {
        let progress = "\(completed) of \(members.count) entries confirmed. "
        switch effectiveState {
        case .queued: return progress + "Folder deletion is waiting to sync."
        case .conflict: return progress + "Something changed. Stop this operation and preview the remaining entries again."
        case .uncertain: return progress + "A write is not confirmed. Sync to check it; it will not be sent again automatically."
        }
    }
    static var changed: VaultError { .message("The folder or its entries changed. Review a new preview. Completed changes stay.") }

    static func objects(_ vault: EncryptedVault) throws -> [String: Data] {
        let root = try JSONSerialization.jsonObject(with: vault.sync) as? [String: Any]
        var values: [String: Data] = [:]
        for object in root?["ciphers"] as? [[String: Any]] ?? [] {
            guard let id = object["id"] as? String, values[id] == nil else { throw changed }
            values[id] = try JSONSerialization.data(withJSONObject: object)
        }
        return values
    }
    static func cipher(_ raw: Data) throws -> EncryptedCipher { try JSONDecoder().decode(EncryptedCipher.self, from: raw) }

    /// Treat decoded data as untrusted. Check identity, permissions and exact
    /// ciphertext before a job can authorize its first server request.
    func validateMetadata() throws {
        guard id != .zero, editVersion != .zero, UUID(uuidString: folderID).map({ $0 != .zero }) == true,
              !encryptedName.isEmpty, members.count == memberCount,
              state != .uncertain || completed == members.count,
              members.filter({ $0.state.submitted }).count <= (state == .queued ? 1 : 0) else { throw PendingFailure.damaged }
        var seen = Set<UUID>()
        for member in members {
            guard let uuid = UUID(uuidString: member.id), uuid != .zero, seen.insert(uuid).inserted else { throw PendingFailure.damaged }
            guard let raw = member.state.ciphers.first else { continue }
            let source = try Self.cipher(raw)
            guard source.id == member.id, source.folderId == folderID, VaultPendingChanges.validDate(source.revisionDate),
                  source.permissions?.delete != false, source.edit != false, source.viewPassword != false,
                  [1, 2, 3, 4, 5].contains(source.type), source.organizationId == nil, (source.collectionIds ?? []).isEmpty,
                  source.archivedDate == nil, source.data == nil, source.key?.isEmpty == false,
                  (source.reprompt ?? 0) == 0 else { throw PendingFailure.damaged }
            if member.alreadyTrashed {
                guard destination == .trash, source.deletedDate.map(VaultPendingChanges.validDate) == true else { throw PendingFailure.damaged }
                continue
            }
            _ = try VaultPendingChanges.validatePayload(raw)
            switch member.state {
            case .pendingMove(_, let payload), .submittedMove(_, let payload):
                let target = try VaultPendingChanges.validatePayload(payload)
                let fields = try JSONSerialization.jsonObject(with: payload) as? [String: Any]
                guard destination == .noFolder, target.id == member.id, target.folderId == nil,
                      fields?["lastKnownRevisionDate"] as? String == source.revisionDate,
                      (target.favorite ?? false) == (source.favorite ?? false),
                      try Self.same(raw, payload, ignoring: ["folderId", "favorite"]) else { throw PendingFailure.damaged }
            default:
                guard destination == .trash else { throw PendingFailure.damaged }
            }
        }
    }

    /// A pair of hashes alone says nothing about the destination. Check both
    /// against the synced cipher while the folder exists. After DELETE only
    /// the digest without the folder and revision can still be reproduced.
    func validateReceipts(in objects: [String: Data], afterDeletion: Bool = false) throws {
        for member in members {
            guard case .confirmed(let receipt) = member.state else { continue }
            guard receipt.current.count == SHA256.Digest.byteCount, receipt.unfiled.count == SHA256.Digest.byteCount,
                  receipt.current != receipt.unfiled, let raw = objects[member.id] else { throw PendingFailure.damaged }
            let cipher = try Self.cipher(raw)
            guard cipher.id == member.id, VaultPendingChanges.validDate(cipher.revisionDate),
                  cipher.folderId == (afterDeletion || cipher.deletedDate == nil ? nil : folderID),
                  destination != .trash || cipher.deletedDate != nil,
                  cipher.deletedDate.map(VaultPendingChanges.validDate) ?? true,
                  try member.matches(raw, afterDeletion: true),
                  try afterDeletion || member.matches(raw) else { throw PendingFailure.damaged }
        }
    }

    /// Exact reviewed ciphertext and permission/revision metadata, allowing only
    /// absent/null/empty values and transport metadata to differ.
    static func same(_ a: Data, _ b: Data, ignoring: Set<String> = []) throws -> Bool {
        try normalized(a, ignoring: ignoring) == normalized(b, ignoring: ignoring)
    }

    private static func normalized(_ raw: Data, ignoring: Set<String>) throws -> Data {
        var object = try EntryProperties.comparableContent(raw)
        for key in ["object", "lastKnownRevisionDate", "encryptedFor", "encryptedByKeyId"] + Array(ignoring) { object.removeValue(forKey: key) }
        for (key, value) in object where value is NSNull || (value as? [Any])?.isEmpty == true { object.removeValue(forKey: key) }
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    private static func digest(_ raw: Data, afterDeletion: Bool) throws -> Data {
        let bytes = try normalized(raw, ignoring: afterDeletion ? ["folderId", "revisionDate"] : [])
        return Data(SHA256.hash(data: bytes))
    }
    mutating func confirm(_ index: Int, raw: Data) throws -> Bool {
        let member = members[index]
        guard try confirms(member, raw: raw) else { return false }
        members[index].state = .confirmed(try .init(raw))
        return true
    }

    private func confirms(_ member: Member, raw: Data) throws -> Bool {
        let cipher = try Self.cipher(raw)
        guard cipher.id == member.id, VaultPendingChanges.validDate(cipher.revisionDate) else { return false }
        switch member.state {
        case .submittedMove(_, let payload):
            return try cipher.deletedDate == nil && cipher.folderId == nil && Self.same(raw, payload, ignoring: ["revisionDate"])
        case .submittedTrash(let source):
            return try cipher.folderId == folderID && cipher.deletedDate.map(VaultPendingChanges.validDate) == true &&
                Self.same(raw, source, ignoring: ["revisionDate", "deletedDate"])
        default: return false
        }
    }
}

public struct FolderDeletionResult: Sendable {
    public let id: UUID?
    public let completed: Int
    public let total: Int
    public let deleted: Bool
    public let issue: String?
}

public struct PendingFolderSummary: Identifiable, Sendable {
    public let job: PendingFolderDeletion
    public let name: String
    public var id: UUID { job.id }
}
