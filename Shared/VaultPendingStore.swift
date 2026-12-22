import Foundation
import CryptoKit

enum PendingOperation: Codable, Sendable {
    case draft(VaultPendingChanges.Change)
    case legacyReview(LegacyDraft)
    case deleteFolder(PendingFolderDeletion)

    var id: UUID {
        switch self {
        case .draft(let draft): draft.id
        case .legacyReview(let draft): draft.id
        case .deleteFolder(let job): job.id
        }
    }
}

/// All mutations run under VaultWriteRecovery's cross-process write lease.
struct VaultPendingStore {
    static let defaultLimit = 16 * 1_024 * 1_024
    let directory: URL?
    let limit: Int
    let read: (URL) throws -> Data
    let files = FileManager.default

    struct Record: Codable {
        let order: Int
        let encryptedKey: String
        let operation: PendingOperation
    }

    init(directory: URL?, limit: Int = Self.defaultLimit, read: @escaping (URL) throws -> Data = { try Data(contentsOf: $0) }) {
        self.directory = directory
        self.limit = limit
        self.read = read
    }

    var base: URL { get throws { try directory ?? VaultStorage.cacheURL().deletingLastPathComponent() } }
    var root: URL { get throws { try base.appendingPathComponent("pending-ops", isDirectory: true) } }
    var ops: URL { get throws { try root.appendingPathComponent("ops", isDirectory: true) } }
    func url(_ id: UUID) throws -> URL { try ops.appendingPathComponent(id.uuidString + ".json") }

    func load(migratingFor vault: EncryptedVault? = nil) throws -> VaultPendingChanges? {
        try migrateIfNeeded(for: vault)
        let names: [String]
        do { names = try files.contentsOfDirectory(atPath: ops.path).filter { $0.hasSuffix(".json") } }
        catch where VaultCacheLoadError.missing(error) { return nil }
        guard !names.isEmpty else { return nil }
        let decoder = JSONDecoder()
        let account = try decoder.decode(VaultPendingChanges.Account.self, from: read(root.appendingPathComponent("account.json")))
        guard account.version == 1, !account.encryptedKey.isEmpty, !account.accountID.isEmpty,
              !account.email.isEmpty else { throw PendingFailure.damaged }
        var queue = VaultPendingChanges(account: account)
        for name in names.sorted() {
            let path = try ops.appendingPathComponent(name)
            let regular = (try? path.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true
            let bytes = regular ? try? read(path) : nil
            let digest = bytes.map { SHA256.hash(data: $0) }
            guard let bytes, let record = try? decoder.decode(Record.self, from: bytes),
                  record.operation.id.uuidString + ".json" == name else {
                let fileID = bytes == nil ? try? files.attributesOfItem(atPath: path.path)[.systemFileNumber] as? UInt64 : nil
                queue.isolated.append(.init(filename: name, digest: digest, unreadableFileID: fileID, reason: .malformed))
                continue
            }
            let id = record.operation.id
            queue.digests[id] = digest
            if record.encryptedKey != account.encryptedKey { queue.staleWrappers.insert(id) }
            queue.order[id] = record.order
            switch record.operation {
            case .draft(let change): queue.changes.append(change)
            case .legacyReview(let draft): queue.reviews.append(draft)
            case .deleteFolder(let job): queue.folderDeletions.append(job)
            }
        }
        let order = queue.order
        queue.changes.sort { order[$0.id, default: 0] < order[$1.id, default: 0] }
        queue.folderDeletions.sort { order[$0.id, default: 0] < order[$1.id, default: 0] }
        return queue
    }

    func create(_ directory: URL) throws {
        try files.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    }

    func write(_ bytes: Data, to path: URL, durable: Bool = false) throws {
        try bytes.write(to: path, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        try files.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path.path)
        var url = path, flags = URLResourceValues()
        flags.isExcludedFromBackup = true
        try url.setResourceValues(flags)
        if durable {
            let handle = try FileHandle(forWritingTo: url)
            defer { try? handle.close() }
            try handle.synchronize()
        }
    }

    func admit(_ operation: PendingOperation, in queue: VaultPendingChanges) throws {
        guard queue.payloadSize <= limit, queue.changes.count + queue.reviews.count <= 100,
              queue.folderDeletions.count <= 20 else { throw VaultPendingChanges.full }
        if queue.order.isEmpty {
            if try !files.fileExists(atPath: root.path) { try create(root) }
            if try !files.fileExists(atPath: ops.path) { try create(ops) }
            try write(JSONEncoder().encode(queue.account), to: root.appendingPathComponent("account.json"))
        }
        try put(operation, in: queue)
    }

    func put(_ operation: PendingOperation, in queue: VaultPendingChanges) throws {
        let order = queue.order[operation.id] ?? queue.order.values.max().map { min($0, Int.max - 1) + 1 } ?? 0
        let record = Record(order: order, encryptedKey: queue.account.encryptedKey, operation: operation)
        try write(JSONEncoder().encode(record), to: url(operation.id))
    }

    /// The SDK rewraps the user key, so cipher bytes need no transformation.
    /// Commit the account last. An interrupted rewrap can safely run again.
    func rewrap(_ queue: VaultPendingChanges) throws {
        let operations = queue.changes.map(PendingOperation.draft) + queue.reviews.map(PendingOperation.legacyReview)
            + queue.folderDeletions.map(PendingOperation.deleteFolder)
        for op in operations where !queue.skipRewrap.contains(op.id) { try put(op, in: queue) }
        try write(JSONEncoder().encode(queue.account), to: root.appendingPathComponent("account.json"))
    }

    func remove(_ id: UUID) throws { try remove(filename: id.uuidString + ".json") }

    func remove(filename: String) throws {
        guard filename.hasSuffix(".json"), !filename.contains("/") else { throw PendingFailure.damaged }
        guard try unlink(ops.appendingPathComponent(filename).path) == 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
    }

    /// Only migration and cleanup hold the write lease. Ordinary readers may
    /// see another process building a stage and must leave it alone.
    func removeAbandonedStages() throws {
        let container = try base
        let prefix = ".pending-"
        let names: [String]
        do { names = try files.contentsOfDirectory(atPath: container.path) }
        catch where VaultCacheLoadError.missing(error) { return }
        for name in names where name.hasPrefix(prefix) {
            guard let id = UUID(uuidString: String(name.dropFirst(prefix.count))),
                  name == prefix + id.uuidString else { continue }
            let stage = container.appendingPathComponent(name)
            let attributes = try files.attributesOfItem(atPath: stage.path)
            guard attributes[.type] as? FileAttributeType == .typeDirectory,
                  (attributes[.ownerAccountID] as? NSNumber)?.uint32Value == geteuid() else { continue }
            try files.removeItem(at: stage)
        }
    }

    func clearIfEmpty() throws {
        try removeAbandonedStages()
        guard try load() == nil else {
            throw VaultError.message("Sync or discard pending changes before signing out. They are saved only on this device.")
        }
        guard try files.fileExists(atPath: root.path) else { return }
        // Never recursively delete an unfamiliar store or unexpected siblings.
        let account = try root.appendingPathComponent("account.json")
        if files.fileExists(atPath: account.path) { try files.removeItem(at: account) }
        if try files.fileExists(atPath: ops.path), try rmdir(ops.path) != 0 { throw PendingFailure.damaged }
        if try rmdir(root.path) != 0 { throw PendingFailure.damaged }
    }
}
