import Foundation

/// A tag operation has no separate database record: it changes encrypted fields on entries.
public enum VaultTagOperation: Equatable, Sendable {
    case rename(String, String), merge(String, String), remove(String), assign(String, Set<String>)

    var title: String {
        switch self {
        case .rename: "Rename tag"
        case .merge: "Merge tags"
        case .remove: "Delete tag"
        case .assign: "Assign tag"
        }
    }
    public var explanation: String {
        switch self {
        case let .rename(source, target): "Rename “\(source)” to “\(target)”."
        case let .merge(source, target): "Replace “\(source)” with “\(target)”. Entries already using both keep one copy."
        case let .remove(source): "Remove “\(source)” from these entries. All entries stay in their folders."
        case let .assign(tag, _): "Add “\(tag)” to the selected entries. Existing tags stay."
        }
    }
    func matches(_ item: VaultItem) -> Bool {
        switch self {
        case let .rename(source, _), let .merge(source, _), let .remove(source):
            item.tags.contains { VaultTags.key($0) == VaultTags.key(source) }
        case let .assign(_, ids): ids.contains(item.id)
        }
    }
    func tags(from original: [String]) throws -> [String] {
        switch self {
        case let .rename(source, target), let .merge(source, target):
            let target = try VaultTags.normalize([target])[0]
            return try VaultTags.normalize(original.map { VaultTags.key($0) == VaultTags.key(source) ? target : $0 })
        case let .remove(source): return original.filter { VaultTags.key($0) != VaultTags.key(source) }
        case let .assign(tag, _):
            let tag = try VaultTags.normalize([tag])[0]
            if original.contains(where: { VaultTags.key($0) == VaultTags.key(tag) }) { return original }
            return try VaultTags.normalize(original + [tag])
        }
    }
}

/// In-memory, immutable review; never persisted or sent to a bridge.
public struct VaultTagPreview: Identifiable, Sendable {
    public struct Entry: Identifiable, Sendable {
        public let item: VaultItem
        public let before: EntryProperties
        public let after: EntryProperties
        let revision: String?
        let pendingID: UUID?
        let editVersion: UUID?
        public let issue: String?
        public var id: String { item.id }
        var changes: Bool { issue == nil && before != after }
    }
    public let id = UUID()
    let session: UUID
    public let operation: VaultTagOperation
    let entries: [Entry]
    public var changed: [Entry] { entries.filter(\.changes) }
    public var skipped: [Entry] { entries.filter { !$0.changes } }
}

public struct VaultTagResult: Sendable {
    public let completed: Int
    public let total: Int
    public let issue: String?
    public var complete: Bool { completed == total && issue == nil }
}
