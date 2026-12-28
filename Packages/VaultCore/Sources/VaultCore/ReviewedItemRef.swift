import Foundation

/// The item shown to the user, scoped to the generation that authorized it.
/// Some offers use a narrower access generation that also expires on sync.
public struct ReviewedItemRef: Codable, Equatable, Sendable {
    public let sessionGeneration: UUID
    public let itemID: String
    let revisionDate: String?

    public init(sessionGeneration: UUID, itemID: String, revisionDate: String?) {
        self.sessionGeneration = sessionGeneration
        self.itemID = itemID
        self.revisionDate = revisionDate
    }

    public init(_ item: VaultItem, in generation: UUID) {
        self.init(sessionGeneration: generation, itemID: item.id, revisionDate: item.cipherRevision)
    }

    func matches(_ item: VaultItem, in generation: UUID?) -> Bool {
        generation == sessionGeneration && itemID == item.id && ExactUTF8.equal(revisionDate, item.cipherRevision)
    }
}
