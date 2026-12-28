import Foundation
import BitwardenSdk

public struct VaultOrganization: Decodable, Identifiable, Sendable {
    public let id: String
    public let name: String
    let key: String?
    let status: Int?
    let enabled: Bool?

    var isConfirmed: Bool { status == 2 && enabled == true && !(key ?? "").isEmpty && UUID(uuidString: id) != nil }
}

struct EncryptedCollection: Decodable, Sendable {
    let id: String
    let organizationId: String
    let name: String
    let hidePasswords: Bool?
    let readOnly: Bool?
    let manage: Bool?
    let type: UInt8?

    func sdkValue() throws -> BitwardenSdk.Collection {
        guard UUID(uuidString: id) != nil, UUID(uuidString: organizationId) != nil,
              let kind = CollectionType(rawValue: type ?? 0) else {
            throw VaultError.message("Unsupported collection.")
        }
        return BitwardenSdk.Collection(id: id, organizationId: organizationId, name: name,
            externalId: nil, hidePasswords: hidePasswords ?? true, readOnly: readOnly ?? true,
            manage: manage ?? false, defaultUserCollectionEmail: nil, type: kind)
    }
}

public struct VaultCollection: Identifiable, Sendable {
    public let id: String
    public let organizationID: String
    public let name: String
    let readOnly: Bool
    let hidePasswords: Bool
    let manage: Bool
}

public enum VaultScope: Hashable, Sendable {
    case all, personal, favorites, folder(String), organization(String), collection(String, String)

    public func includes(_ item: VaultItem) -> Bool {
        switch self {
        case .all: true
        case .favorites: item.favorite
        case .folder(let id): item.folderID == id
        case .personal: item.organizationID == nil
        case .organization(let id): item.organizationID == id
        case .collection(let org, let id): item.organizationID == org && item.collectionIDs.contains(id)
        }
    }

    public func title(organizations: [VaultOrganization], collections: [VaultCollection], folders: [VaultFolder] = []) -> String {
        switch self {
        case .all: "All vaults"
        case .favorites: "Favorites"
        case .folder(let id): folders.first { $0.id == id }?.name ?? "Folder"
        case .personal: "Personal"
        case .organization(let id): organizations.first { $0.id == id }?.name ?? "Organization"
        case .collection(let org, let id): collections.first { $0.id == id && $0.organizationID == org }?.name ?? "Collection"
        }
    }

    public func isAvailable(organizations: [VaultOrganization], collections: [VaultCollection], folders: [VaultFolder] = []) -> Bool {
        switch self {
        case .all, .personal, .favorites: true
        case .folder(let id): folders.contains { $0.id == id }
        case .organization(let id): organizations.contains { $0.id == id }
        case .collection(let org, let id): collections.contains { $0.id == id && $0.organizationID == org }
        }
    }
}
