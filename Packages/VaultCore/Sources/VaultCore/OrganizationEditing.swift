import Foundation
import BitwardenSdk

public struct SharedDestination: Equatable, Sendable {
    let organizationID: String
    let collectionIDs: [String]
}

public enum OrganizationEditing {
    public static let offline = "Shared entries need an online connection. Your draft has not been queued. Reconnect before saving."
    static let restricted = "This shared entry requires permission to edit and view its contents. Sync to refresh collection access."

    /// Collection management alone never overrides explicit read-only or hidden-password flags.
    static func writable(_ collection: EncryptedCollection) -> Bool {
        collection.readOnly == false && collection.hidePasswords == false && UUID(uuidString: collection.id) != nil
    }
    private static func collections(for cipher: EncryptedCipher, response: SyncResponse) -> [EncryptedCollection]? {
        guard let org = cipher.organizationId, let ids = cipher.collectionIds,
              !ids.isEmpty, Set(ids).count == ids.count else { return nil }
        let rows = ids.compactMap { id -> EncryptedCollection? in
            let matches = (response.collections ?? []).filter { $0.id == id }
            return UUID(uuidString: id) != nil && matches.count == 1 && matches[0].organizationId == org ? matches[0] : nil
        }
        return rows.count == ids.count ? rows : nil
    }
    /// Both the item and at least one valid collection must allow disclosure.
    static func canView(_ cipher: EncryptedCipher, response: SyncResponse) -> Bool {
        cipher.viewPassword == true && collections(for: cipher, response: response)?.contains { $0.hidePasswords == false } == true
    }
    static func canWrite(_ cipher: EncryptedCipher, response: SyncResponse) -> Bool {
        cipher.edit == true && collections(for: cipher, response: response)?.contains { $0.readOnly == false } == true
    }
    static func validate(_ destination: SharedDestination, in response: SyncResponse, cipher: EncryptedCipher? = nil) throws {
        let orgs = (response.profile.organizations ?? []).filter { $0.id == destination.organizationID }
        guard orgs.count == 1, orgs[0].isConfirmed, !destination.collectionIDs.isEmpty,
              Set(destination.collectionIDs).count == destination.collectionIDs.count else { throw VaultError.message(restricted) }
        let collections = try destination.collectionIDs.map { id -> EncryptedCollection in
            let matches = (response.collections ?? []).filter { $0.id == id }
            guard UUID(uuidString: id) != nil, matches.count == 1, matches[0].organizationId == destination.organizationID else { throw VaultError.message(restricted) }
            return matches[0]
        }
        if let cipher {
            try EntryProperties.validate(cipher, organizationID: destination.organizationID)
            guard [1, 2].contains(cipher.type), (cipher.reprompt ?? 0) == 0,
                  Set(cipher.collectionIds ?? []) == Set(destination.collectionIDs),
                  collections.contains(where: { $0.readOnly == false }),
                  collections.contains(where: { $0.hidePasswords == false }) else { throw VaultError.message(restricted) }
        } else {
            guard collections.allSatisfy(writable) else { throw VaultError.message(restricted) }
        }
    }
    static func sameCipher(_ left: Data, _ right: Data) throws -> Bool {
        let a = try JSONDecoder().decode(EncryptedCipher.self, from: left)
        let b = try JSONDecoder().decode(EncryptedCipher.self, from: right)
        return try Set(a.collectionIds ?? []) == Set(b.collectionIds ?? []) &&
            PendingFolderDeletion.same(left, right, ignoring: ["collectionIds"])
    }
    static func destination(_ cipher: EncryptedCipher) -> SharedDestination? {
        cipher.organizationId.map { SharedDestination(organizationID: $0, collectionIDs: cipher.collectionIds ?? []) }
    }
    static func canEdit(_ cipher: EncryptedCipher, response: SyncResponse) -> Bool {
        guard let destination = destination(cipher) else { return false }
        return (try? validate(destination, in: response, cipher: cipher)) != nil
    }
}
