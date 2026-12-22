import Foundation
import BitwardenSdk

struct CustomFieldDraft: Identifiable, Equatable, Sendable {
    let id = UUID()
    var sourceIndex: Int?
    @ExactUTF8 var name = ""
    @ExactUTF8 var value = ""
    var type: FieldType = .text
    var linkedID: UInt32?
    // Set only when loading a stored marker or creating one through setTags.
    var isTagMarker = false
    var usesReservedName: Bool { !isTagMarker && name == VaultTags.fieldName }
    var sdkValue: FieldView { FieldView(name: name, value: type == .linked ? nil : value, type: type, linkedId: linkedID) }
}

/// Optional on existing editors so untouched properties remain byte-for-byte intact.
struct EntryProperties: Equatable, Sendable {
    var fields: [CustomFieldDraft] = []
    var reservedNameIssue: String? {
        fields.contains(where: \.usesReservedName) ? "Vault reserves vault.tags.v1 for tags. Rename or delete this field." : nil
    }
    /// nil preserves even an unknown server policy.
    var reprompt: CipherRepromptType?
    var favorite = false
    var folderID: String?
    init(item: VaultItem? = nil) {
        guard let item else { return }
        favorite = item.favorite; folderID = item.folderID
        fields = item.fields.enumerated().compactMap { index, field in
            if item.database != nil, DatabaseConnection.fieldNames.contains(field.name ?? "") { return nil }
            return CustomFieldDraft(sourceIndex: index, name: field.name ?? "", value: field.value ?? "", type: field.type,
                                    linkedID: field.linkedId, isTagMarker: field.name == VaultTags.fieldName)
        }
    }

    static func fieldsEqual(_ lhs: [FieldView], _ rhs: [FieldView]) -> Bool {
        EncryptedRecordMutation.fieldsEqual(lhs, rhs)
    }

    static func requireFullPayload(_ object: [String: Any]) throws {
        try EncryptedRecordMutation.requireFullPayload(object)
    }

    static func validate(_ cipher: EncryptedCipher, organizationID: String? = nil) throws {
        try EncryptedRecordMutation.validate(cipher, organizationID: organizationID)
    }

    static func payload(raw: Data, draft: Self, client: Client, organizationID: String? = nil,
                        creating: Bool = false) async throws -> Data {
        try await EncryptedRecordMutation.properties(raw: raw, draft: draft, client: client,
                                                     organizationID: organizationID, creating: creating)
    }

    static func verify(saved: Data, payload: Data, organizationID: String? = nil,
                       allowingSupportedLegacy: Bool = false) throws -> EncryptedCipher {
        try EncryptedRecordMutation.verify(saved: saved, payload: payload, organizationID: organizationID,
                                           allowingSupportedLegacy: allowingSupportedLegacy)
    }

    static func comparableContent(_ data: Data) throws -> [String: Any] {
        try EncryptedRecordMutation.comparableContent(data)
    }
}

struct VaultFolder: Identifiable, Sendable {
    let id: String
    let name: String
    let encryptedName: String
}
struct EncryptedFolder: Decodable, Sendable {
    let id: String
    let name: String
    func decrypt(client: Client) throws -> VaultFolder {
        guard UUID(uuidString: id) != nil else { throw VaultError.message("Invalid folder.") }
        let view = try client.vault().folders().decrypt(folder: Folder(id: id, name: name, revisionDate: .distantPast))
        return VaultFolder(id: id, name: view.name, encryptedName: name)
    }
}
