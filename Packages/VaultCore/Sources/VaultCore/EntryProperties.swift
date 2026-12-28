import Foundation
import BitwardenSdk

public struct CustomFieldDraft: Identifiable, Equatable, Sendable {
    public let id = UUID()
    var sourceIndex: Int?
    @ExactUTF8 public var name = ""
    @ExactUTF8 public var value = ""
    public var type: FieldType = .text
    var linkedID: UInt32?
    // Set only when loading a stored marker or creating one through setTags.
    public var isTagMarker = false

    public init(sourceIndex: Int? = nil, name: String = "", value: String = "", type: FieldType = .text,
                linkedID: UInt32? = nil, isTagMarker: Bool = false) {
        self.sourceIndex = sourceIndex; self.name = name; self.value = value; self.type = type
        self.linkedID = linkedID; self.isTagMarker = isTagMarker
    }
    public var usesReservedName: Bool { !isTagMarker && name == VaultTags.fieldName }
    var sdkValue: FieldView { FieldView(name: name, value: type == .linked ? nil : value, type: type, linkedId: linkedID) }
}

/// Optional on existing editors so untouched properties remain byte-for-byte intact.
public struct EntryProperties: Equatable, Sendable {
    public var fields: [CustomFieldDraft] = []
    public var reservedNameIssue: String? {
        fields.contains(where: \.usesReservedName) ? "Vault reserves vault.tags.v1 for tags. Rename or delete this field." : nil
    }
    /// nil preserves even an unknown server policy.
    var reprompt: CipherRepromptType?
    public var favorite = false
    public var folderID: String?
    public init(item: VaultItem? = nil) {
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

public struct VaultFolder: Identifiable, Sendable {
    public let id: String
    public let name: String
    let encryptedName: String

    public init(id: String, name: String, encryptedName: String) {
        self.id = id; self.name = name; self.encryptedName = encryptedName
    }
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
