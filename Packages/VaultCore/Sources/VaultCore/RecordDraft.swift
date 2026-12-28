import Foundation
import BitwardenSdk

public enum RecordKind: UInt8, CaseIterable, Identifiable, Sendable {
    case secureNote = 2, card = 3, identity = 4
    public var id: UInt8 { rawValue }
    public var title: String { switch self { case .secureNote: "Secure note"; case .card: "Card"; case .identity: "Identity" } }
    public var symbol: String { switch self { case .secureNote: "note.text"; case .card: "creditcard"; case .identity: "person.text.rectangle" } }
    var cipherType: CipherType { CipherType(rawValue: rawValue)! }
}

/// In-memory form values. All field encryption is performed by the official SDK.
public struct RecordDraft: Sendable {
    public struct Field: Identifiable, Sendable {
        public let id: String
        public let label: String
        public var sensitive = false
    }
    public let kind: RecordKind
    public var name = ""
    public var notes = ""
    public var properties: EntryProperties? = nil
    public var values: [String: String] = [:]
    /// A Database entry: a secure note whose custom fields follow `DatabaseConnection`.
    public var database: DatabaseConnection? = nil
    static let cardFields: [Field] = [
        Field(id: "cardholderName", label: "Cardholder"),
        Field(id: "number", label: "Card number", sensitive: true),
        Field(id: "brand", label: "Brand"),
        Field(id: "expMonth", label: "Expiration month"),
        Field(id: "expYear", label: "Expiration year"),
        Field(id: "code", label: "Security code", sensitive: true),
    ]
    static let identityFields: [Field] = [
        Field(id: "title", label: "Title"),
        Field(id: "firstName", label: "First name"),
        Field(id: "middleName", label: "Middle name"),
        Field(id: "lastName", label: "Last name"),
        Field(id: "username", label: "Username"),
        Field(id: "company", label: "Company"),
        Field(id: "email", label: "Email"),
        Field(id: "phone", label: "Phone"),
        Field(id: "address1", label: "Address"),
        Field(id: "address2", label: "Address line 2"),
        Field(id: "address3", label: "Address line 3"),
        Field(id: "city", label: "City"),
        Field(id: "state", label: "State / province"),
        Field(id: "postalCode", label: "Postal code"),
        Field(id: "country", label: "Country"),
        Field(id: "ssn", label: "Social security number", sensitive: true),
        Field(id: "passportNumber", label: "Passport number", sensitive: true),
        Field(id: "licenseNumber", label: "License number", sensitive: true),
    ]
    public var fields: [Field] { switch kind { case .secureNote: []; case .card: Self.cardFields; case .identity: Self.identityFields } }
    public init(kind: RecordKind, item: VaultItem? = nil) {
        self.kind = kind
        guard let item else { return }
        name = item.name; notes = item.notes ?? ""
        if kind == .card { values["cardholderName"] = item.card?.cardholderName }
        if kind == .card { values["number"] = item.card?.number }
        if kind == .card { values["brand"] = item.card?.brand }
        if kind == .card { values["expMonth"] = item.card?.expMonth }
        if kind == .card { values["expYear"] = item.card?.expYear }
        if kind == .card { values["code"] = item.card?.code }
        if kind == .identity { values["title"] = item.identity?.title }
        if kind == .identity { values["firstName"] = item.identity?.firstName }
        if kind == .identity { values["middleName"] = item.identity?.middleName }
        if kind == .identity { values["lastName"] = item.identity?.lastName }
        if kind == .identity { values["username"] = item.identity?.username }
        if kind == .identity { values["company"] = item.identity?.company }
        if kind == .identity { values["email"] = item.identity?.email }
        if kind == .identity { values["phone"] = item.identity?.phone }
        if kind == .identity { values["address1"] = item.identity?.address1 }
        if kind == .identity { values["address2"] = item.identity?.address2 }
        if kind == .identity { values["address3"] = item.identity?.address3 }
        if kind == .identity { values["city"] = item.identity?.city }
        if kind == .identity { values["state"] = item.identity?.state }
        if kind == .identity { values["postalCode"] = item.identity?.postalCode }
        if kind == .identity { values["country"] = item.identity?.country }
        if kind == .identity { values["ssn"] = item.identity?.ssn }
        if kind == .identity { values["passportNumber"] = item.identity?.passportNumber }
        if kind == .identity { values["licenseNumber"] = item.identity?.licenseNumber }
    }
    private func value(_ key: String) -> String? { values[key].flatMap { $0.isEmpty ? nil : $0 } }
    var card: CardView? {
        guard kind == .card else { return nil }
        return CardView(cardholderName: value("cardholderName"), expMonth: value("expMonth"), expYear: value("expYear"),
            code: value("code"), brand: value("brand"), number: value("number"))
    }
    public var identity: IdentityView? {
        guard kind == .identity else { return nil }
        return IdentityView(title: value("title"), firstName: value("firstName"), middleName: value("middleName"), lastName: value("lastName"),
            address1: value("address1"), address2: value("address2"), address3: value("address3"), city: value("city"), state: value("state"),
            postalCode: value("postalCode"), country: value("country"), company: value("company"), email: value("email"), phone: value("phone"),
            ssn: value("ssn"), username: value("username"), passportNumber: value("passportNumber"), licenseNumber: value("licenseNumber"))
    }

    static func validate(_ cipher: EncryptedCipher, kind: RecordKind, organizationID: String? = nil) throws {
        if organizationID != nil && kind != .secureNote { throw VaultError.message(OrganizationEditing.restricted) }
        guard cipher.type == kind.rawValue else { throw VaultError.message("The entry type changed.") }
        try EncryptedRecordMutation.validate(cipher, organizationID: organizationID)
    }

    static func payload(raw: Data?, draft: Self, client: Client, shared: SharedDestination? = nil) async throws -> Data {
        try await EncryptedRecordMutation.record(raw: raw, draft: draft, client: client, shared: shared)
    }

    static func verify(saved: Data, payload: Data, kind: RecordKind, client: Client) async throws -> EncryptedCipher {
        let cipher = try await EncryptedRecordMutation.verified(saved: saved, payload: payload, client: client).cipher
        try validate(cipher, kind: kind)
        return cipher
    }
}
