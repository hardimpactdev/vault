import Foundation
import BitwardenSdk

public struct LoginDraft: Equatable, Sendable {
    @ExactUTF8 public var name = ""
    @ExactUTF8 public var username = ""
    @ExactPassword public var password = ""
    @ExactUTF8 public var notes = ""
    @ExactUTF8 var websites = ""
    @ExactUTF8 public var totp = ""
    public var properties: EntryProperties? = nil

    public struct WebsiteRow: Identifiable, Equatable, Sendable {
        public let id = UUID()
        @ExactUTF8 public var address: String
        var originalIndex: Int?
        public var match: Int?

        public init(address: String, originalIndex: Int? = nil, match: Int? = nil) {
            self.address = address; self.originalIndex = originalIndex; self.match = match
        }

        static func editable(_ uri: LoginUriView) -> Bool {
            !(uri.uri ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }

        public static func rows(_ item: VaultItem?) -> [Self] {
            guard let item else { return [] }
            return item.uris.enumerated().compactMap { index, uri in
                guard editable(uri), let address = uri.uri else { return nil }
                // A filtered SDK view cannot index the raw policies directly.
                let match = item.rawURIMatches.count == item.uris.count
                    ? item.rawURIMatches[index] : uri.match.map { Int($0.rawValue) }
                return Self(address: address, originalIndex: index, match: match)
            }
        }
    }
    public var websiteRows: [WebsiteRow]?

    public init(name: String = "", username: String = "", password: String = "", notes: String = "",
                websites: String = "", totp: String = "", properties: EntryProperties? = nil,
                websiteRows: [WebsiteRow]? = nil) {
        self.name = name; self.username = username; self.password = password; self.notes = notes
        self.websites = websites; self.totp = totp; self.properties = properties; self.websiteRows = websiteRows
    }

    var addresses: [String] {
        let values = websiteRows?.map(\.address) ?? websites.components(separatedBy: "\n")
        return values.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
    }

    /// Keep the exact value used for encryption, including an untouched legacy secret.
    struct Prepared {
        let payload: Data
        let totp: String?
        let websites: [LoginUriView]
        let matches: [Int?]
        let fields: [FieldView]

        func verifies(_ cipher: EncryptedCipher, view: CipherView, draft: LoginDraft) -> Bool {
            let actual = view.login?.uris ?? []
            return ExactUTF8.equal(view.name, draft.name) && ExactUTF8.equal(view.notes, draft.notes) &&
                ExactUTF8.equal(view.login?.username, draft.username) && ExactPassword.equal(view.login?.password, draft.password) &&
                ExactUTF8.equal(view.login?.totp, totp) && EntryProperties.fieldsEqual(view.fields ?? [], fields) &&
                EncryptedRecordMutation.websitesEqual(actual, websites) &&
                (cipher.login?.uris ?? []).map(\.match) == matches
        }
    }

    static func payload(raw: Data?, draft: Self, client: Client, shared: SharedDestination? = nil) async throws -> Data {
        try await prepare(raw: raw, draft: draft, client: client, shared: shared).payload
    }

    static func prepare(raw: Data?, draft: Self, client: Client, shared: SharedDestination? = nil) async throws -> Prepared {
        try await EncryptedRecordMutation.prepare(raw: raw, draft: draft, client: client, shared: shared)
    }

    static func withoutLegacyWebsiteAlias(_ original: [String: Any]) throws -> [String: Any] {
        try EncryptedRecordMutation.withoutLegacyWebsiteAlias(original)
    }

    static func canUpgradeLegacy(_ raw: Data) -> Bool { EncryptedRecordMutation.canUpgradeLegacy(raw) }

    static func upgradeLegacy(raw: Data, client: Client) async throws -> Data {
        try await EncryptedRecordMutation.upgradeLegacy(raw: raw, client: client)
    }
}
