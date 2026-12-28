import Foundation
import BitwardenSdk

public enum VaultError: LocalizedError, Sendable {
    case message(String)
    public var errorDescription: String? {
        switch self { case .message(let message): message }
    }
}

public struct KDFSettings: Codable, Equatable, Sendable {
    let kdf: Int
    let kdfIterations: UInt32
    let kdfMemory: UInt32?
    let kdfParallelism: UInt32?

    public init(kdf: Int, kdfIterations: UInt32, kdfMemory: UInt32?, kdfParallelism: UInt32?) {
        self.kdf = kdf; self.kdfIterations = kdfIterations; self.kdfMemory = kdfMemory
        self.kdfParallelism = kdfParallelism
    }

    func requireNoDowngrade(from previous: Self) throws {
        if previous.kdf == 1 && kdf == 0 ||
            previous.kdf == kdf && (kdfIterations < previous.kdfIterations ||
                kdf == 1 && ((kdfMemory ?? 0) < (previous.kdfMemory ?? 0) ||
                             (kdfParallelism ?? 0) < (previous.kdfParallelism ?? 0))) {
            throw VaultError.message("The server requested weaker key derivation settings. Check your account security in the web vault before signing in.")
        }
    }

    func sdkValue() throws -> Kdf {
        guard kdfIterations > 0, kdfIterations <= 10_000_000 else {
            throw VaultError.message("Unsupported key derivation settings.")
        }
        switch kdf {
        case 0:
            guard kdfIterations >= 100_000 else { throw VaultError.message("This server requested an unsafe PBKDF2 setting (minimum 100,000 iterations).") }
            return .pbkdf2(iterations: kdfIterations)
        case 1:
            guard let memory = kdfMemory, let parallelism = kdfParallelism,
                  memory >= 16, memory <= 256, parallelism > 0, parallelism <= 16,
                  kdfIterations >= 2, kdfIterations <= 20 else {
                throw VaultError.message("Vault supports Argon2id with 2–20 iterations, 16–256 MiB memory and 1–16 threads. Change higher memory settings in Bitwarden first.")
            }
            return .argon2id(iterations: kdfIterations, memory: memory, parallelism: parallelism)
        default: throw VaultError.message("Unsupported key derivation method.")
        }
    }
}

// Contains server ciphertext and account metadata only. Never add decrypted views here.
public struct EncryptedVault: Codable, Equatable, Sendable {
    public let version: Int
    public let server: String
    public let email: String
    public let kdf: KDFSettings
    public let encryptedKey: String
    public let encryptedPrivateKey: String
    let sync: Data
    public var syncedAt: Date
    // Stable across sync and offline edits. A new online sign-in starts a new epoch.
    var epoch: UUID? = nil

    public init(version: Int, server: String, email: String, kdf: KDFSettings, encryptedKey: String,
                encryptedPrivateKey: String, sync: Data, syncedAt: Date, epoch: UUID? = nil) {
        self.version = version; self.server = server; self.email = email; self.kdf = kdf
        self.encryptedKey = encryptedKey; self.encryptedPrivateKey = encryptedPrivateKey; self.sync = sync
        self.syncedAt = syncedAt; self.epoch = epoch
    }

    /// Two processes may save identical encrypted bytes at different times.
    func sameContents(as other: Self) -> Bool {
        sameAccount(as: other) && sync == other.sync
    }

    private func sameAccount(as other: Self) -> Bool {
        version == other.version && epoch == other.epoch && server == other.server && email == other.email &&
            encryptedKey == other.encryptedKey && encryptedPrivateKey == other.encryptedPrivateKey && kdf == other.kdf
    }

    /// Compare the entire wire document, including fields the SDK and SyncResponse
    /// don't expose (notably the passkey private material). Never infer equality
    /// from a decrypted summary, item ID or server revision.
    func equivalentForSync(to other: Self) -> Bool {
        if sameContents(as: other) { return true }
        guard sameAccount(as: other), let lhs = Self.canonicalSync(sync),
              let rhs = Self.canonicalSync(other.sync) else { return false }
        return lhs == rhs
    }

    private static func canonicalSync(_ bytes: Data) -> Data? {
        guard var root = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
              var profile = root["profile"] as? [String: Any], root["ciphers"] is [Any],
              let members = memberCount(bytes) else { return nil }
        // Only this display preference is outside the authorization document.
        // Keep unknown fields, array order, nulls and all encrypted values.
        let ignored = profile["avatarColor"] is String || profile["avatarColor"] is NSNull
        if ignored {
            profile.removeValue(forKey: "avatarColor")
            root["profile"] = profile
        }
        guard let sorted = try? JSONSerialization.data(withJSONObject: root, options: .sortedKeys),
              memberCount(sorted) == members - (ignored ? 1 : 0) else { return nil }
        return sorted
    }

    /// Foundation folds duplicate keys and can round JSON numbers. Count object
    /// members before and after serialization and accept only exact, small integers.
    /// Unusual encodings or ambiguous input take the normal invalidating path.
    static func memberCount(_ bytes: Data) -> Int? {
        var quoted = false, escaped = false, count = 0, digits = 0
        for byte in bytes {
            if quoted {
                if escaped { escaped = false }
                else if byte == UInt8(ascii: "\\") { escaped = true }
                else if byte == UInt8(ascii: "\"") { quoted = false }
                continue
            }
            if (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte) {
                digits += 1
                if digits > 15 { return nil }
                continue
            }
            if digits > 0 && (byte == UInt8(ascii: ".") || byte == UInt8(ascii: "E") || byte == UInt8(ascii: "e")) { return nil }
            digits = 0
            if byte == 0 { return nil }
            if byte == UInt8(ascii: "\"") { quoted = true }
            if byte == UInt8(ascii: ":") { count += 1 }
        }
        return quoted ? nil : count
    }

    func response() throws -> SyncResponse { try JSONDecoder().decode(SyncResponse.self, from: sync) }

    /// Keep unknown metadata and reject ambiguous IDs at the write boundary.
    func cipherBytes(_ id: String) throws -> Data {
        let root = try JSONSerialization.jsonObject(with: sync) as? [String: Any]
        let matches = (root?["ciphers"] as? [[String: Any]])?.filter { $0["id"] as? String == id }
        guard let matches, matches.count == 1 else { throw VaultError.message("Could not verify the entry.") }
        return try JSONSerialization.data(withJSONObject: matches[0])
    }
}

struct SyncResponse: Decodable, Sendable {
    struct Profile: Decodable, Sendable {
        let id: String
        let key: String?
        let privateKey: String?
        var organizations: [VaultOrganization]? = nil
    }
    let profile: Profile
    let ciphers: [EncryptedCipher]
    var collections: [EncryptedCollection]? = nil
    var folders: [EncryptedFolder]? = nil
}

struct EncryptedCipher: Decodable, Sendable {
    struct CustomField: Decodable, Sendable {
        let name: String?
        let value: String?
        let type: UInt8
        let linkedId: UInt32?
    }
    struct LoginData: Decodable, Sendable {
        struct URI: Decodable, Sendable {
            let uri: String?
            let match: Int?
            let uriChecksum: String?
        }
        let username: String?
        let password: String?
        let totp: String?
        let uris: [URI]?
        let fido2Credentials: PasskeySummary?
    }
    /// What the detail page shows about saved passkeys: how many and when the first was created.
    /// It reads only the plain creation dates. Decoding never fails, so an odd passkey cannot hide a login.
    struct PasskeySummary: Decodable, Sendable {
        private struct Entry: Decodable {
            enum Key: String, CodingKey { case creationDate }
            let created: Date?
            init(from decoder: Decoder) {
                let text = try? decoder.container(keyedBy: Key.self).decodeIfPresent(String.self, forKey: .creationDate)
                created = text.flatMap { (try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse($0))
                    ?? (try? Date.ISO8601FormatStyle().parse($0)) }
            }
        }
        let count: Int
        let firstCreated: Date?
        init(from decoder: Decoder) {
            var entries: [Entry] = []
            if var list = try? decoder.unkeyedContainer() {
                while !list.isAtEnd, let entry = try? list.decode(Entry.self) { entries.append(entry) }
            }
            count = entries.count
            firstCreated = entries.compactMap(\.created).min()
        }
    }
    struct CardData: Decodable, Sendable {
        let cardholderName: String?
        let expMonth: String?
        let expYear: String?
        let code: String?
        let brand: String?
        let number: String?
        func sdkValue() -> Card {
            Card(cardholderName: cardholderName, expMonth: expMonth, expYear: expYear, code: code, brand: brand, number: number)
        }
    }
    struct IdentityData: Decodable, Sendable {
        let title: String?
        let firstName: String?
        let middleName: String?
        let lastName: String?
        let address1: String?
        let address2: String?
        let address3: String?
        let city: String?
        let state: String?
        let postalCode: String?
        let country: String?
        let company: String?
        let email: String?
        let phone: String?
        let ssn: String?
        let username: String?
        let passportNumber: String?
        let licenseNumber: String?
        func sdkValue() -> Identity {
            Identity(title: title, firstName: firstName, middleName: middleName, lastName: lastName, address1: address1, address2: address2, address3: address3, city: city, state: state, postalCode: postalCode, country: country, company: company, email: email, phone: phone, ssn: ssn, username: username, passportNumber: passportNumber, licenseNumber: licenseNumber)
        }
    }
    struct SecureNoteData: Decodable, Sendable {
        let type: UInt8
        func sdkValue() throws -> SecureNote {
            guard let type = SecureNoteType(rawValue: type) else {
                throw VaultError.message("Unsupported secure-note type.")
            }
            return SecureNote(type: type)
        }
    }
    struct SSHKeyData: Decodable, Sendable {
        let privateKey: String
        let publicKey: String?
        let keyFingerprint: String?
        func sdkValue() -> SshKey {
            SshKey(privateKey: privateKey, publicKey: publicKey, fingerprint: keyFingerprint)
        }
    }
    struct AttachmentData: Decodable, Sendable {
        let id: String?
        let url: String?
        let size: String?
        let sizeName: String?
        let fileName: String?
        let key: String?
        func sdkValue() -> Attachment {
            Attachment(id: id, url: url, size: size, sizeName: sizeName, fileName: fileName, key: key)
        }
    }
    struct HistoryEntry: Decodable, Sendable {
        let password: String?
        let lastUsedDate: String?
        private enum CodingKeys: String, CodingKey { case password, lastUsedDate }
        init(from decoder: Decoder) throws {
            let fields = try? decoder.container(keyedBy: CodingKeys.self)
            password = try? fields?.decode(String.self, forKey: .password)
            lastUsedDate = try? fields?.decode(String.self, forKey: .lastUsedDate)
        }
        func sdkValue() -> PasswordHistory? {
            guard let password, let lastUsedDate else { return nil }
            let date = EncryptedCipher.date(lastUsedDate)
            guard date != .distantPast else { return nil }
            return PasswordHistory(password: password, lastUsedDate: date)
        }
    }
    var passwordHistory: [HistoryEntry]? = nil
    let id: String
    let organizationId: String?
    let collectionIds: [String]?
    var folderId: String? = nil
    let edit: Bool?
    let viewPassword: Bool?
    let organizationUseTotp: Bool?
    let permissions: Permissions?
    struct Permissions: Decodable, Sendable {
        let delete: Bool?
        let restore: Bool?
    }
    let key: String?
    let name: String?
    let notes: String?
    let type: UInt8
    let login: LoginData?
    let card: CardData?
    let identity: IdentityData?
    let secureNote: SecureNoteData?
    let sshKey: SSHKeyData?
    let attachments: [AttachmentData]?
    let fields: [CustomField]?
    let reprompt: UInt8?
    let favorite: Bool?
    let deletedDate: String?
    let archivedDate: String?
    let creationDate: String?
    let revisionDate: String
    let data: String?

    func sdkValue(passkeys: [Fido2Credential]? = nil, includeHistory: Bool = false,
                  loginURIs: [LoginData.URI]? = nil) throws -> Cipher {
        guard let cipherType = CipherType(rawValue: type) else {
            throw VaultError.message("Unsupported item type.")
        }
        let mappedLogin = login.map { value in
            Login(username: value.username, password: value.password, passwordRevisionDate: nil,
                  uris: (loginURIs ?? value.uris)?.map { LoginUri(uri: $0.uri, match: LoginMatch.sdk($0.match), uriChecksum: $0.uriChecksum) },
                  totp: value.totp, autofillOnPageLoad: nil, fido2Credentials: passkeys)
        }
        return Cipher(id: id, organizationId: organizationId, folderId: folderId, collectionIds: collectionIds ?? [],
                      key: key, name: name, notes: notes, type: cipherType, login: mappedLogin,
                      identity: identity?.sdkValue(), card: card?.sdkValue(), secureNote: try secureNote?.sdkValue(), sshKey: sshKey?.sdkValue(), bankAccount: nil,
                      driversLicense: nil, passport: nil, favorite: favorite ?? false,
                      reprompt: CipherRepromptType(rawValue: reprompt ?? 0) ?? .password,
                      organizationUseTotp: organizationUseTotp ?? false, edit: edit ?? (organizationId == nil),
                      permissions: permissions.map { CipherPermissions(delete: $0.delete ?? false, restore: $0.restore ?? false) },
                      viewPassword: viewPassword ?? (organizationId == nil),
                      localData: nil, attachments: attachments?.map { $0.sdkValue() }, fields: try fields?.map { field in
                          guard let type = FieldType(rawValue: field.type) else {
                              throw VaultError.message("Unsupported custom field type.")
                          }
                          return Field(name: field.name, value: field.value, type: type,
                                       linkedId: field.linkedId)
                      }, passwordHistory: includeHistory ? passwordHistory?.compactMap { $0.sdkValue() } : nil,
                      creationDate: Self.date(creationDate ?? revisionDate), deletedDate: deletedDate.map(Self.date),
                      revisionDate: Self.date(revisionDate), archivedDate: archivedDate.map(Self.date), data: data, partialData: nil)
    }

    private static let fractionalDate = Date.ISO8601FormatStyle(includingFractionalSeconds: true)
    private static let wholeSecondDate = Date.ISO8601FormatStyle(includingFractionalSeconds: false)

    private static func date(_ string: String) -> Date {
        (try? fractionalDate.parse(string)) ?? (try? wholeSecondDate.parse(string)) ?? .distantPast
    }
}

public struct VaultItem: Identifiable, Sendable {
    // A view can outlive a snapshot or a local edit with the same server revision.
    public let presentationID = UUID()
    public let id: String
    public let name: String
    public let username: String?
    public let password: String?
    public let notes: String?
    public let uris: [LoginUriView]
    public let requiresMasterPassword: Bool
    public var totp: String? = nil
    public var passkeyCount = 0
    public var passkeyCreated: Date? = nil
    public var fields: [FieldView] = []
    public var isLogin = false
    public var card: CardView? = nil
    public var identity: IdentityView? = nil
    public var attachments: [VaultAttachment] = []
    public var unreadableAttachmentCount = 0
    public var type: CipherType = .login

    public var organizationID: String? = nil
    public var collectionIDs: [String] = []
    public var canViewSecrets = true
    var serverAllowsEdit = true
    public var database: DatabaseConnection? = nil
    public var sshPublicKey: String? = nil
    public var sshFingerprint: String? = nil
    public var passwordHistory: [PasswordHistoryView] = []
    public var deletedAt: Date? = nil
    var serverAllowsDelete = true
    var serverAllowsRestore = true
    public var historyUnavailable = false
    public var favorite = false
    public var folderID: String?
    var rawURIMatches: [Int?] = []
    public var cipherRevision: String?
    var repromptPolicy: UInt8?
    var viewPassword: Bool?
    public var sharedEditable = false
    var supportsPasswordUpdate = true

    public init(id: String, name: String, username: String?, password: String?, notes: String?, uris: [LoginUriView],
                requiresMasterPassword: Bool, totp: String? = nil, passkeyCount: Int = 0,
                passkeyCreated: Date? = nil, fields: [FieldView] = [], isLogin: Bool = false,
                card: CardView? = nil, identity: IdentityView? = nil, attachments: [VaultAttachment] = [],
                unreadableAttachmentCount: Int = 0, type: CipherType = .login, organizationID: String? = nil,
                collectionIDs: [String] = [], canViewSecrets: Bool = true, serverAllowsEdit: Bool = true,
                database: DatabaseConnection? = nil, sshPublicKey: String? = nil, sshFingerprint: String? = nil,
                passwordHistory: [PasswordHistoryView] = [], deletedAt: Date? = nil,
                serverAllowsDelete: Bool = true, serverAllowsRestore: Bool = true,
                historyUnavailable: Bool = false, favorite: Bool = false, folderID: String? = nil,
                rawURIMatches: [Int?] = [], cipherRevision: String? = nil, repromptPolicy: UInt8? = nil,
                viewPassword: Bool? = nil, sharedEditable: Bool = false,
                supportsPasswordUpdate: Bool = true) {
        self.id = id; self.name = name; self.username = username; self.password = password; self.notes = notes
        self.uris = uris; self.requiresMasterPassword = requiresMasterPassword; self.totp = totp
        self.passkeyCount = passkeyCount; self.passkeyCreated = passkeyCreated; self.fields = fields
        self.isLogin = isLogin; self.card = card; self.identity = identity; self.attachments = attachments
        self.unreadableAttachmentCount = unreadableAttachmentCount; self.type = type
        self.organizationID = organizationID; self.collectionIDs = collectionIDs
        self.canViewSecrets = canViewSecrets; self.serverAllowsEdit = serverAllowsEdit; self.database = database
        self.sshPublicKey = sshPublicKey; self.sshFingerprint = sshFingerprint
        self.passwordHistory = passwordHistory; self.deletedAt = deletedAt
        self.serverAllowsDelete = serverAllowsDelete; self.serverAllowsRestore = serverAllowsRestore
        self.historyUnavailable = historyUnavailable; self.favorite = favorite; self.folderID = folderID
        self.rawURIMatches = rawURIMatches; self.cipherRevision = cipherRevision
        self.repromptPolicy = repromptPolicy; self.viewPassword = viewPassword; self.sharedEditable = sharedEditable
        self.supportsPasswordUpdate = supportsPasswordUpdate
    }
    public var canEditProperties: Bool { (organizationID == nil || sharedEditable) && deletedAt == nil && serverAllowsEdit && canViewSecrets }
    public var canDuplicate: Bool { deletedAt == nil && canViewSecrets && serverAllowsEdit }
    public var canTrash: Bool { deletedAt == nil && organizationID == nil && serverAllowsEdit && serverAllowsDelete }
    public var canRestore: Bool { deletedAt != nil && organizationID == nil && serverAllowsEdit && serverAllowsRestore }
    public var canManageAttachments: Bool { organizationID == nil && canViewSecrets && serverAllowsEdit }
    /// A personal Database entry, edited with the Database editor.
    public var canEditDatabase: Bool {
        organizationID == nil && deletedAt == nil && serverAllowsEdit && canViewSecrets && database != nil && type == .secureNote
    }
    public var canEditRecord: Bool {
        (organizationID == nil || sharedEditable && type == .secureNote) && deletedAt == nil && serverAllowsEdit && canViewSecrets && database == nil &&
            RecordKind(rawValue: type.rawValue) != nil
    }
    public var canEditSSH: Bool { organizationID == nil && deletedAt == nil && serverAllowsEdit && type == .sshKey && canViewSecrets }
    public var canEdit: Bool { (organizationID == nil || sharedEditable) && isLogin && canViewSecrets && serverAllowsEdit && deletedAt == nil }
    public var displayFields: [FieldView] {
        database == nil ? fields : fields.filter { !DatabaseConnection.fieldNames.contains($0.name ?? "") }
    }

    public var typeLabel: String {
        if database != nil { return "Database" }
        return switch type {
        case .login: "Login"
        case .card: "Card"
        case .identity: "Identity"
        case .secureNote: "Secure note"
        case .sshKey: "SSH key"
        default: "Other item"
        }
    }
}

public enum LoginMatch {
    /// Unknown server modes cannot be represented in the SDK. Keep their integers
    /// in the source JSON and expose only a non-matching policy to every reader.
    static func sdk(_ raw: Int?) -> UriMatchType? {
        guard let raw else { return nil }
        return UInt8(exactly: raw).flatMap(UriMatchType.init(rawValue:)) ?? .never
    }

    public static func label(_ raw: Int?) -> String? {
        switch raw {
        case nil: nil
        case 0: "Base domain"
        case 1: "Host"
        case 2: "Starts with"
        case 3: "Exact"
        case 4: "Regular expression"
        case 5: "Never"
        case let value?: "Unknown (\(value))\nNo AutoFill"
        }
    }
}

public enum DomainMatcher {
    // Default/base-domain matching respects public and private suffix boundaries.
    // The user can pick another item explicitly from the full vault in the app.
    public static func matches(_ item: VaultItem, services: [String], exactHostOnly: Bool = false) -> Bool {
        item.uris.contains { uri in
            guard uri.match != .never, let address = uri.uri,
                  let saved = URLComponents(string: address),
                  saved.scheme?.lowercased() == "https",
                  let host = saved.host?.lowercased() else { return false }
            return services.contains { service in
                let requested = URLComponents(string: service.contains("://") ? service : "https://" + service)
                guard let requestedHost = requested?.host?.lowercased(),
                      requested?.user == nil, requested?.password == nil,
                      requested?.scheme?.lowercased() == "https" else { return false }
                if exactHostOnly && requestedHost != host { return false }
                if uri.match == nil || uri.match == .domain {
                    if requestedHost == host { return true }
                    guard let savedBase = PublicSuffix.baseDomain(host),
                          let requestedBase = PublicSuffix.baseDomain(requestedHost) else { return false }
                    return savedBase == requestedBase
                }
                guard requestedHost == host else { return false }
                if uri.match == .exact { return address == service }
                if uri.match == .regularExpression || uri.match == .startsWith { return false }
                // Host match includes the port, as in Bitwarden (default 443 for https).
                if uri.match == .host { return (saved.port ?? 443) == (requested?.port ?? 443) }
                return false
            }
        }
    }
}

public struct VaultAttachment: Identifiable, Sendable {
    public let id: String
    public let name: String
    public let size: String?

    public init(id: String, name: String, size: String?) {
        self.id = id; self.name = name; self.size = size
    }
}
