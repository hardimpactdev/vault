import Foundation
import BitwardenSdk

public struct PasskeyRegistrationRequest: Sendable {
    public let rpID: String
    public let userName: String
    public let userHandle: Data
    public let clientDataHash: Data
    public let algorithms: [Int64]
    public let excludedIDs: [Data]
    public var verification: PasskeyVerification = .preferred
    public var freshlyVerified = false

    public init(rpID: String, userName: String, userHandle: Data, clientDataHash: Data, algorithms: [Int64],
                excludedIDs: [Data], verification: PasskeyVerification = .preferred,
                freshlyVerified: Bool = false) {
        self.rpID = rpID; self.userName = userName; self.userHandle = userHandle
        self.clientDataHash = clientDataHash; self.algorithms = algorithms; self.excludedIDs = excludedIDs
        self.verification = verification; self.freshlyVerified = freshlyVerified
    }

    public func validate(requireHash: Bool = true) throws {
        try PasskeyRequest(rpID: rpID, clientDataHash: clientDataHash, allowedIDs: []).validate(requireHash: requireHash)
        guard (1...64).contains(userHandle.count), algorithms.contains(-7) else {
            throw VaultError.message("This website requests an unsupported passkey type.")
        }
    }
}

public struct PreparedPasskey: Sendable {
    let result: MakeCredentialResult
    let payload: Data
    public var webResponse: String? = nil
}

public struct PasskeySaveChoice: Equatable, Codable, Sendable {
    let reviewed: ReviewedItemRef
    var reviewToken: UUID?
    var itemID: String { reviewed.itemID }
    var revision: String? { reviewed.revisionDate }
}

public struct PasskeySaveTarget: Sendable {
    let raw: Data
}

public enum PasskeyRegistration {
    static func prepare(client: Client, request: PasskeyRegistrationRequest, existing: [VaultPasskey], target: PasskeySaveTarget? = nil,
                        authorized: @escaping @Sendable () async -> Bool) async throws -> PreparedPasskey {
        try request.validate()
        guard request.verification != .required || request.freshlyVerified else {
            throw VaultError.message("Verify your identity to use this passkey.")
        }
        guard await authorized() else { throw VaultError.message("Vault locked.") }
        let destination = try await preparedTarget(target, client: client)
        let view = try await creationView(client: client, request: request, existing: existing, target: destination)
        let callbacks = RegistrationCallbacks(view: view, existing: existing, freshlyVerified: request.freshlyVerified, authorized: authorized)
        let result = try await client.platform().fido2().authenticator(userInterface: callbacks, credentialStore: callbacks)
            .makeCredential(request: MakeCredentialRequest(clientDataHash: request.clientDataHash,
                rp: PublicKeyCredentialRpEntity(id: request.rpID, name: request.rpID),
                user: PublicKeyCredentialUserEntity(id: request.userHandle, displayName: request.userName, name: request.userName),
                pubKeyCredParams: [PublicKeyCredentialParameters(ty: "public-key", alg: -7)],
                excludeList: request.excludedIDs.map { PublicKeyCredentialDescriptor(ty: "public-key", id: $0, transports: nil) },
                options: Options(rk: true, uv: request.verification.sdk), extensions: nil))
        guard await authorized(), let encrypted = await callbacks.staged() else {
            throw VaultError.message("Passkey creation was interrupted.")
        }
        let payload = try await payload(encrypted, target: destination, client: client)
        try await verify(raw: payload, client: client, request: request, credentialID: result.credentialId, preservesLogin: target != nil)
        return PreparedPasskey(result: result, payload: payload)
    }

    /// Both native and browser registration must upgrade a supported legacy login
    /// before creating the credential, so the preservation check sees one entry key.
    static func preparedTarget(_ target: PasskeySaveTarget?, client: Client) async throws -> PasskeySaveTarget? {
        guard let target else { return nil }
        let source = try validateTarget(target.raw)
        guard source.key == nil else { return target }
        return PasskeySaveTarget(raw: try await LoginDraft.upgradeLegacy(raw: target.raw, client: client))
    }

    static func validateTarget(_ raw: Data) throws -> EncryptedCipher {
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
        if cipher.key == nil {
            guard LoginDraft.canUpgradeLegacy(raw) else {
                throw VaultError.message("This older login has data Vault cannot safely upgrade for a passkey.")
            }
        } else {
            try EntryProperties.validate(cipher)
        }
        let root = try JSONSerialization.jsonObject(with: raw) as? [String: Any] ?? [:]
        try EntryProperties.requireFullPayload(root)
        guard cipher.type == 1, (cipher.reprompt ?? 0) == 0, cipher.login != nil else {
            throw VaultError.message("Choose an editable personal login without a master-password reprompt.")
        }
        let login = root["login"] as? [String: Any]
        let credentials = login?["fido2Credentials"]
        guard credentials == nil || credentials is NSNull || credentials is [[String: Any]] else {
            throw VaultError.message("This entry has an unsupported passkey format.")
        }
        return cipher
    }

    /// The site excluded a passkey that Vault already holds. Conn answers `InvalidStateError`.
    public static let excludedMessage = "This website already knows a passkey in Vault and does not allow this registration. Manage passkeys in the website's account settings first."

    static func creationView(client: Client, request: PasskeyRegistrationRequest, existing: [VaultPasskey],
                             target: PasskeySaveTarget?) async throws -> CipherView {
        let source = try target.map { try validateTarget($0.raw) }
        // Exclusions apply across every entry, including the destination.
        guard !existing.contains(where: { $0.info.rpId == request.rpID && request.excludedIDs.contains($0.info.credentialId) }) else {
            throw VaultError.message(Self.excludedMessage)
        }
        guard let source else { return newCipher(request) }
        // The SDK installs the new credential in this selected cipher. The raw
        // encrypted source remains authoritative for all unrelated fields.
        return try await client.vault().ciphers().decrypt(cipher: source.sdkValue())
    }

    static func payload(_ context: EncryptionContext, target: PasskeySaveTarget?, client: Client) async throws -> Data {
        let generated = try payload(context)
        guard let target else { return generated }
        let source = try validateTarget(target.raw)
        let before = try await client.vault().ciphers().decrypt(cipher: source.sdkValue())
        let after = try await client.vault().ciphers().decrypt(cipher: context.cipher)
        guard context.cipher.id == source.id, before.key == after.key, before.key != nil else {
            throw VaultError.message("The SDK changed this entry's encryption key. No update was saved.")
        }
        var object = try JSONSerialization.jsonObject(with: target.raw) as! [String: Any]
        var login = object["login"] as! [String: Any]
        let encrypted = try JSONSerialization.jsonObject(with: generated) as! [String: Any]
        guard let added = (encrypted["login"] as? [String: Any])?["fido2Credentials"] as? [[String: Any]], added.count == 1 else {
            throw VaultError.message("The new passkey could not be verified.")
        }
        // The SDK creates one key. Retain every old credential byte-for-byte,
        // including unknown fields, under the unchanged cipher encryption key.
        login["fido2Credentials"] = (login["fido2Credentials"] as? [[String: Any]] ?? []) + added
        object["login"] = login
        object["lastKnownRevisionDate"] = source.revisionDate
        object["encryptedFor"] = context.encryptedFor; object["encryptedByKeyId"] = context.encryptedByKeyId
        return try JSONSerialization.data(withJSONObject: object)
    }

    static func newCipher(_ request: PasskeyRegistrationRequest) -> CipherView {
        let now = Date()
        return CipherView(id: UUID().uuidString, organizationId: nil, folderId: nil, collectionIds: [],
            key: nil, name: request.rpID, notes: nil, type: .login,
            login: LoginView(username: request.userName, password: nil, passwordRevisionDate: nil,
                uris: [LoginUriView(uri: "https://" + request.rpID, match: .host, uriChecksum: nil)],
                totp: nil, autofillOnPageLoad: nil, fido2Credentials: nil),
            identity: nil, card: nil, secureNote: nil, sshKey: nil, bankAccount: nil, driversLicense: nil,
            passport: nil, favorite: false, reprompt: .none, organizationUseTotp: false, edit: true,
            permissions: nil, viewPassword: true, localData: nil, attachments: nil,
            attachmentDecryptionFailures: nil, fields: nil, passwordHistory: nil, creationDate: now,
            deletedDate: nil, revisionDate: now, archivedDate: nil, partial: false)
    }

    static func verify(raw: Data, client: Client, request: PasskeyRegistrationRequest, credentialID: Data, expectedPayload: Data? = nil, preservesLogin: Bool = false) async throws {
        let original = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
        let root = try JSONSerialization.jsonObject(with: raw) as? [String: Any]
        guard original.organizationId == nil, original.type == 1, (original.reprompt ?? 0) == 0,
              original.deletedDate == nil, let login = root?["login"] as? [String: Any],
              let entries = login["fido2Credentials"] as? [[String: Any]], !entries.isEmpty else {
            throw VaultError.message("The saved passkey could not be verified.")
        }
        if let expectedPayload {
            let expected = try JSONDecoder().decode(EncryptedCipher.self, from: expectedPayload)
            let expectedRoot = try JSONSerialization.jsonObject(with: expectedPayload) as? [String: Any]
            let expectedLogin = expectedRoot?["login"] as? [String: Any]
            guard let expectedEntries = expectedLogin?["fido2Credentials"] as? [[String: Any]],
                  expected.key == original.key, NSArray(array: entries).isEqual(to: expectedEntries) else {
                throw VaultError.message("The saved passkeys changed unexpectedly.")
            }
        }
        var found = false
        for entry in entries {
            let encrypted = try JSONDecoder().decode(EncryptedPasskey.self, from: JSONSerialization.data(withJSONObject: entry))
            let decrypted = try await client.vault().ciphers().decrypt(cipher: original.sdkValue(passkeys: [try encrypted.sdkValue()]))
            let metadata = try client.platform().fido2().getFido2AutofillCredentials(cipherView: decrypted)
            guard let info = metadata.first, metadata.count == 1 else {
                throw VaultError.message("The saved passkey could not be verified.")
            }
            guard info.credentialId == credentialID else { continue }
            guard !found, info.rpId == request.rpID, info.userHandle == request.userHandle, !info.hasCounter,
                  decrypted.login?.fido2Credentials?.first?.discoverable == "true",
                  (preservesLogin || decrypted.login?.username == request.userName),
                  decrypted.login?.fido2Credentials?.first?.userName == request.userName else {
                throw VaultError.message("The saved passkey could not be verified.")
            }
            found = true
        }
        guard found else { throw VaultError.message("The saved passkey could not be verified.") }
    }

    static func payload(_ context: EncryptionContext) throws -> Data {
        let c = context.cipher
        guard c.data == nil, c.organizationId == nil, c.type == .login, let login = c.login,
              let credentials = login.fido2Credentials, credentials.count == 1, let id = c.id else {
            throw VaultError.message("Unsupported passkey encryption format.")
        }
        let passkeys: [[String: Any]] = credentials.map {
            ["credentialId": $0.credentialId, "keyType": $0.keyType, "keyAlgorithm": $0.keyAlgorithm,
             "keyCurve": $0.keyCurve, "keyValue": $0.keyValue, "rpId": $0.rpId,
             "userHandle": $0.userHandle ?? NSNull() as Any, "userName": $0.userName ?? NSNull() as Any,
             "counter": $0.counter, "rpName": $0.rpName ?? NSNull() as Any,
             "userDisplayName": $0.userDisplayName ?? NSNull() as Any, "discoverable": $0.discoverable,
             "creationDate": $0.creationDate.ISO8601Format()]
        }
        var object: [String: Any] = ["id": id, "type": 1, "name": c.name as Any,
            "key": c.key as Any, "favorite": false, "reprompt": 0, "revisionDate": c.revisionDate.ISO8601Format(),
            "login": ["username": login.username ?? NSNull() as Any, "password": NSNull(),
                "fido2Credentials": passkeys, "uris": login.uris?.map {
                    ["uri": $0.uri ?? NSNull() as Any, "match": $0.match?.rawValue ?? NSNull() as Any,
                     "uriChecksum": $0.uriChecksum ?? NSNull() as Any]
                } ?? []]]
        object["encryptedFor"] = context.encryptedFor
        object["encryptedByKeyId"] = context.encryptedByKeyId
        return try JSONSerialization.data(withJSONObject: object)
    }
}

// Stage the SDK's encrypted result in memory. The caller must commit it to the
// server and verify the response before returning an Apple registration response.
actor RegistrationCallbacks: Fido2UserInterface, Fido2CredentialStore {
    let view: CipherView
    let existing: [VaultPasskey]
    let authorized: @Sendable () async -> Bool
    let freshlyVerified: Bool
    private var pending: EncryptionContext?
    init(view: CipherView, existing: [VaultPasskey], freshlyVerified: Bool = false, authorized: @escaping @Sendable () async -> Bool) {
        self.view = view; self.existing = existing; self.freshlyVerified = freshlyVerified; self.authorized = authorized
    }
    func staged() -> EncryptionContext? { pending }
    func findCredentials(ids: [Data]?, ripId: String, userHandle: Data?) async throws -> [CipherView] {
        guard await authorized() else { throw VaultError.message("Vault locked.") }
        return existing.filter { $0.info.rpId == ripId &&
            (ids == nil || ids!.isEmpty || ids!.contains($0.info.credentialId)) &&
            (userHandle == nil || userHandle == $0.info.userHandle) }.map(\.cipher)
    }
    func allCredentials() async throws -> [CipherListView] { [] }
    func saveCredential(cred: EncryptionContext) async throws {
        guard pending == nil, await authorized() else { throw VaultError.message("Passkey creation was interrupted.") }
        pending = cred
    }
    func checkUser(options: CheckUserOptions, hint: UiHint) async throws -> CheckUserResult {
        guard await authorized() else { throw VaultError.message("Vault locked.") }
        return try PasskeyVerification.result(options, freshlyVerified: freshlyVerified)
    }
    func pickCredentialForAuthentication(availableCredentials: [CipherView]) async throws -> CipherViewWrapper {
        throw VaultError.message("This is a registration request.")
    }
    func checkUserAndPickCredentialForCreation(options: CheckUserOptions, newCredential: Fido2CredentialNewView) async throws -> CheckUserAndPickCredentialForCreationResult {
        guard await authorized() else { throw VaultError.message("Vault locked.") }
        return CheckUserAndPickCredentialForCreationResult(cipher: CipherViewWrapper(cipher: view),
            checkUserResult: try PasskeyVerification.result(options, freshlyVerified: freshlyVerified))
    }
    nonisolated func isVerificationEnabled() -> Bool { freshlyVerified }
}
