import Foundation
import BitwardenSdk
import AuthenticationServices

public enum PasskeyVerification: String, Codable, Sendable {
    case discouraged, preferred, required

    public init(_ preference: ASAuthorizationPublicKeyCredentialUserVerificationPreference) {
        switch preference {
        case .discouraged: self = .discouraged
        case .preferred: self = .preferred
        default: self = .required
        }
    }

    var sdk: Uv {
        switch self {
        case .discouraged: .discouraged
        case .preferred: .preferred
        case .required: .required
        }
    }

    // Only a native choice or this ceremony's own unlock reaches the SDK.
    // The controller authenticates before calling it. Reject any stronger
    // requirement at the SDK boundary, including the registration picker.
    static func result(_ options: CheckUserOptions, freshlyVerified: Bool) throws -> CheckUserResult {
        guard options.requireVerification != .required || freshlyVerified else {
            throw VaultError.message("Verify your identity to use this passkey.")
        }
        return CheckUserResult(userPresent: true, userVerified: freshlyVerified)
    }
}

public struct PasskeyRequest: Sendable {
    public let rpID: String
    public let clientDataHash: Data
    public let allowedIDs: [Data]
    public var userHandle: Data? = nil
    public var verification: PasskeyVerification = .preferred
    public var freshlyVerified = false

    public init(rpID: String, clientDataHash: Data, allowedIDs: [Data], userHandle: Data? = nil,
                verification: PasskeyVerification = .preferred, freshlyVerified: Bool = false) {
        self.rpID = rpID; self.clientDataHash = clientDataHash; self.allowedIDs = allowedIDs
        self.userHandle = userHandle; self.verification = verification; self.freshlyVerified = freshlyVerified
    }

    public func validate(requireHash: Bool = true) throws {
        guard !rpID.isEmpty, rpID.utf8.count <= 253, (!requireHash || clientDataHash.count == 32),
              let parts = URLComponents(string: "https://" + rpID), parts.host == rpID,
              parts.user == nil, parts.password == nil, parts.port == nil,
              parts.path.isEmpty, parts.query == nil, parts.fragment == nil else {
            throw VaultError.message("The website supplied an unsupported passkey request.")
        }
    }
}

public struct VaultPasskey: Identifiable, Sendable {
    public let info: Fido2CredentialAutofillView
    let cipher: CipherView
    var reviewToken: UUID?

    public init(info: Fido2CredentialAutofillView, cipher: CipherView, reviewToken: UUID? = nil) {
        self.info = info; self.cipher = cipher; self.reviewToken = reviewToken
    }
    public var id: String { info.cipherId + ":" + info.credentialId.base64EncodedString() }
    public var title: String { cipher.name }

    func matches(_ request: PasskeyRequest) -> Bool {
        guard info.rpId == request.rpID, !info.hasCounter,
              cipher.organizationId == nil, cipher.reprompt == .none,
              cipher.login?.fido2Credentials?.count == 1,
              let credential = cipher.login?.fido2Credentials?.first,
              credential.counter == "0", !info.credentialId.isEmpty,
              !info.userHandle.isEmpty,
              request.userHandle == nil || request.userHandle == info.userHandle else { return false }
        return request.allowedIDs.isEmpty ? credential.discoverable == "true" : request.allowedIDs.contains(info.credentialId)
    }
}

// This mapping is used only for passkey requests. Other readers retain opaque
// passkey JSON, so an unsupported passkey cannot hide an otherwise usable login.
struct EncryptedPasskey: Decodable {
    let credentialId: String
    let keyType: String
    let keyAlgorithm: String
    let keyCurve: String
    let keyValue: String
    let rpId: String
    let userHandle: String?
    let userName: String?
    let counter: String
    let rpName: String?
    let userDisplayName: String?
    let discoverable: String
    let creationDate: String

    func sdkValue() throws -> Fido2Credential {
        let date = (try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(creationDate))
            ?? (try? Date.ISO8601FormatStyle().parse(creationDate))
        guard let date else { throw VaultError.message("Unsupported passkey date.") }
        return Fido2Credential(credentialId: credentialId, keyType: keyType, keyAlgorithm: keyAlgorithm,
            keyCurve: keyCurve, keyValue: keyValue, rpId: rpId, userHandle: userHandle, userName: userName,
            counter: counter, rpName: rpName, userDisplayName: userDisplayName, discoverable: discoverable, creationDate: date)
    }
}

public enum Passkeys {
    static func read(client: Client, cache: EncryptedVault, request: PasskeyRequest, registrationCheck: Bool = false, requireHash: Bool = true) async throws -> [VaultPasskey] {
        try request.validate(requireHash: requireHash)
        let root = try JSONSerialization.jsonObject(with: cache.sync) as? [String: Any]
        let objects = root?["ciphers"] as? [[String: Any]] ?? []
        var result: [VaultPasskey] = []
        for object in objects {
            try Task.checkCancellation()
            if registrationCheck, let data = object["data"], !(data is NSNull) {
                throw VaultError.message("Some items use an unsupported format. Use Bitwarden to create this passkey.")
            }
            guard let login = object["login"] as? [String: Any],
                  let rawCredentials = login["fido2Credentials"], !(rawCredentials is NSNull) else { continue }
            do {
                let original = try JSONDecoder().decode(EncryptedCipher.self, from: JSONSerialization.data(withJSONObject: object))
                if registrationCheck && original.organizationId != nil {
                    throw VaultError.message("Some passkeys cannot be checked. Use Bitwarden to create this passkey.")
                }
                guard original.type == 1, original.organizationId == nil, original.deletedDate == nil,
                      (registrationCheck || (original.reprompt ?? 0) == 0), original.data == nil,
                      registrationCheck || object["archivedDate"] == nil || object["archivedDate"] is NSNull else { continue }
                guard let passkeys = rawCredentials as? [Any] else {
                    if registrationCheck { throw VaultError.message("Some passkeys could not be checked. Sync or use Bitwarden to create this passkey.") }
                    continue
                }
                guard !passkeys.isEmpty else { continue }
                for entry in passkeys {
                    try Task.checkCancellation()
                    do {
                        guard let entry = entry as? [String: Any] else { throw VaultError.message("Unsupported passkey format.") }
                        // One credential per candidate keeps SDK selection tied to the tapped row.
                        let mapped = try JSONDecoder().decode(EncryptedPasskey.self, from: JSONSerialization.data(withJSONObject: entry))
                        let view = try await client.vault().ciphers().decrypt(cipher: original.sdkValue(passkeys: [try mapped.sdkValue()]))
                        let metadata = try client.platform().fido2().getFido2AutofillCredentials(cipherView: view)
                        if registrationCheck && metadata.count != 1 {
                            throw VaultError.message("A passkey could not be checked.")
                        }
                        for info in metadata {
                            let candidate = VaultPasskey(info: info, cipher: view)
                            if registrationCheck ? info.rpId == request.rpID : candidate.matches(request) { result.append(candidate) }
                        }
                    } catch {
                        if registrationCheck { throw error }
                        // An unreadable sibling must not hide another valid credential.
                        continue
                    }
                }
            } catch is CancellationError { throw CancellationError() }
            catch {
                if registrationCheck { throw VaultError.message("Some passkeys could not be checked. Sync or use Bitwarden to create this passkey.") }
                continue // Unsupported/corrupt passkeys are never used for signing.
            }
        }
        return result.sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
    }

    static func assert(client: Client, selected: VaultPasskey, request: PasskeyRequest,
                       stillAuthorized: @escaping @Sendable () async -> Bool) async throws -> GetAssertionResult {
        try request.validate()
        guard request.verification != .required || request.freshlyVerified else {
            throw VaultError.message("Verify your identity to use this passkey.")
        }
        guard selected.matches(request), await stillAuthorized() else {
            throw VaultError.message("This passkey is not available for this website.")
        }
        let callbacks = PasskeyCallbacks(selected: selected, freshlyVerified: request.freshlyVerified, stillAuthorized: stillAuthorized)
        let result = try await client.platform().fido2().authenticator(userInterface: callbacks, credentialStore: callbacks)
            .getAssertion(request: GetAssertionRequest(rpId: request.rpID, clientDataHash: request.clientDataHash,
                allowList: [PublicKeyCredentialDescriptor(ty: "public-key", id: selected.info.credentialId, transports: nil)],
                options: Options(rk: false, uv: request.verification.sdk), extensions: nil))
        guard await stillAuthorized(), result.credentialId == selected.info.credentialId,
              result.userHandle == selected.info.userHandle else {
            throw VaultError.message("Passkey authentication was interrupted.")
        }
        return result
    }
}

final class PasskeyCallbacks: Fido2CredentialStore, Fido2UserInterface, Sendable {
    let selected: VaultPasskey
    let freshlyVerified: Bool
    let stillAuthorized: @Sendable () async -> Bool
    init(selected: VaultPasskey, freshlyVerified: Bool, stillAuthorized: @escaping @Sendable () async -> Bool) {
        self.selected = selected; self.freshlyVerified = freshlyVerified; self.stillAuthorized = stillAuthorized
    }
    func findCredentials(ids: [Data]?, ripId: String, userHandle: Data?) async throws -> [CipherView] {
        guard await stillAuthorized(), ripId == selected.info.rpId,
              ids == nil || ids!.isEmpty || ids!.contains(selected.info.credentialId),
              userHandle == nil || userHandle == selected.info.userHandle else { return [] }
        return [selected.cipher]
    }
    func allCredentials() async throws -> [CipherListView] { [] }
    func saveCredential(cred: EncryptionContext) async throws {
        // Fail closed if the SDK requests a counter/credential mutation. Never
        // claim that a write succeeded when this offline slice cannot persist it.
        throw VaultError.message("This passkey requires an update that Vault does not support yet.")
    }
    func checkUser(options: CheckUserOptions, hint: UiHint) async throws -> CheckUserResult {
        guard await stillAuthorized() else { throw VaultError.message("Vault locked.") }
        return try PasskeyVerification.result(options, freshlyVerified: freshlyVerified)
    }
    func pickCredentialForAuthentication(availableCredentials: [CipherView]) async throws -> CipherViewWrapper {
        guard await stillAuthorized(), availableCredentials.contains(where: { $0 == selected.cipher }) else {
            throw VaultError.message("Passkey selection changed.")
        }
        return CipherViewWrapper(cipher: selected.cipher)
    }
    func checkUserAndPickCredentialForCreation(options: CheckUserOptions, newCredential: Fido2CredentialNewView) async throws -> CheckUserAndPickCredentialForCreationResult {
        throw VaultError.message("Passkey creation is not implemented yet.")
    }
    func isVerificationEnabled() -> Bool { freshlyVerified }
}
