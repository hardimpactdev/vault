import XCTest
import BitwardenSdk
@testable import VaultCore

/// Setup shared by the hostless DuplicateTests and the app-hosted DuplicateViewTests.
class DuplicateFixture: XCTestCase {
    static let sourceID = "00000000-0000-0000-0000-000000000081"
    static let revision = "2026-10-12T00:00:00Z"
    static func sdk() async throws -> Client {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        try await client.platform().loadFlags(flags: ["pm-34500-strict-cipher-decryption": true])
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY), method: .masterPasswordUnlock(
                password: TEST_PASSWORD, masterPasswordUnlock: MasterPasswordUnlockData(kdf: kdf,
                    masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        return client
    }

    static func fixture(_ client: Client) async throws -> [String: Any] {
        let passkey = Fido2CredentialView(credentialId: "a36f3d35-5dae-4d07-8b24-f89e11082090",
            keyType: "public-key", keyAlgorithm: "ECDSA", keyCurve: "P-256", keyValue: PUBLIC_PASSKEY_TEST_KEY,
            rpId: "example.com", userHandle: "YWJjZA", userName: "public-fixture", counter: "0",
            rpName: "Example", userDisplayName: nil, discoverable: "true", creationDate: .now)
        let view = CipherView(id: Self.sourceID, organizationId: nil, folderId: nil, collectionIds: [], key: nil,
            name: "Public duplicate fixture", notes: "Public note", type: .login,
            login: LoginView(username: "public@example.com", password: "public-password", passwordRevisionDate: .now,
                uris: [LoginUriView(uri: "https://example.com", match: .host, uriChecksum: nil)],
                totp: "JBSWY3DPEHPK3PXP", autofillOnPageLoad: true, fido2Credentials: [passkey]),
            identity: nil, card: nil, secureNote: nil, sshKey: nil, bankAccount: nil, driversLicense: nil, passport: nil,
            favorite: true, reprompt: .none, organizationUseTotp: false, edit: true, permissions: nil,
            viewPassword: true, localData: nil, attachments: nil, attachmentDecryptionFailures: nil,
            fields: [FieldView(name: "API token", value: "public-hidden-field", type: .hidden, linkedId: nil)],
            passwordHistory: [PasswordHistoryView(password: "public-old-password", lastUsedDate: .now)],
            creationDate: .now, deletedDate: nil, revisionDate: .now, archivedDate: nil, partial: false)
        let encrypted = try await client.vault().ciphers().encrypt(cipherView: view).cipher
        let login = try XCTUnwrap(encrypted.login)
        let entries: [[String: Any]] = (login.fido2Credentials ?? []).map {
            ["credentialId": $0.credentialId, "keyType": $0.keyType, "keyAlgorithm": $0.keyAlgorithm,
             "keyCurve": $0.keyCurve, "keyValue": $0.keyValue, "rpId": $0.rpId,
             "userHandle": $0.userHandle ?? NSNull() as Any, "userName": $0.userName ?? NSNull() as Any,
             "counter": $0.counter, "rpName": $0.rpName ?? NSNull() as Any,
             "userDisplayName": $0.userDisplayName ?? NSNull() as Any,
             "discoverable": $0.discoverable, "creationDate": $0.creationDate.ISO8601Format()]
        }
        return ["id": Self.sourceID, "revisionDate": Self.revision, "creationDate": Self.revision,
            "key": encrypted.key!, "name": encrypted.name!, "notes": encrypted.notes!, "type": 1,
            "folderId": "00000000-0000-0000-0000-000000000080", "favorite": true, "reprompt": 0,
            "login": ["username": login.username!, "password": login.password!, "totp": login.totp!,
                "autofillOnPageLoad": true, "passwordRevisionDate": Self.revision,
                "uris": login.uris!.map { ["uri": $0.uri!, "match": 1, "uriChecksum": $0.uriChecksum ?? NSNull() as Any] },
                "fido2Credentials": entries],
            "fields": encrypted.fields!.map { ["name": $0.name!, "value": $0.value!, "type": $0.type.rawValue] },
            "passwordHistory": encrypted.passwordHistory!.map { ["password": $0.password, "lastUsedDate": $0.lastUsedDate.ISO8601Format()] },
            "futureEncryptedField": encrypted.notes!]
    }

    static func data(_ object: [String: Any]) throws -> Data { try JSONSerialization.data(withJSONObject: object) }

    static func cache(_ objects: [[String: Any]]) throws -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try Self.data(["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": objects]), syncedAt: .now)
    }
}

final class DuplicateProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var handler: ((URLRequest) throws -> (Int, Data))?
    static func body(_ request: URLRequest) throws -> Data {
        if let data = request.httpBody { return data }
        let stream = try XCTUnwrap(request.httpBodyStream); stream.open(); defer { stream.close() }
        var data = Data(), buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count < 0 { throw stream.streamError ?? URLError(.cannotDecodeContentData) }
            if count == 0 { break }
            data.append(contentsOf: buffer.prefix(count))
        }
        return data
    }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        do {
            let (status, data) = try Self.handler?(request) ?? (500, Data())
            client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data); client?.urlProtocolDidFinishLoading(self)
        } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
}
