import XCTest
import BitwardenSdk
@testable import VaultCore

/// Setup shared by the hostless RecoveryTests and the app-hosted RecoveryViewTests.
class RecoveryFixture: XCTestCase {
    static let itemID = "00000000-0000-0000-0000-000000000099"
    static func sdk() async throws -> Client {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY), method: .masterPasswordUnlock(
                password: TEST_PASSWORD, masterPasswordUnlock: MasterPasswordUnlockData(kdf: kdf,
                    masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        return client
    }

    static func cipher(client: Client) async throws -> [String: Any] {
        var draft = LoginDraft(name: "Public recovery fixture", username: "public@example.com", password: "previous-public-password",
            notes: "Public note", websites: "https://example.com", totp: "JBSWY3DPEHPK3PXP")
        let initial = try await LoginDraft.payload(raw: nil, draft: draft, client: client)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: initial) as? [String: Any])
        object["id"] = Self.itemID; object["revisionDate"] = "2026-10-12T00:00:00Z"
        draft.password = "current-public-password"
        let changed = try await LoginDraft.payload(raw: JSONSerialization.data(withJSONObject: object), draft: draft, client: client)
        object = try XCTUnwrap(JSONSerialization.jsonObject(with: changed) as? [String: Any])
        object["opaqueFutureField"] = ["retained": "public-ciphertext-fixture"]
        return object
    }

    static func cache(_ object: [String: Any]) throws -> EncryptedVault {
        let raw = try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": [object]])
        return EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: raw, syncedAt: .now)
    }
}

final class RecoveryProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var handler: ((URLRequest) -> (Int, Data))?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let result = Self.handler?(request) ?? (500, Data())
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: result.0, httpVersion: "HTTP/1.1", headerFields: nil)!, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: result.1); client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
