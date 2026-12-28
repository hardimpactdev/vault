import XCTest
import BitwardenSdk
@testable import VaultCore

/// Setup shared by the hostless EntryPropertiesTests and the app-hosted EntryPropertiesViewTests.
class EntryPropertiesFixture: XCTestCase {
    static let revision = "2026-10-12T00:00:00Z"
    static let itemID = "00000000-0000-0000-0000-000000000081"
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

    static func data(_ object: [String: Any]) throws -> Data { try JSONSerialization.data(withJSONObject: object) }

    static func object(_ data: Data) throws -> [String: Any] { try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any]) }

    static func cache(_ objects: [[String: Any]]) throws -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try data(["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": objects]), syncedAt: .now)
    }

    static func fixture(client: Client) async throws -> Data {
        var draft = LoginDraft(); draft.name = "Public login"; draft.username = "public-user"; draft.password = "public-password"
        draft.properties = EntryProperties()
        draft.properties?.fields = [CustomFieldDraft(name: "Label", value: "public text"),
            CustomFieldDraft(name: "Secret", value: "public hidden", type: .hidden),
            CustomFieldDraft(name: "Enabled", value: "true", type: .boolean)]
        var raw = try object(await LoginDraft.payload(raw: nil, draft: draft, client: client))
        raw["id"] = itemID; raw["revisionDate"] = revision
        raw["opaqueFutureData"] = raw["name"]
        var fields = raw["fields"] as! [[String: Any]]
        fields[0]["futureMetadata"] = "preserve-me"
        fields.append(["name": NSNull(), "value": NSNull(), "type": 0])
        fields.append(["name": raw["name"]!, "value": NSNull(), "type": 3, "linkedId": 100])
        raw["fields"] = fields
        return try data(raw)
    }

    static func item(_ raw: Data, client: Client) async throws -> VaultItem {
        let result = try await VaultReader.read(client: client, response: cache([object(raw)]).response(), scope: .fullVault)
        return try XCTUnwrap(result.items.first)
    }
}

final class PropertiesProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var handler: ((URLRequest) throws -> (Int, Data))?
    static func body(_ request: URLRequest) throws -> Data {
        if let body = request.httpBody { return body }
        let stream = try XCTUnwrap(request.httpBodyStream); stream.open(); defer { stream.close() }
        var data = Data(); var buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable { let count = stream.read(&buffer, maxLength: buffer.count); if count <= 0 { break }; data.append(contentsOf: buffer.prefix(count)) }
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
