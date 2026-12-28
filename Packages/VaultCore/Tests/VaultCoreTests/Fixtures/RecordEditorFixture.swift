import XCTest
import BitwardenSdk
@testable import VaultCore

/// Setup shared by the hostless RecordEditorTests and the app-hosted RecordEditorViewTests.
class RecordEditorFixture: XCTestCase {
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

    static func draft(_ kind: RecordKind) -> RecordDraft {
        var draft = RecordDraft(kind: kind)
        draft.name = "Public \(kind.title)"; draft.notes = "Public fixture notes"
        for field in draft.fields { draft.values[field.id] = "public-\(field.id)" }
        if kind == .card { draft.values["number"] = "4111111111111111"; draft.values["expMonth"] = "12"; draft.values["expYear"] = "2030" }
        return draft
    }

    static func fixture(_ kind: RecordKind, client: Client) async throws -> [String: Any] {
        var object = try Self.object(await RecordDraft.payload(raw: nil, draft: draft(kind), client: client))
        object["id"] = itemID; object["revisionDate"] = revision
        object["favorite"] = true; object["folderId"] = "00000000-0000-0000-0000-000000000080"
        object["futureEncryptedField"] = object["notes"]
        object["fields"] = [["name": object["name"]!, "value": object["notes"]!, "type": 1]]
        let key = kind == .card ? "card" : kind == .identity ? "identity" : "secureNote"
        var nested = object[key] as! [String: Any]; nested["futureEncryptedField"] = object["notes"]
        object[key] = nested
        return object
    }

    static func cache(_ objects: [[String: Any]]) throws -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try data(["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": objects]), syncedAt: .now)
    }
}

final class RecordProtocol: URLProtocol, @unchecked Sendable {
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
