import XCTest
import CryptoKit
import AuthenticationServices
import BitwardenSdk
@testable import VaultCore

/// Setup shared by the hostless PasskeyUpdateTests and the app-hosted PasskeyUpdateViewTests.
@MainActor class PasskeyUpdateFixture: XCTestCase {
    let itemID = "00000000-0000-0000-0000-000000000091"
    let revision = "2026-10-12T00:00:00Z"
    var sdk: Client!
    var raw: Data!
    var directory: URL!
    var recovery: VaultWriteRecovery!
    var session: VaultSession?
    var disk: EncryptedVault?
    var writes = 0
    var puts = 0
    var onPut: (() throws -> Void)?
    var staleSync = false
    var stalePreflight = false
    var lostResponse = false
    var tamperResponse = false
    var lockOnWrite = false
    var failPersistence = false
    let request = PasskeyRegistrationRequest(rpID: "example.com", userName: "public-passkey-user",
        userHandle: Data("public-account".utf8), clientDataHash: Data(repeating: 7, count: 32), algorithms: [-7], excludedIDs: [])
    override func setUp() async throws {
        sdk = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        sdk.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await sdk.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY), method: .masterPasswordUnlock(password: TEST_PASSWORD,
                masterPasswordUnlock: MasterPasswordUnlockData(kdf: kdf, masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        var draft = LoginDraft(); draft.name = "Public preserved login"; draft.username = "different-login-username"
        draft.password = "public-preserved-password"; draft.notes = "public-preserved-notes"; draft.websites = "https://example.com"
        draft.totp = "JBSWY3DPEHPK3PXP"; draft.properties = EntryProperties()
        draft.properties?.fields = [CustomFieldDraft(name: "Public custom field", value: "public-preserved-field")]
        var object = try object(await LoginDraft.payload(raw: nil, draft: draft, client: sdk))
        object["id"] = itemID; object["revisionDate"] = revision; object["favorite"] = true
        object["folderId"] = "00000000-0000-0000-0000-000000000092"
        object["opaqueFutureData"] = object["name"]
        object["attachments"] = [["id": "public-attachment", "fileName": object["name"]!, "size": "10", "url": "https://example.com/public-file"]]
        object["passwordHistory"] = [["password": (object["login"] as! [String: Any])["password"]!, "lastUsedDate": revision]]
        raw = try data(object)
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        recovery = VaultWriteRecovery(directory: directory)
    }

    override func tearDown() async throws {
        session?.lock(); session = nil; PasskeyUpdateProtocol.handler = nil
        sdk = nil; try FileManager.default.removeItem(at: directory)
    }

    func object(_ raw: Data) throws -> [String: Any] { try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any]) }

    func data(_ object: [String: Any]) throws -> Data { try JSONSerialization.data(withJSONObject: object) }

    func cache(_ raw: Data) throws -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try data(["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": [object(raw)]]), syncedAt: .now)
    }

    func openSession() async throws -> VaultSession {
        disk = try cache(raw)
        let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [PasskeyUpdateProtocol.self]) }, loadCache: { self.disk },
            persistCache: { if self.failPersistence { throw URLError(.cannotWriteToFile) }; self.disk = $0; self.writes += 1 }, refreshToken: { "public-refresh" }, localPreferences: nil)
        session = vault; await vault.unlock(password: TEST_PASSWORD); XCTAssertTrue(vault.isUnlocked)
        PasskeyUpdateProtocol.handler = { [self] request in
            if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            if request.url?.path == "/api/sync" {
                var cipher = try object(raw)
                if staleSync { cipher["revisionDate"] = "2026-10-12T01:00:00Z" }
                return (200, try cache(data(cipher)).sync)
            }
            if request.httpMethod == "PUT" {
                try onPut?()
                puts += 1
                XCTAssertEqual(request.url?.path, "/api/ciphers/" + itemID)
                var saved = try object(Self.body(request))
                XCTAssertEqual(saved["lastKnownRevisionDate"] as? String, revision)
                if lostResponse { throw URLError(.networkConnectionLost) }
                if tamperResponse { saved.removeValue(forKey: "notes") }
                if lockOnWrite { vault.lock() }
                saved["revisionDate"] = "2026-10-12T02:00:00Z"
                return (200, try data(saved))
            }
            var cipher = try object(raw)
            if stalePreflight { cipher["revisionDate"] = "2026-10-12T01:00:00Z" }
            return (200, try data(cipher))
        }
        return vault
    }

    static func body(_ request: URLRequest) -> Data {
        if let data = request.httpBody { return data }
        guard let stream = request.httpBodyStream else { return Data() }
        stream.open(); defer { stream.close() }
        var data = Data(), bytes = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable { let count = stream.read(&bytes, maxLength: bytes.count); if count <= 0 { break }; data.append(contentsOf: bytes.prefix(count)) }
        return data
    }
}

final class PasskeyUpdateProtocol: URLProtocol, @unchecked Sendable {
    @MainActor static var handler: ((URLRequest) throws -> (Int, Data)?)?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let reference = FixtureProtocolReference(value: self)
        Task { @MainActor in reference.value.respond() }
    }
    @MainActor private func respond() {
            do {
                guard let (status, data) = try PasskeyUpdateProtocol.handler?(request) else { return }
                client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: data); client?.urlProtocolDidFinishLoading(self)
            } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
}
