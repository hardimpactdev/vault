import XCTest
import BitwardenSdk
@testable import VaultCore

/// Setup shared by the hostless SyncTests and the app-hosted SyncViewTests.
@MainActor class SyncFixture: XCTestCase {
    static let itemID = "00000000-0000-0000-0000-000000000081"
    var directory: URL!
    var recovery: VaultWriteRecovery!
    var disk: EncryptedVault?
    var vault: VaultSession!
    var persisted = 0
    var server: Data!
    var revision: Int64 = 1
    var reads = 0
    var refreshes = 0
    var notifications: NotificationFixture!
    let suite = "fixture.sync.\(UUID())"
    var preferences: UserDefaults!
    var localPreferences: UserDefaults!
    var indexCleared: XCTestExpectation?
    var failIndexCleanup = false
    var keychain = ["refreshToken": "public-refresh", "unlockKey": "public-biometric"]
    var failRead = false
    var keychainLocked = false
    var failCache = false
    var failToken = false
    var failedDelete: String?
    var coversLegacyGroup = true
    var suggestionEvents: [String] = []
    var suggestionIDs: [String] = []
    var store: VaultCredentials {
        VaultCredentials(read: {
            if self.keychainLocked { throw CocoaError(.fileReadNoPermission) }
            return self.keychain["refreshToken"]
        }, save: {
            if self.failToken { throw CocoaError(.fileWriteUnknown) }
            self.keychain["refreshToken"] = $0
        }, delete: { name in
            if self.failedDelete == name { throw CocoaError(.fileWriteNoPermission) }
            self.keychain.removeValue(forKey: name)
        }, deleteCache: { self.disk = nil }, coversLegacyGroup: coversLegacyGroup)
    }
    func session(_ scope: VaultReadScope = .fullVault, limit: Int = VaultPendingStore.defaultLimit,
                         receivedStatus: (@Sendable (Int) -> Void)? = nil) -> VaultSession {
        let session = VaultSession(preferences: preferences, revokeSafariSession: {}, readScope: scope, recovery: recovery,
            pendingStoreLimit: limit,
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [SyncProtocol.self], receivedStatus: receivedStatus) }, loadCache: {
                if self.failRead { throw VaultCacheLoadError.fileDenied }
                return self.disk
            },
            persistCache: {
                if self.failCache { throw CocoaError(.fileWriteUnknown) }
                self.disk = $0; self.persisted += 1
            }, credentials: store, notificationFactory: { self.notifications }, localPreferences: localPreferences,
            clearCodeSuggestions: { [self] forced in
                XCTAssertTrue(forced)
                suggestionEvents.append("clear")
                indexCleared?.fulfill()
                if failIndexCleanup { throw CocoaError(.fileWriteNoPermission) }
                suggestionIDs.removeAll()
            })
        session.codeSuggestionsEnabled = { true }
        session.replaceCodeSuggestions = { [self] _ in suggestionEvents.append("publish"); return "Fixture suggestions" }
        return session
    }

    override func setUp() async throws {
        preferences = try XCTUnwrap(UserDefaults(suiteName: suite))
        localPreferences = try XCTUnwrap(UserDefaults(suiteName: suite + ".local"))
        preferences.set(false, forKey: "biometricEnabled")
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        recovery = VaultWriteRecovery(directory: directory)
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY), method: .masterPasswordUnlock(password: TEST_PASSWORD,
                masterPasswordUnlock: MasterPasswordUnlockData(kdf: kdf, masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        var draft = LoginDraft(); draft.name = "Public sync fixture"; draft.password = "public-password"
        draft.websites = "https://login.example.com"
        draft.totp = "JBSWY3DPEHPK3PXP"
        let bytes = try await LoginDraft.payload(raw: nil, draft: draft, client: client)
        var cipher = try JSONSerialization.jsonObject(with: bytes) as! [String: Any]
        cipher["id"] = Self.itemID; cipher["revisionDate"] = "2026-10-12T00:00:00Z"
        server = try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": [cipher]])
        disk = cache(server)
        notifications = NotificationFixture()
        vault = session()
        await vault.unlock(password: TEST_PASSWORD)
        await vault.scheduledIndexUpdate?.value
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
        SyncProtocol.handler = { [self] request in
            if request.url?.path == "/identity/connect/token" {
                refreshes += 1; return (200, Data(#"{"access_token":"public-token"}"#.utf8))
            }
            if request.url?.path == "/api/accounts/revision-date" { return (200, Data(String(revision).utf8)) }
            reads += 1; return (200, server)
        }
    }

    override func tearDown() async throws {
        vault.lock(); vault = nil; SyncProtocol.handler = nil; SyncProtocol.holdBodyOpen = false; SyncProtocol.held = nil
        preferences.removePersistentDomain(forName: suite)
        localPreferences.removePersistentDomain(forName: suite + ".local")
        try FileManager.default.removeItem(at: directory)
    }

    func cache(_ raw: Data) -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: raw, syncedAt: .now)
    }

    func changedServer() throws -> Data {
        var root = try JSONSerialization.jsonObject(with: server!) as! [String: Any]
        var ciphers = root["ciphers"] as! [[String: Any]]
        ciphers[0]["favorite"] = true; ciphers[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        root["ciphers"] = ciphers
        return try JSONSerialization.data(withJSONObject: root)
    }
}

final class SyncProtocol: URLProtocol, @unchecked Sendable {
    @MainActor static var holdBodyOpen = false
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
    @MainActor static var held: SyncProtocol?
    @MainActor static var handler: ((URLRequest) throws -> (Int, Data)?)?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let reference = FixtureProtocolReference(value: self)
        Task { @MainActor in reference.value.respond() }
    }
    @MainActor private func respond() {
        do {
            if Self.holdBodyOpen { Self.held = self }
            guard let (status, data) = try SyncProtocol.handler?(request) else { return }
            let headers = Self.holdBodyOpen ? ["Content-Type": "application/json", "Content-Length": String(data.count + 1)] : nil
            client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            if !Self.holdBodyOpen { client?.urlProtocolDidFinishLoading(self) }
        } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
}
