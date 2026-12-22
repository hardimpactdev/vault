import XCTest
import BitwardenSdk
@testable import Vault

final class SecurityRegressionTests: XCTestCase {
    @MainActor func testSessionPreferenceDefaultsAreIsolatedInTestHosts() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let recovery = VaultWriteRecovery(directory: root)
        // Exercise the preference defaults without opening live storage or credentials.
        let session = VaultSession(updatesAutoFillIndex: false, recovery: recovery,
            loadCache: { nil }, refreshToken: { nil })
        XCTAssertTrue(session.hasIsolatedPreferenceDefaults)
        guard session.hasIsolatedPreferenceDefaults else { return }
        session.biometricEnabled = true
        session.lock()
        await session.signOut()
        XCTAssertNil(session.error)
        XCTAssertFalse(session.biometricEnabled)

        let name = "vault-session-" + UUID().uuidString
        let suite = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { suite.removePersistentDomain(forName: name) }
        suite.set(true, forKey: "biometricEnabled")
        var revoked = false
        let injected = VaultSession(updatesAutoFillIndex: false, preferences: suite,
            revokeSafariSession: { revoked = true }, recovery: recovery,
            loadCache: { nil }, refreshToken: { nil }, localPreferences: nil)
        XCTAssertTrue(injected.biometricEnabled)
        await injected.signOut()
        XCTAssertNil(injected.error)
        XCTAssertEqual(suite.object(forKey: "biometricEnabled") as? Bool, false)
        XCTAssertTrue(revoked)
    }

    func testWriteRecoveryOnlyTreatsConfirmedAbsenceAsSafe() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let recovery = VaultWriteRecovery(directory: root)
        XCTAssertFalse(recovery.required)
        try recovery.mark()
        XCTAssertTrue(recovery.required)
        try recovery.clear()
        XCTAssertFalse(recovery.required)
        // A loop in the parent path returns ELOOP even for privileged test hosts.
        let loop = root.appendingPathComponent("loop")
        try FileManager.default.createSymbolicLink(at: loop, withDestinationURL: loop)
        let inaccessible = VaultWriteRecovery(directory: loop)
        XCTAssertTrue(inaccessible.required)
        XCTAssertThrowsError(try inaccessible.clear())
    }

    func testOrderedSafariServicesKeepOnlyMostSpecificOrigin() throws {
        let name = "vault-ordered-services-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let id = UUID().uuidString.lowercased()
        let services = ["https://id.laravel.com/login", "laravel.com"]
        for target in [["id.laravel.com"], ["https://id.laravel.com:443/password", "laravel.com"]] {
            RecentPasswordSelection.remember(id, services: services, defaults: defaults)
            XCTAssertEqual(RecentPasswordSelection.read(services: target, defaults: defaults), id)
        }
        for target in [[], ["laravel.com", "id.laravel.com"], ["forge.laravel.com", "laravel.com"],
                       ["http://id.laravel.com", "https://id.laravel.com"],
                       ["https://id.laravel.com:8443", "id.laravel.com"],
                       ["https://", "id.laravel.com"], ["https://user:pass@id.laravel.com", "id.laravel.com"]] {
            RecentPasswordSelection.remember(id, services: services, defaults: defaults)
            XCTAssertNil(RecentPasswordSelection.read(services: target, defaults: defaults))
            RecentPasswordSelection.remember(id, services: target, defaults: defaults)
            XCTAssertNil(RecentPasswordSelection.read(services: services, defaults: defaults))
        }
    }

    func testSafariContinuationUsesSelectedAccountAndRechecksEligibility() throws {
        let name = "vault-continuation-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let services = ["https://id.laravel.com/password", "laravel.com"]
        let selected = UUID().uuidString
        func item(_ id: String = UUID().uuidString, host: String = "id.laravel.com",
                  reprompt: Bool = false, match: UriMatchType = .host) -> VaultItem {
            VaultItem(id: id, name: "Public fixture", username: "public", password: "public-password",
                notes: nil, uris: [LoginUriView(uri: "https://" + host, match: match, uriChecksum: nil)],
                requiresMasterPassword: reprompt, totp: "PUBLIC_SEED", isLogin: true)
        }
        let chosen = item(selected)
        let other = item()
        XCTAssertNil(RecentPasswordSelection.continuation(in: [chosen], services: services, oneTimeCode: false, defaults: defaults))
        RecentPasswordSelection.remember(selected, services: services, defaults: defaults)
        for code in [false, true] {
            XCTAssertEqual(RecentPasswordSelection.continuation(in: [other, chosen], services: services, oneTimeCode: code, defaults: defaults)?.id, selected)
            XCTAssertNil(RecentPasswordSelection.continuation(in: [other], services: services, oneTimeCode: code, defaults: defaults))
            XCTAssertNil(RecentPasswordSelection.continuation(in: [item(selected, reprompt: true)], services: services, oneTimeCode: code, defaults: defaults))
            // A match against the secondary parent is insufficient for continuation.
            XCTAssertNil(RecentPasswordSelection.continuation(in: [item(selected, host: "laravel.com")], services: services, oneTimeCode: code, defaults: defaults))
            var forbidden = chosen; forbidden.canViewSecrets = false
            XCTAssertNil(RecentPasswordSelection.continuation(in: [forbidden], services: services, oneTimeCode: code, defaults: defaults))
        }
        var noCode = chosen; noCode.totp = nil
        XCTAssertNil(RecentPasswordSelection.continuation(in: [noCode], services: services, oneTimeCode: true, defaults: defaults))
        RecentPasswordSelection.clear(defaults: defaults)
        XCTAssertNil(RecentPasswordSelection.continuation(in: [chosen], services: services, oneTimeCode: true, defaults: defaults))
    }

    func testOTPIndexPreservesHostAndExcludesInsecureOrPortAmbiguousOrigins() {
        let item = VaultItem(id: UUID().uuidString, name: "Public fixture", username: "public", password: "public",
            notes: nil, uris: ["https://id.laravel.com/private?token=fixture", "http://insecure.example.com",
                              "https://alternate.example.com:8443"].map { LoginUriView(uri: $0, match: nil, uriChecksum: nil) },
            requiresMasterPassword: false, totp: "PUBLIC_SEED", isLogin: true)
        let identities = AutoFillIndex.identities(for: [item])
        XCTAssertEqual(identities.map { $0.serviceIdentifier.identifier }, ["id.laravel.com"])
        XCTAssertEqual(identities.map(\.label), ["Vault code"])
    }

    func testVaultwardenTwoFactorShapesAndInvalidValues() throws {
        for json in [#"{"TwoFactorProviders":["0","1"]}"#, #"{"TwoFactorProviders":[0,1]}"#,
                     #"{"TwoFactorProviders2":{"0":null,"1":{}}}"#] {
            let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
            XCTAssertEqual(VaultAPI.twoFactorProviders(object), [0, 1])
        }
        XCTAssertNil(VaultAPI.twoFactorProviders(["TwoFactorProviders": [true, -1, 1.5, "invalid", 101]]))
    }
    func testTwoFactorHTTPChallengeIsNotBadPassword() async throws {
        SecurityProtocol.handler = { _ in (400, Data(#"{"TwoFactorProviders":["0"]}"#.utf8)) }
        defer { SecurityProtocol.handler = nil }
        let api = try VaultAPI(server: "https://public.invalid", protocolClasses: [SecurityProtocol.self])
        defer { api.close() }
        do { _ = try await api.login(email: "public@example.com", hash: "public-fixture", code: nil, provider: 0); XCTFail() }
        catch let challenge as TwoFactorRequired { XCTAssertEqual(challenge.providers, [0]) }
    }
    func testHTTPNeverMatchesHTTPSCredential() {
        let item = VaultItem(id: UUID().uuidString, name: "Public", username: "public", password: nil,
            notes: nil, uris: [LoginUriView(uri: "https://example.com", match: nil, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
        XCTAssertFalse(DomainMatcher.matches(item, services: ["http://example.com"]))
        XCTAssertTrue(DomainMatcher.matches(item, services: ["https://example.com"]))
        XCTAssertFalse(PasswordSaveRequest(service: "https://other.example.com", username: "public", password: "public").matches(item))
        XCTAssertThrowsError(try PasswordSaveRequest(service: "http://example.com", username: "public", password: "public").website)
    }
    func testRecentOTPRequiresExactOriginAndRejectsLegacyHint() throws {
        let name = "vault-security-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let id = UUID().uuidString
        for other in ["https://other.example.com", "http://id.example.com", "https://id.example.com:8443"] {
            RecentPasswordSelection.remember(id, services: ["https://id.example.com/login"], defaults: defaults)
            XCTAssertNil(RecentPasswordSelection.read(services: [other], defaults: defaults))
        }
        RecentPasswordSelection.remember(id, services: ["https://id.example.com:443/login"], defaults: defaults)
        XCTAssertEqual(RecentPasswordSelection.read(services: ["https://id.example.com/mfa"], defaults: defaults), id.lowercased())
        defaults.set(["id": id, "time": Date.now.timeIntervalSince1970], forKey: "recentPasswordSelection")
        XCTAssertNil(RecentPasswordSelection.read(services: ["https://id.example.com"], defaults: defaults))
    }
    func testKDFFloorsAndDeviceCeiling() throws {
        for iterations: UInt32 in [1, 99_999] {
            XCTAssertThrowsError(try KDFSettings(kdf: 0, kdfIterations: iterations, kdfMemory: nil, kdfParallelism: nil).sdkValue())
        }
        XCTAssertNoThrow(try KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil).sdkValue())
        for (iterations, memory): (UInt32, UInt32) in [(1, 64), (3, 8), (3, 512)] {
            XCTAssertThrowsError(try KDFSettings(kdf: 1, kdfIterations: iterations, kdfMemory: memory, kdfParallelism: 4).sdkValue())
        }
        XCTAssertNoThrow(try KDFSettings(kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4).sdkValue())
    }
    func testChunkedTransportBoundsAndCancellation() async throws {
        let config = URLSessionConfiguration.ephemeral; config.protocolClasses = [SecurityProtocol.self]
        let request = URLRequest(url: URL(string: "https://public.invalid/chunks")!)
        SecurityProtocol.handler = { _ in (200, Data(repeating: 5, count: 65_536)) }
        defer { SecurityProtocol.handler = nil }
        let (bytes, _) = try await BoundedHTTP(limit: 65_536).data(for: request, configuration: config)
        XCTAssertEqual(bytes.count, 65_536)
        do { _ = try await BoundedHTTP(limit: 65_535).data(for: request, configuration: config); XCTFail("Unannounced oversized body accepted") } catch { }
        let cancelled = BoundedHTTP(limit: 100); cancelled.cancel()
        do { _ = try await cancelled.data(for: request, configuration: config); XCTFail("Cancelled transport started") } catch { }
    }
    func testWriteMarkerSurvivesLeaseAndSerializesProcesses() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = VaultWriteRecovery(directory: root), other = VaultWriteRecovery(directory: root)
        let lease = try store.acquire()
        try store.mark()
        XCTAssertThrowsError(try other.acquire())
        lease.release()
        XCTAssertTrue(other.required)
        let next = try other.acquire(); defer { next.release() }
        try other.clear(); XCTAssertFalse(store.required)
    }
    func testProtectedKeychainUpdateRetainsSingleItem() throws {
        let account = "security-public-" + UUID().uuidString
        defer { try? VaultKeychain.delete(account) }
        try VaultKeychain.save("first-public-value", account: account)
        try VaultKeychain.save("second-public-value", account: account)
        XCTAssertEqual(try VaultKeychain.read(account), "second-public-value")
    }
    @MainActor func testLockDuringPasswordSaveLeavesRecoveryAndDoesNotReportSuccess() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let recovery = VaultWriteRecovery(directory: root)
        let sync = Data(#"{"profile":{"id":"00000000-0000-0000-0000-000000000001"},"ciphers":[]}"#.utf8)
        let cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: sync, syncedAt: .now)
        var persisted = false
        let session = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [SecurityProtocol.self]) }, loadCache: { nil },
            persistCache: { _ in persisted = true }, refreshToken: { "public-refresh" }, localPreferences: nil)
        session.cache = cache
        await session.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(session.isUnlocked)
        let submitted = expectation(description: "Write reached server")
        SecurityProtocol.handler = { request in
            if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            if request.url?.path == "/api/sync" { return (200, sync) }
            submitted.fulfill()
            return nil // Hold a response after the write has been submitted.
        }
        defer { SecurityProtocol.handler = nil; SecurityProtocol.held = nil }
        let choice = PasswordSaveChoice(accessRevision: session.accessRevision)
        let save = Task { await session.savePassword(PasswordSaveRequest(service: "https://example.com", username: "public", password: "public"), choice: choice) }
        await fulfillment(of: [submitted], timeout: 3)
        XCTAssertTrue(recovery.required)
        session.lock()
        SecurityProtocol.held?.finish(status: 200, data: Data("{}".utf8))
        let result = await save.value
        XCTAssertFalse(result); XCTAssertFalse(session.isUnlocked); XCTAssertTrue(session.items.isEmpty)
        XCTAssertFalse(persisted); XCTAssertTrue(recovery.required)
        // An offline reopen must not release the stale cache.
        SecurityProtocol.handler = { _ in (503, Data()) }
        await session.unlock(password: TEST_PASSWORD)
        XCTAssertFalse(session.isUnlocked); XCTAssertTrue(recovery.required)
    }
    #if os(macOS)
    func testPasskeyPublicSuffixesRejectedAndValidAncestorAccepted() throws {
        let challenge = BrowserPasskeyRequest.encode(Data(repeating: 7, count: 32))
        for suffix in ["co.uk", "github.io", "com"] {
            let json = "{\"publicKey\":{\"rpId\":\"\(suffix)\",\"challenge\":\"\(challenge)\"}}"
            XCTAssertThrowsError(try BrowserPasskeyRequest(url: "https://tenant." + suffix, json: json, creating: false))
        }
        for rp in ["example.com", "login.example.com"] {
            let json = "{\"publicKey\":{\"rpId\":\"\(rp)\",\"challenge\":\"\(challenge)\"}}"
            XCTAssertNoThrow(try BrowserPasskeyRequest(url: "https://login.example.com", json: json, creating: false))
        }
    }
    func testNativeFramingAccepts64KiB() throws {
        let payload = Data(repeating: 65, count: ChromeFraming.limit)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        try ChromeFraming.frame(payload).write(to: url)
        let handle = try FileHandle(forReadingFrom: url); defer { try? handle.close() }
        XCTAssertEqual(try ChromeFraming.read(from: handle), payload)
    }
    #endif
}

private final class SecurityProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var handler: ((URLRequest) -> (Int, Data)?)?
    nonisolated(unsafe) static var held: SecurityProtocol?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.held = self
        if let result = Self.handler?(request) { finish(status: result.0, data: result.1) }
    }
    func finish(status: Int, data: Data) {
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        for start in stride(from: 0, to: data.count, by: 8192) { client?.urlProtocol(self, didLoad: data.subdata(in: start..<min(start + 8192, data.count))) }
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() { }
}
