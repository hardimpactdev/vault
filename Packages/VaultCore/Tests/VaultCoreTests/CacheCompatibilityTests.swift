import XCTest
@testable import VaultCore

/// Frozen build-84 envelope layout (68c9af7). No production account, container,
/// Keychain service, or remote endpoint is read. These exercise real disk loading
/// and the production VaultSession initializer, not the SDK unlock path.

@MainActor final class CacheCompatibilityTests: CacheCompatibilityFixture {
    private struct Era84Cache: Encodable {
        let version = 1
        let server = "https://cache-compat.invalid"
        let email = TEST_EMAIL
        let kdf = KDFSettings(kdf: 0, kdfIterations: 600_000, kdfMemory: nil, kdfParallelism: nil)
        let encryptedKey = MASTER_KEY_WRAPPED_USER_KEY
        let encryptedPrivateKey = PRIVATE_KEY
        let sync = Data(#"{"profile":{"id":"00000000-0000-0000-0000-000000000001"},"ciphers":[]}"#.utf8)
        let syncedAt = Date(timeIntervalSinceReferenceDate: 813_000_000)
    }
    /// The existing keychain contract has only these account keys. Cache loading
    /// must not consult either. Seed a fake boundary rather than the real account.
    private final class Era84Keychain {
        let items = ["refreshToken": "public-refresh-fixture", "unlockKey": "public-unlock-key-fixture"]
        var reads = 0
        func read(_ account: String) -> String? { reads += 1; return items[account] }
    }
    private func fixture(legacyLookup: Bool = false) throws -> (URL, URL, Data) {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("cache-compat-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let url = directory.appendingPathComponent("vault-v1.json")
        addTeardownBlock {
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
            if FileManager.default.fileExists(atPath: url.path) {
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            }
            try FileManager.default.removeItem(at: directory)
        }
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(Era84Cache())) as? [String: Any])
        if legacyLookup { object["autoFillLookup"] = ["version": 1, "domains": ["public.example": []], "fallbackIDs": []] as [String: Any] }
        let bytes = try JSONSerialization.data(withJSONObject: object, options: .sortedKeys)
        try bytes.write(to: url)
        return (directory, url, bytes)
    }

    private func launch(directory: URL, url: URL, keychain: Era84Keychain) -> VaultSession {
        VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {},
            recovery: VaultWriteRecovery(directory: directory),
            loadCache: { try VaultStorage.load(from: url) },
            persistCache: { try VaultStorage.save($0, to: url) },
            refreshToken: { keychain.read("refreshToken") }, localPreferences: nil)
    }

    func testBuild84CacheAndKeychainStateLoadsWithoutMutationIn85() throws {
        let (directory, url, bytes) = try fixture()
        let keys = Era84Keychain()
        let session = launch(directory: directory, url: url, keychain: keys)
        XCTAssertNil(session.error); XCTAssertNotNil(session.cache)
        XCTAssertEqual(session.cache?.encryptedKey, Era84Cache().encryptedKey)
        XCTAssertEqual(try Data(contentsOf: url), bytes)
        XCTAssertEqual(keys.reads, 0)
    }

    func testPendingSchema2DoesNotParticipateInStartupCacheLoad() throws {
        let (directory, url, bytes) = try fixture()
        // Deliberately incomplete pending data: init must not even parse this file.
        let pending = directory.appendingPathComponent("pending-changes-v1.json")
        let pendingBytes = Data(#"{"version":2,"folderDeletions":[]}"#.utf8)
        try pendingBytes.write(to: pending)
        let keys = Era84Keychain()
        let session = launch(directory: directory, url: url, keychain: keys)
        XCTAssertNil(session.error); XCTAssertNotNil(session.cache)
        XCTAssertEqual(try Data(contentsOf: url), bytes)
        XCTAssertEqual(try Data(contentsOf: pending), pendingBytes)
        XCTAssertEqual(keys.reads, 0)
    }

    func testReadable84EraCacheIsNotRejectedWhenLegacyScrubCannotWrite() throws {
        let (directory, url, bytes) = try fixture(legacyLookup: true)
        let keys = Era84Keychain()
        try FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: url.path)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: directory.path)
        XCTAssertEqual(try Data(contentsOf: url), bytes, "The envelope itself is still readable")
        XCTAssertNoThrow(try JSONDecoder().decode(EncryptedVault.self, from: bytes))
        let session = launch(directory: directory, url: url, keychain: keys)
        // A deferred cleanup must not reject a readable cache.
        XCTAssertNotNil(session.cache, "A readable old cache must not be lost because a cleanup write failed")
        XCTAssertNil(session.error)
        XCTAssertEqual(keys.reads, 0)
        XCTAssertEqual(try Data(contentsOf: url), bytes, "Preserve the original evidence")
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        XCTAssertNotNil(try VaultStorage.load(from: url))
        let cleaned = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        XCTAssertNil(cleaned["autoFillLookup"], "The next load retries cleanup after access is restored")
    }

    func testMissingUnreadableDeniedAndMalformedCachesHaveDistinctOutcomes() throws {
        let (directory, url, _) = try fixture()
        let keys = Era84Keychain()
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: url.path)
        let denied = launch(directory: directory, url: url, keychain: keys)
        XCTAssertNil(denied.cache); XCTAssertEqual(denied.error, VaultCacheLoadError.fileDenied.localizedDescription)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: directory.path)
        let containerDenied = launch(directory: directory, url: url, keychain: keys)
        XCTAssertEqual(containerDenied.error, VaultCacheLoadError.fileDenied.localizedDescription,
                       "An inaccessible parent must not look like a missing cache")
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        try Data("malformed-public-fixture".utf8).write(to: url)
        let malformed = launch(directory: directory, url: url, keychain: keys)
        XCTAssertEqual(malformed.error, VaultCacheLoadError.decodeFailed.localizedDescription)
        let unreadable = launch(directory: directory, url: directory, keychain: keys)
        XCTAssertEqual(unreadable.error, VaultCacheLoadError.unreadable.localizedDescription)
        try FileManager.default.removeItem(at: url)
        let missing = launch(directory: directory, url: url, keychain: keys)
        XCTAssertNil(missing.error); XCTAssertNil(missing.cache)
        XCTAssertEqual(keys.reads, 0)
    }

    func testStartupKeepsContainerErrorsAndNeverDisplaysRawErrors() {
        for problem in [VaultCacheLoadError.appGroupUnavailable, .containerDenied, .containerUnavailable, .unsupportedVersion, .migrationFailed] {
            let vault = startupFixture { throw problem }
            XCTAssertEqual(vault.error, problem.localizedDescription)
        }
        let vault = startupFixture { throw NSError(domain: "private-account-path", code: 99, userInfo: [NSLocalizedDescriptionKey: "private-data"]) }
        XCTAssertEqual(vault.error, VaultCacheLoadError.unreadable.localizedDescription)
    }
}
