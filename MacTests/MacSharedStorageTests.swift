import XCTest
import Security
@testable import Vault
@testable import VaultCore

final class MacSharedStorageTests: XCTestCase {
    func testSharedContainerIsProvisioned() throws {
        XCTAssertEqual(Bundle.main.object(forInfoDictionaryKey: "VaultSharedStorage") as? Bool, true)
        let container = try XCTUnwrap(FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: VaultStorage.group))
        XCTAssertEqual(try VaultStorage.cacheURL(), container.appendingPathComponent("vault-v1.json"))
    }

    @MainActor func testSavedAccountSurvivesUnreadableOrMissingCache() throws {
        let suite = "vault-account-test-\(UUID())"
        let preferences = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        preferences.set(false, forKey: "biometricEnabled")
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("vault-account-test-\(UUID())")
        let fixture = EncryptedVault(version: 1, server: "https://cache-compat.invalid", email: "public@example.invalid",
            kdf: KDFSettings(kdf: 0, kdfIterations: 600_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: "public-wrapped-key", encryptedPrivateKey: "public-wrapped-private-key", sync: Data(), syncedAt: .now)
        let first = VaultSession(updatesAutoFillIndex: false, preferences: preferences, revokeSafariSession: {},
            recovery: VaultWriteRecovery(directory: directory), loadCache: { fixture }, persistCache: { _ in }, refreshToken: { nil }, localPreferences: nil)
        XCTAssertEqual(first.savedServer, fixture.server)
        XCTAssertEqual(first.savedEmail, fixture.email)
        XCTAssertTrue(first.hasSavedVault)
        XCTAssertEqual(Set(preferences.persistentDomain(forName: suite)?.keys.map { $0 } ?? []), ["biometricEnabled", "vault.server", "vault.email"])
        for problem in [VaultCacheLoadError.fileDenied as VaultCacheLoadError?, .decodeFailed, nil] {
            let returning = VaultSession(updatesAutoFillIndex: false, preferences: preferences, revokeSafariSession: {},
                recovery: VaultWriteRecovery(directory: directory), loadCache: { if let problem { throw problem }; return nil },
                persistCache: { _ in XCTFail("Startup must not rewrite a cache") }, refreshToken: { nil }, localPreferences: nil)
            XCTAssertNil(returning.cache)
            XCTAssertEqual(returning.savedServer, fixture.server)
            XCTAssertEqual(returning.savedEmail, fixture.email)
            // Only an unreadable cache keeps the unlock screen; a missing one asks to sign in.
            XCTAssertEqual(returning.hasSavedVault, problem != nil)
        }
        first.cache = EncryptedVault(version: fixture.version, server: "https://another.invalid", email: "another@example.invalid",
            kdf: fixture.kdf, encryptedKey: fixture.encryptedKey, encryptedPrivateKey: fixture.encryptedPrivateKey, sync: fixture.sync, syncedAt: .now)
        XCTAssertEqual(preferences.string(forKey: "vault.server"), "https://another.invalid")
        XCTAssertEqual(preferences.string(forKey: "vault.email"), "another@example.invalid")
        first.cache = nil
        XCTAssertFalse(first.hasSavedVault)
    }

    @MainActor func testSignOutClearsLastAccountAndSelection() async throws {
        let suite = "vault-signout-\(UUID())"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        defaults.set("https://example.invalid", forKey: "vault.server")
        defaults.set(TEST_EMAIL, forKey: "vault.email")
        RecentPasswordSelection.remember(UUID().uuidString, services: ["example.com"], defaults: defaults)
        let session = VaultSession(updatesAutoFillIndex: false, preferences: defaults, revokeSafariSession: {},
            recovery: .init(directory: directory), loadCache: { nil }, refreshToken: { nil }, localPreferences: nil)
        await session.signOut(clearLocalData: {})
        XCTAssertNil(session.savedServer); XCTAssertNil(session.savedEmail)
        XCTAssertNil(RecentPasswordSelection.read(services: ["example.com"], defaults: defaults))
    }

    func testCleanupReportsBothLegacyAndCurrentKeychainFailures() throws {
        let legacy = try XCTUnwrap(Bundle.main.object(forInfoDictionaryKey: "VaultLegacyKeychainGroup") as? String)
        let shared = try XCTUnwrap(Bundle.main.object(forInfoDictionaryKey: "VaultKeychainGroup") as? String)
        for failed in [legacy, shared] {
            var attempted: [String] = []
            XCTAssertThrowsError(try VaultKeychain.delete("public-legacy-test") { query in
                let group = (query as NSDictionary)[kSecAttrAccessGroup] as? String
                attempted.append(group ?? "")
                return group == failed ? errSecInteractionNotAllowed : errSecItemNotFound
            })
            XCTAssertEqual(attempted, failed == legacy ? [legacy] : [legacy, shared])
        }
    }

    func testLegacyKeychainMigrationAndDeletionWithPublicFixture() throws {
        let account = "migration-test-" + UUID().uuidString
        let legacy = try XCTUnwrap(Bundle.main.object(forInfoDictionaryKey: "VaultLegacyKeychainGroup") as? String)
        let shared = try XCTUnwrap(Bundle.main.object(forInfoDictionaryKey: "VaultKeychainGroup") as? String)
        let value = Data("public-migration-fixture".utf8)
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.nckrtl.vault", kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: legacy, kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false]
        defer { try? VaultKeychain.delete(account) }
        var addition = query
        addition[kSecValueData as String] = value
        addition[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        XCTAssertEqual(SecItemAdd(addition as CFDictionary, nil), errSecSuccess)
        XCTAssertEqual(try VaultKeychain.read(account), "public-migration-fixture")
        var migrated = query
        migrated[kSecAttrAccessGroup as String] = shared
        migrated[kSecReturnData as String] = true
        var found: CFTypeRef?
        XCTAssertEqual(SecItemCopyMatching(migrated as CFDictionary, &found), errSecSuccess)
        XCTAssertEqual(found as? Data, value)
        XCTAssertEqual(SecItemCopyMatching(query as CFDictionary, nil), errSecItemNotFound)
        try VaultKeychain.delete(account)
        XCTAssertEqual(SecItemCopyMatching(migrated as CFDictionary, nil), errSecItemNotFound)
        XCTAssertEqual(SecItemCopyMatching(query as CFDictionary, nil), errSecItemNotFound)
    }
}
