import XCTest
import BitwardenSdk
import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif
@testable import Vault

@MainActor final class SyncTests: XCTestCase {
    private static let itemID = "00000000-0000-0000-0000-000000000081"
    private var directory: URL!
    private var recovery: VaultWriteRecovery!
    private var disk: EncryptedVault?
    private var vault: VaultSession!
    private var persisted = 0
    private var server: Data!
    private var revision: Int64 = 1
    private var reads = 0
    private var refreshes = 0
    private var notifications: NotificationFixture!
    private let suite = "fixture.sync.\(UUID())"
    private var preferences: UserDefaults!
    private var localPreferences: UserDefaults!
    private var indexCleared: XCTestExpectation?
    private var failIndexCleanup = false
    private var keychain = ["refreshToken": "public-refresh", "unlockKey": "public-biometric"]
    private var failRead = false
    private var keychainLocked = false
    private var failCache = false
    private var failToken = false
    private var failedDelete: String?
    private var coversLegacyGroup = true
    private var suggestionEvents: [String] = []
    private var suggestionIDs: [String] = []
    private var store: VaultCredentials {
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
    private func session(_ scope: VaultReadScope = .fullVault, limit: Int = VaultPendingStore.defaultLimit,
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
    private var markers: VaultRevocations { VaultRevocations(directory: directory) }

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
    private func cache(_ raw: Data) -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: raw, syncedAt: .now)
    }
    private func changedServer() throws -> Data {
        var root = try JSONSerialization.jsonObject(with: server!) as! [String: Any]
        var ciphers = root["ciphers"] as! [[String: Any]]
        ciphers[0]["favorite"] = true; ciphers[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        root["ciphers"] = ciphers
        return try JSONSerialization.data(withJSONObject: root)
    }
    func testEquivalentSyncPreservesAuthorizationAndProviderReceipts() async throws {
        let original = try XCTUnwrap(vault.cache)
        let receipt = try XCTUnwrap(vault.providerReceipt(itemID: Self.itemID))
        let item = try XCTUnwrap(vault.items.first)
        let access = vault.accessRevision
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: server) as? [String: Any])
        var profile = try XCTUnwrap(root["profile"] as? [String: Any])
        profile["avatarColor"] = "#00ff00"
        root["profile"] = profile
        let serialized = try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys, .prettyPrinted])
        XCTAssertNotEqual(serialized, original.sync)
        for payload in [original.sync, serialized] {
            server = payload
            let previous = try XCTUnwrap(disk).syncedAt
            revision += 1
            let outcome = await vault.sync(automatic: true)
            XCTAssertEqual(outcome, .adopted)
            XCTAssertEqual(vault.accessRevision, access)
            XCTAssertEqual(vault.items.first?.presentationID, item.presentationID)
            XCTAssertTrue(vault.canReveal(item))
            XCTAssertTrue(vault.acceptsProviderReceipt(receipt))
            XCTAssertGreaterThan(try XCTUnwrap(disk).syncedAt, previous)
            XCTAssertEqual(vault.cache, disk)
            let next = await vault.sync(automatic: true)
            XCTAssertEqual(next, .unchanged)
        }
        XCTAssertEqual(persisted, 2)
        XCTAssertEqual(reads, 2)
    }

    func testUnreadableResponseInvalidatesOffersButOfflinePollDoesNot() async throws {
        let access = vault.accessRevision
        let handler = SyncProtocol.handler
        SyncProtocol.handler = { _ in throw URLError(.notConnectedToInternet) }
        await vault.sync()
        XCTAssertEqual(vault.accessRevision, access)
        SyncProtocol.handler = handler
        server = Data("invalid".utf8)
        await vault.sync()
        XCTAssertNotEqual(vault.accessRevision, access)
        XCTAssertNotEqual(disk?.sync, server)
    }

    func testEquivalentSyncCannotKeepLocallyReplacedDecryptedState() async throws {
        vault.items = []
        let revision = vault.accessRevision
        await vault.sync()
        XCTAssertNotEqual(vault.accessRevision, revision)
        XCTAssertEqual(vault.items.first?.id, Self.itemID)
    }

    func testEquivalenceRejectsAmbiguousAndUnknownWireChanges() throws {
        let source = #"{"profile":{"id":"a"},"ciphers":[],"future":1}"#
        let base = cache(Data(source.utf8))
        for value in ["true", "1.0", "1e0", "null", "2", #"0,"future":1"#, #"1,"future":0"#] {
            let other = source.replacingOccurrences(of: ":1}", with: ":" + value + "}")
            XCTAssertFalse(base.equivalentForSync(to: cache(Data(other.utf8))), value)
        }
        var other = base
        other.epoch = UUID()
        XCTAssertFalse(base.equivalentForSync(to: other))
    }

    func testEquivalentCommitSupersedesOutstandingDurableRead() async throws {
        let url = directory.appendingPathComponent("superseded.json")
        let initial = try XCTUnwrap(disk)
        try VaultStorage.save(initial, to: url)
        weak var checking: VaultSession?
        let reader = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {},
            recovery: recovery, apiFactory: { try VaultAPI(server: $0, protocolClasses: [SyncProtocol.self]) },
            loadCache: { try VaultStorage.loadSharedWithoutMigration(from: url) }, snapshotURL: url,
            persistCache: { updated in
                // Queue a check against the first inode, then replace it again
                // before the main actor can process the read's completion.
                try VaultStorage.save(initial, to: url)
                checking?.checkForDurableChanges()
                try VaultStorage.save(updated, to: url)
            }, credentials: store, localPreferences: nil)
        checking = reader
        await reader.unlock(password: TEST_PASSWORD)
        let revision = reader.accessRevision
        let outcome = await reader.sync()
        XCTAssertEqual(outcome, .adopted)
        for _ in 0..<100 where reader.checkingSnapshot { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertFalse(reader.checkingSnapshot)
        XCTAssertEqual(reader.accessRevision, revision)
        XCTAssertTrue(reader.canReleaseCredentials())
        try VaultStorage.save(cache(try changedServer()), to: url)
        reader.checkForDurableChanges()
        for _ in 0..<100 where reader.isUnlocked { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertFalse(reader.isUnlocked)
    }

    func testAutomaticRevisionChecksAvoidRepeatedDownloadsAndManualForcesRefresh() async throws {
        await vault.sync(automatic: true)
        XCTAssertEqual(reads, 1); XCTAssertEqual(refreshes, 1); XCTAssertEqual(persisted, 1)
        await vault.sync(automatic: true)
        XCTAssertEqual(reads, 1); XCTAssertEqual(refreshes, 1); XCTAssertNotNil(vault.lastSyncCheck)
        server = try changedServer(); revision = 2
        await vault.sync(automatic: true)
        XCTAssertEqual(reads, 2); XCTAssertTrue(vault.items.first?.favorite == true)
        await vault.sync(); XCTAssertEqual(reads, 3)
        XCTAssertFalse(vault.busy); XCTAssertFalse(vault.isSyncing)
        XCTAssertFalse(String(decoding: disk!.sync, as: UTF8.self).contains("public-password"))
    }
    func testOfflineAndTransientFailuresKeepCacheAndRecover() async throws {
        let initial = disk!.sync
        SyncProtocol.handler = { _ in throw URLError(.notConnectedToInternet) }
        await vault.sync(automatic: true)
        XCTAssertEqual(vault.syncIssue, .offline); XCTAssertTrue(vault.isUnlocked)
        XCTAssertEqual(vault.items.first?.password, "public-password"); XCTAssertEqual(disk!.sync, initial)
        XCTAssertNil(vault.error)
        for status in [400, 403, 500, 503] {
            SyncProtocol.handler = { _ in (status, Data("Never show this server error".utf8)) }
            await vault.sync()
            XCTAssertTrue(vault.isUnlocked); XCTAssertFalse(markers.blocked(disk!))
            XCTAssertNotNil(keychain["unlockKey"])
        }
        SyncProtocol.handler = { [self] request in
            request.url?.path == "/identity/connect/token" ? (200, Data(#"{"access_token":"public-token"}"#.utf8)) : (200, server)
        }
        await vault.sync(); XCTAssertNil(vault.syncIssue); XCTAssertEqual(persisted, 1)
    }
    func testLegacyMigrationAndMismatchedBindingNeverReachNetwork() async throws {
        let saved = try XCTUnwrap(disk)
        XCTAssertEqual(try store.refreshToken(for: saved), "public-refresh")
        let migrated = try XCTUnwrap(keychain["refreshToken"])
        XCTAssertTrue(migrated.contains("offline.invalid"))
        XCTAssertEqual(try store.refreshToken(for: saved), "public-refresh")
        XCTAssertEqual(keychain["refreshToken"], migrated)
        SyncProtocol.handler = { _ in XCTFail("Unbound credentials must not leave the device"); throw CancellationError() }
        for change in ["server", "email", "id", "epoch", "malformed"] {
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(saved)) as? [String: Any])
            switch change {
            case "server": object["server"] = "https://other.invalid"
            case "email": object["email"] = "another@example.invalid"
            case "id":
                var body = try XCTUnwrap(JSONSerialization.jsonObject(with: saved.sync) as? [String: Any])
                body["profile"] = ["id": UUID().uuidString]
                object["sync"] = try JSONSerialization.data(withJSONObject: body).base64EncodedString()
            case "epoch": object["epoch"] = UUID().uuidString
            default: break
            }
            let other = try JSONDecoder().decode(EncryptedVault.self, from: JSONSerialization.data(withJSONObject: object))
            if change == "malformed" { keychain["refreshToken"] = "{\"binding\":" }
            else { try store.store("another-token", for: other) }
            await vault.sync()
            XCTAssertEqual(vault.syncIssue, .signInRequired, change)
            XCTAssertTrue(vault.isUnlocked)
        }
    }

    private func acceptLogin() {
        SyncProtocol.handler = { [self] request in
            switch request.url?.path {
            case "/identity/accounts/prelogin": return (200, try JSONEncoder().encode(cache(server).kdf))
            case "/identity/connect/token":
                return (200, try JSONSerialization.data(withJSONObject: ["access_token": "fixture",
                    "refresh_token": "rotated", "Key": MASTER_KEY_WRAPPED_USER_KEY, "PrivateKey": PRIVATE_KEY]))
            default: return (200, server)
            }
        }
    }

    private func seedAccountMetadata(_ saved: EncryptedVault) {
        preferences.set(saved.server, forKey: "vault.server")
        preferences.set(saved.email, forKey: "vault.email")
    }

    private func assertAccountMetadataCleared() {
        XCTAssertNil(preferences.object(forKey: "vault.server"))
        XCTAssertNil(preferences.object(forKey: "vault.email"))
        #if os(macOS)
        XCTAssertNil(vault.savedServer)
        XCTAssertNil(vault.savedEmail)
        #endif
    }

    private func abandonedStage() throws -> URL {
        let stage = directory.appendingPathComponent(".pending-\(UUID())")
        let ops = stage.appendingPathComponent("ops")
        try FileManager.default.createDirectory(at: ops, withIntermediateDirectories: true)
        try server.write(to: ops.appendingPathComponent("\(UUID()).json"))
        return stage
    }

    func testMigrationAndSignOutRemoveOnlyAbandonedPendingStages() async throws {
        let files = FileManager.default
        let sibling = directory.appendingPathComponent(".pending-other")
        try files.createDirectory(at: sibling, withIntermediateDirectories: false)
        let link = directory.appendingPathComponent(".pending-\(UUID())")
        try files.createSymbolicLink(at: link, withDestinationURL: sibling)
        let first = try abandonedStage()
        XCTAssertNil(try VaultPendingStore(directory: directory).load())
        XCTAssertTrue(files.fileExists(atPath: first.path))
        vault.lock(); await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
        XCTAssertFalse(files.fileExists(atPath: first.path))

        let second = try abandonedStage()
        await vault.signOut()
        XCTAssertNil(disk)
        XCTAssertFalse(files.fileExists(atPath: second.path))
        XCTAssertTrue(files.fileExists(atPath: link.path))
        XCTAssertTrue(files.fileExists(atPath: sibling.path))
    }

    func testDirectReplacementClearsAutoFillForEachAccountIdentityChange() async throws {
        let original = try XCTUnwrap(disk)
        let sites = ["login.example.com"]
        let otherID = Data(#"{"profile":{"id":"00000000-0000-0000-0000-000000000002"},"ciphers":[]}"#.utf8)
        acceptLogin()
        for (oldServer, oldEmail, oldSync) in [
            ("https://previous.invalid", original.email, original.sync),
            (original.server, "previous@example.com", original.sync),
            (original.server, original.email, otherID)
        ] {
            vault.lock()
            disk = EncryptedVault(version: 1, server: oldServer, email: oldEmail, kdf: original.kdf,
                encryptedKey: original.encryptedKey, encryptedPrivateKey: original.encryptedPrivateKey,
                sync: oldSync, syncedAt: .now)
            vault = session()
            seedAccountMetadata(try XCTUnwrap(disk))
            WebsiteLoginPreference.remember(Self.itemID, services: sites, in: preferences)
            RecentPasswordSelection.remember(Self.itemID, services: sites, defaults: localPreferences)
            let epoch = preferences.string(forKey: "recentPasswordSelection.epoch")
            let stage = try abandonedStage()
            await vault.login(server: original.server, email: original.email, password: TEST_PASSWORD, code: "", provider: 0)
            XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
            XCTAssertFalse(FileManager.default.fileExists(atPath: stage.path))
            XCTAssertNil(WebsiteLoginPreference.preferredID(services: sites, in: preferences))
            XCTAssertNil(RecentPasswordSelection.read(services: sites, defaults: localPreferences))
            XCTAssertNotEqual(try XCTUnwrap(preferences.string(forKey: "recentPasswordSelection.epoch")), epoch)
            #if os(macOS)
            XCTAssertEqual(preferences.string(forKey: "vault.server"), original.server)
            XCTAssertEqual(preferences.string(forKey: "vault.email"), original.email)
            #else
            assertAccountMetadataCleared()
            #endif
        }
    }

    func testSameAccountLoginPreservesAutoFillAcrossCredentialEpochs() async throws {
        let sites = ["login.example.com"]
        vault.lock()
        acceptLogin()
        RecentPasswordSelection.invalidate(in: preferences)
        let epoch = try XCTUnwrap(preferences.string(forKey: "recentPasswordSelection.epoch"))
        WebsiteLoginPreference.remember(Self.itemID, services: sites, in: preferences)
        RecentPasswordSelection.remember(Self.itemID, services: sites, defaults: localPreferences)
        await vault.login(server: "https://OFFLINE.invalid:443/", email: TEST_EMAIL.uppercased(),
                          password: TEST_PASSWORD, code: "", provider: 0)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
        XCTAssertNotNil(disk?.epoch)
        XCTAssertEqual(preferences.string(forKey: "recentPasswordSelection.epoch"), epoch)
        XCTAssertEqual(WebsiteLoginPreference.preferredID(services: sites, in: preferences), Self.itemID)
        XCTAssertEqual(RecentPasswordSelection.read(services: sites, defaults: localPreferences), Self.itemID)
    }

    func testInterruptedReplacementOnEitherSideOfCacheCommit() async throws {
        let old = try XCTUnwrap(disk)
        let previous = try XCTUnwrap(keychain["refreshToken"])
        vault.lock()
        acceptLogin()
        seedAccountMetadata(old)
        failCache = true
        await vault.login(server: "https://next.invalid", email: TEST_EMAIL, password: TEST_PASSWORD, code: "", provider: 0)
        XCTAssertEqual(disk?.server, old.server); XCTAssertEqual(previous, keychain["refreshToken"])
        XCTAssertEqual(preferences.string(forKey: "vault.server"), old.server)
        failCache = false; failToken = true
        await vault.login(server: "https://next.invalid", email: TEST_EMAIL, password: TEST_PASSWORD, code: "", provider: 0)
        let next = try XCTUnwrap(disk)
        XCTAssertEqual(next.server, "https://next.invalid"); XCTAssertNotNil(next.epoch)
        assertAccountMetadataCleared()
        XCTAssertEqual(keychain["refreshToken"], previous)
        SyncProtocol.handler = { _ in XCTFail("No refresh to the replacement server"); throw CancellationError() }
        vault = session()
        await vault.unlock(password: TEST_PASSWORD)
        await vault.sync()
        XCTAssertEqual(vault.syncIssue, .signInRequired)
        XCTAssertThrowsError(try store.refreshToken(for: next))
    }

    func testUnreadableRevocationStateBlocksUnlockWithoutErasingData() async throws {
        let saved = try XCTUnwrap(disk)
        try markers.revoke(saved)
        let file = try XCTUnwrap(FileManager.default.contentsOfDirectory(at: directory,
            includingPropertiesForKeys: nil).first { $0.lastPathComponent.hasPrefix("revoked-") })
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createDirectory(at: file, withIntermediateDirectories: false)
        XCTAssertThrowsError(try markers.isMarked(saved))
        let previous = keychain
        let other = session()
        let unlocked = await other.unlock(password: TEST_PASSWORD)
        XCTAssertFalse(unlocked)
        XCTAssertEqual(keychain, previous)
        XCTAssertEqual(disk?.sync, saved.sync)
    }

    func testConfirmedRefresh401ClearsMetadataAndRetriesFailedIndexRemovalOnActivation() async throws {
        let saved = try XCTUnwrap(disk)
        seedAccountMetadata(saved)
        let sites = ["https://login.example.com"]
        WebsiteLoginPreference.remember(Self.itemID, services: sites, in: preferences)
        RecentPasswordSelection.remember(Self.itemID, services: sites, defaults: localPreferences)
        XCTAssertEqual(WebsiteLoginPreference.preferredID(services: sites, in: preferences), Self.itemID)
        XCTAssertEqual(RecentPasswordSelection.read(services: sites, defaults: localPreferences), Self.itemID)
        let failed = expectation(description: "Locked store refused removal")
        failIndexCleanup = true
        indexCleared = failed
        SyncProtocol.handler = { _ in (401, Data()) }
        await vault.sync()
        XCTAssertFalse(vault.isUnlocked); XCTAssertNil(disk); XCTAssertTrue(keychain.isEmpty)
        XCTAssertTrue(markers.blocked(saved)); XCTAssertEqual(vault.syncIssue, .signInRequired)
        assertAccountMetadataCleared()
        XCTAssertNil(WebsiteLoginPreference.preferredID(services: sites, in: preferences))
        XCTAssertNil(RecentPasswordSelection.read(services: sites, defaults: localPreferences))
        await fulfillment(of: [failed], timeout: 2)
        XCTAssertNotNil(preferences.string(forKey: AutoFillIndex.pendingCleanupKey))

        let retried = expectation(description: "Next activation removed suggestions")
        failIndexCleanup = false
        indexCleared = retried
        vault.retryPendingIndexCleanup()
        await fulfillment(of: [retried], timeout: 2)
        XCTAssertNil(preferences.object(forKey: AutoFillIndex.pendingCleanupKey))
    }

    func testRevocationWhileCacheIsProtectedRetriesCleanupOnLaunch() async throws {
        let saved = try XCTUnwrap(disk)
        seedAccountMetadata(saved)
        SyncProtocol.handler = { [self] _ in failRead = true; return (401, Data()) }
        await vault.sync()
        XCTAssertTrue(keychain.isEmpty)
        XCTAssertTrue(markers.blocked(saved))
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertNotNil(disk)
        assertAccountMetadataCleared()
        failRead = false
        seedAccountMetadata(saved) // Simulate an older process leaving the hints behind.
        let relaunched = session()
        XCTAssertNil(disk)
        XCTAssertEqual(relaunched.syncIssue, .signInRequired)
        assertAccountMetadataCleared()
    }

    private func lockDuringRefresh(status: Int?) async throws {
        vault.lock()
        let ready = expectation(description: "Refresh reached its cancellation point")
        vault = session(receivedStatus: { received in
            XCTAssertEqual(received, status)
            ready.fulfill()
        })
        await vault.unlock(password: TEST_PASSWORD)
        SyncProtocol.holdBodyOpen = true
        SyncProtocol.handler = { request in
            XCTAssertEqual(request.url?.path, "/identity/connect/token")
            guard let status else { ready.fulfill(); return nil }
            // Enough data for URLSession to dispatch headers without waiting for
            // EOF. Even a parseable prefix is not a complete 400 response.
            return (status, Data(#"{"error":"invalid_grant"}"#.utf8) + Data(repeating: 32, count: 16_384))
        }
        let sync = Task { await vault.sync() }
        await fulfillment(of: [ready], timeout: 3)
        XCTAssertTrue(vault.isSyncing)
        vault.lock()
        // The rotation outlives the lock. Simulate the connection breaking
        // before a complete reply, independently of UI task cancellation.
        let held = try XCTUnwrap(SyncProtocol.held)
        held.client?.urlProtocol(held, didFailWithError: URLError(.networkConnectionLost))
        SyncProtocol.held = nil
        _ = await sync.value
        XCTAssertFalse(vault.isUnlocked)
    }

    func testLockCancellingRefreshBodyAfter401HeadersStillRevokes() async throws {
        let saved = try XCTUnwrap(disk)
        try await lockDuringRefresh(status: 401)
        XCTAssertTrue(try markers.isMarked(saved))
        XCTAssertTrue(keychain.isEmpty)
        XCTAssertNil(disk)
        disk = saved
        let relaunched = session()
        let unlocked = await relaunched.unlock(password: TEST_PASSWORD)
        XCTAssertFalse(unlocked)
        XCTAssertEqual(relaunched.syncIssue, .signInRequired)
    }

    func testLockBeforeRefreshHeadersOrDuring400BodyDoesNotRevoke() async throws {
        let saved = try XCTUnwrap(disk)
        for status in [nil, 400] as [Int?] {
            try await lockDuringRefresh(status: status)
            XCTAssertFalse(try markers.isMarked(saved))
            XCTAssertEqual(try store.refreshToken(for: saved), "public-refresh")
            XCTAssertNotNil(keychain["unlockKey"])
            XCTAssertEqual(disk, saved)
            let relaunched = session()
            await relaunched.unlock(password: TEST_PASSWORD)
            XCTAssertTrue(relaunched.isUnlocked)
            relaunched.lock()
        }
    }

    func testConcurrentSessionsSerializeSingleUseRefreshAndAdoptTheSameSnapshot() async throws {
        let other = session()
        await other.unlock(password: TEST_PASSWORD)
        let epoch = try XCTUnwrap(markers.state()?.epoch)
        let started = expectation(description: "First exchange reached the server")
        server = try changedServer()
        var submitted: [String] = []
        var valid = "public-refresh"
        SyncProtocol.holdBodyOpen = true
        SyncProtocol.handler = { [self] request in
            guard request.url?.path == "/identity/connect/token" else { return (200, server) }
            let body = String(decoding: try SyncProtocol.body(request), as: UTF8.self)
            let token = URLComponents(string: "?\(body)")?.queryItems?.first { $0.name == "refresh_token" }?.value ?? ""
            submitted.append(token)
            guard token == valid else { return (400, Data(#"{"error":"invalid_grant"}"#.utf8)) }
            valid = "rotated-\(submitted.count)"
            if submitted.count == 1 { started.fulfill() }
            let json = #"{"access_token":"access","refresh_token":"\#(valid)"}"#
            return (200, Data((submitted.count == 1 ? String(json.dropLast()) : json).utf8))
        }
        let first = Task { await vault.sync() }
        await fulfillment(of: [started], timeout: 3)
        let held = try XCTUnwrap(SyncProtocol.held)
        SyncProtocol.holdBodyOpen = false
        let second = Task { await other.sync() }
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertTrue(other.isSyncing)
        XCTAssertEqual(submitted, ["public-refresh"])
        held.client?.urlProtocol(held, didLoad: Data("}".utf8))
        held.client?.urlProtocolDidFinishLoading(held)
        SyncProtocol.held = nil
        _ = await first.value
        _ = await second.value
        XCTAssertEqual(submitted, ["public-refresh", "rotated-1"])
        XCTAssertEqual(try store.refreshToken(for: XCTUnwrap(disk)), "rotated-2")
        XCTAssertEqual(try markers.state()?.epoch, epoch)
        for reader in [try XCTUnwrap(vault), other] {
            XCTAssertTrue(reader.isUnlocked)
            XCTAssertTrue(reader.canReleaseCredentials())
            XCTAssertEqual(reader.cache?.sync, server)
            XCTAssertNotNil(reader.lastSyncCheck)
            XCTAssertNil(reader.syncIssue)
        }
    }

    func testCredentialLockWaitIsBoundedAndCancellable() async throws {
        let url = directory.appendingPathComponent("credentials.lock")
        let holder = open(url.path, O_RDWR | O_CREAT, S_IRUSR | S_IWUSR)
        guard holder >= 0 else { return XCTFail("Could not open fixture lock") }
        defer { close(holder) }
        XCTAssertEqual(flock(holder, LOCK_EX | LOCK_NB), 0)
        let start = ContinuousClock.now
        let waiting = Task {
            try await recovery.withCredentials(timeout: .milliseconds(150)) { XCTFail("Entered locked section") }
        }
        try await Task.sleep(for: .milliseconds(20))
        let resumed = ContinuousClock.now
        do { try await waiting.value; XCTFail("Expected timeout") }
        catch let error as VaultError { XCTAssertTrue(error.localizedDescription.contains("updating credentials")) }
        XCTAssertLessThan(resumed, start + .milliseconds(150))
        XCTAssertGreaterThanOrEqual(ContinuousClock.now - start, .milliseconds(140))
        XCTAssertLessThan(ContinuousClock.now - start, .seconds(2))

        let cancelled = Task {
            try await recovery.withCredentials { XCTFail("Entered cancelled section") }
        }
        try await Task.sleep(for: .milliseconds(20))
        cancelled.cancel()
        do { try await cancelled.value; XCTFail("Expected cancellation") }
        catch is CancellationError {}
        XCTAssertThrowsError(try recovery.withCredentialsIfAvailable {})
        XCTAssertEqual(flock(holder, LOCK_UN), 0)
        try await recovery.withCredentials {
            XCTAssertThrowsError(try recovery.withCredentialsIfAvailable {})
        }
    }

    func testRefreshWaitTimesOutWithoutBlockingCredentialLock() async throws {
        let binding = try VaultBinding(XCTUnwrap(disk))
        let lease = try await recovery.acquireRefresh(for: binding)
        defer { lease.release() }
        try await recovery.withCredentials {}
        do {
            _ = try await recovery.acquireRefresh(for: binding, timeout: .zero)
            XCTFail("Second session entered an active refresh")
        } catch is VaultError {}
    }

    func testLockCommitsConfirmedRotationButDiscardsAccessToken() async throws {
        let saved = try XCTUnwrap(disk)
        let before = try XCTUnwrap(markers.state())
        // A foreground write owns its API independently of the sync loop.
        SyncProtocol.handler = { [self] request in
            XCTAssertEqual(request.url?.path, "/identity/connect/token")
            vault.lock()
            return (200, Data(#"{"access_token":"discard-me","refresh_token":"rotated"}"#.utf8))
        }
        let completed = await vault.saveLogin(LoginDraft(), itemID: nil, revision: nil)
        XCTAssertFalse(completed)
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertTrue(vault.items.isEmpty)
        XCTAssertNil(vault.error)
        XCTAssertEqual(disk, saved)
        XCTAssertEqual(try store.refreshToken(for: saved), "rotated")
        XCTAssertEqual(try markers.state()?.epoch, before.epoch)
        XCTAssertNotEqual(try markers.state()?.refreshRevision, before.refreshRevision)
        // Reopening the same object must require a new access token.
        SyncProtocol.handler = { [self] request in
            if request.url?.path == "/identity/connect/token" {
                refreshes += 1
                return (200, Data(#"{"access_token":"fresh"}"#.utf8))
            }
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer fresh")
            return (200, server)
        }
        await vault.unlock(password: TEST_PASSWORD)
        await vault.sync()
        XCTAssertEqual(refreshes, 1)
        XCTAssertEqual(persisted, 1)
    }

    func testAutomaticRefreshSurvivesLockOrPreemptionDuringSuccessfulBody() async throws {
        for lock in [false, true] {
            vault.lock()
            let saved = try XCTUnwrap(disk)
            try store.store("public-refresh", for: saved)
            let headers = expectation(description: "Successful refresh response started")
            headers.assertForOverFulfill = false
            vault = session(receivedStatus: { status in
                if status == 200 { headers.fulfill() }
            })
            await vault.unlock(password: TEST_PASSWORD)
            SyncProtocol.holdBodyOpen = true
            SyncProtocol.handler = { request in
                XCTAssertEqual(request.url?.path, "/identity/connect/token")
                return (200, Data(repeating: 32, count: 16_384) + Data(#"{"access_token":"discard","refresh_token":"rotated""#.utf8))
            }
            let sync = Task { await vault.sync(automatic: true) }
            await fulfillment(of: [headers], timeout: 3)
            let held = try XCTUnwrap(SyncProtocol.held)
            if lock { vault.lock() } else { vault.busy = true }
            sync.cancel()
            held.client?.urlProtocol(held, didLoad: Data("}".utf8))
            held.client?.urlProtocolDidFinishLoading(held)
            _ = await sync.value
            SyncProtocol.holdBodyOpen = false
            SyncProtocol.held = nil
            XCTAssertEqual(try store.refreshToken(for: saved), "rotated")
            XCTAssertFalse(markers.blocked(saved))
            XCTAssertEqual(vault.isUnlocked, !lock)
            vault.busy = false
            if lock { await vault.unlock(password: TEST_PASSWORD) }
            // No access token from the cancelled sync may be reused.
            var calls = 0
            SyncProtocol.handler = { [self] request in
                if request.url?.path == "/identity/connect/token" {
                    calls += 1
                    XCTAssertTrue(String(decoding: try SyncProtocol.body(request), as: UTF8.self).contains("refresh_token=rotated"))
                    return (200, Data(#"{"access_token":"fresh"}"#.utf8))
                }
                XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer fresh")
                return (200, server)
            }
            await vault.sync()
            XCTAssertEqual(calls, 1)
            XCTAssertTrue(vault.isUnlocked)
            XCTAssertFalse(markers.blocked(saved))
        }
    }

    func testReunlockDuringRotationWaitsForPersistenceAndGetsNewAccessToken() async throws {
        let submitted = expectation(description: "Old session submitted its refresh")
        SyncProtocol.holdBodyOpen = true
        SyncProtocol.handler = { _ in
            submitted.fulfill()
            return (200, Data(#"{"access_token":"discard","refresh_token":"rotated""#.utf8))
        }
        let first = Task { await vault.sync(automatic: true) }
        await fulfillment(of: [submitted], timeout: 3)
        let held = try XCTUnwrap(SyncProtocol.held)
        vault.lock()
        await vault.unlock(password: TEST_PASSWORD)
        SyncProtocol.holdBodyOpen = false
        SyncProtocol.held = nil
        var tokens = 0
        SyncProtocol.handler = { [self] request in
            if request.url?.path == "/identity/connect/token" {
                tokens += 1
                XCTAssertTrue(String(decoding: try SyncProtocol.body(request), as: UTF8.self).contains("refresh_token=rotated"))
                return (200, Data(#"{"access_token":"fresh"}"#.utf8))
            }
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer fresh")
            return (200, server)
        }
        let second = Task { await vault.sync() }
        for _ in 0..<100 where !vault.isSyncing { await Task.yield() }
        XCTAssertTrue(vault.isSyncing)
        held.client?.urlProtocol(held, didLoad: Data("}".utf8))
        held.client?.urlProtocolDidFinishLoading(held)
        _ = await first.value
        _ = await second.value
        XCTAssertEqual(tokens, 1)
        XCTAssertTrue(vault.isUnlocked)
        XCTAssertNil(vault.syncIssue)
    }

    func testAutomaticRefreshCommitsRotationWhenLockedBeforeHeaders() async throws {
        let saved = try XCTUnwrap(disk)
        SyncProtocol.handler = { [self] request in
            XCTAssertEqual(request.url?.path, "/identity/connect/token")
            vault.lock()
            return (200, Data(#"{"access_token":"discard","refresh_token":"rotated"}"#.utf8))
        }
        await vault.sync(automatic: true)
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertEqual(try store.refreshToken(for: saved), "rotated")
        XCTAssertFalse(markers.blocked(saved))
    }

    func testLateRotationCannotOverwriteChangedDurableCredentials() async throws {
        let original = try XCTUnwrap(disk)
        for change in ["binding", "epoch", "token", "revision"] {
            disk = original
            try store.store("submitted", for: original)
            vault = session()
            await vault.unlock(password: TEST_PASSWORD)
            let before = try XCTUnwrap(markers.state())
            SyncProtocol.handler = { [self] _ in
                vault.lock()
                var state = before
                switch change {
                case "binding": disk?.epoch = UUID()
                case "epoch": state.epoch = UUID()
                case "token": try store.store("newer", for: original)
                default: state.refreshRevision = UUID()
                }
                try markers.save(state)
                return (200, Data(#"{"access_token":"discard-me","refresh_token":"stale"}"#.utf8))
            }
            _ = await vault.saveLogin(LoginDraft(), itemID: nil, revision: nil)
            XCTAssertEqual(try store.refreshToken(for: original), change == "token" ? "newer" : "submitted", change)
            XCTAssertFalse(vault.isUnlocked)
        }
    }

    func testConfirmedRejectionAfterLockRevokesAndNotifiesOtherProviders() async throws {
        let saved = try XCTUnwrap(disk)
        let provider = session(.autoFill(recordID: nil))
        await provider.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(provider.isUnlocked)
        let notified = expectation(description: "Another process checks the durable marker")
        provider.unlockStateChanged = { [weak provider] in
            if provider?.isUnlocked == false { notified.fulfill() }
        }
        // An ordinary save owns its API independently of the background sync loop.
        SyncProtocol.handler = { [self] request in
            XCTAssertEqual(request.url?.path, "/identity/connect/token")
            vault.lock()
            return (400, Data(#"{"error":"invalid_grant"}"#.utf8))
        }
        _ = await vault.saveLogin(LoginDraft(), itemID: nil, revision: nil)
        XCTAssertTrue(try markers.isMarked(saved))
        XCTAssertTrue(keychain.isEmpty)
        XCTAssertNil(disk)
        await fulfillment(of: [notified], timeout: 2)
        XCTAssertFalse(provider.isUnlocked)
        disk = saved // A retained cache must not become an offline back door.
        let relaunched = session()
        let unlocked = await relaunched.unlock(password: TEST_PASSWORD)
        XCTAssertFalse(unlocked)
        XCTAssertEqual(relaunched.syncIssue, .signInRequired)
    }

    func testRejectionAfterLockCannotRevokeRotatedTokenOrReplacedAccount() async throws {
        let original = try XCTUnwrap(disk)
        for change in ["rotation", "epoch", "account"] {
            var next = original
            if change == "epoch" { next.epoch = UUID() }
            if change == "account" {
                next = EncryptedVault(version: 1, server: "https://replacement.invalid", email: original.email,
                    kdf: original.kdf, encryptedKey: original.encryptedKey, encryptedPrivateKey: original.encryptedPrivateKey,
                    sync: original.sync, syncedAt: .now, epoch: UUID())
            }
            SyncProtocol.handler = { [self] _ in
                vault.lock()
                disk = next
                try store.store("rotated", for: next)
                return (401, Data())
            }
            _ = await vault.saveLogin(LoginDraft(), itemID: nil, revision: nil)
            XCTAssertFalse(try markers.isMarked(original))
            XCTAssertFalse(try markers.isMarked(next))
            XCTAssertEqual(try store.refreshToken(for: next), "rotated")
            XCTAssertNotNil(keychain["unlockKey"])
            vault = session()
            await vault.unlock(password: TEST_PASSWORD)
            XCTAssertTrue(vault.canReleaseCredentials())
        }
    }

    func testStaleRejectionAfterRotationWithLockedKeychainDoesNotRevoke() async throws {
        let saved = try XCTUnwrap(disk)
        let before = try XCTUnwrap(markers.state())
        SyncProtocol.handler = { [self] request in
            if request.url?.path == "/identity/connect/token" {
                return (200, Data(#"{"access_token":"access","refresh_token":"rotated"}"#.utf8))
            }
            return (200, server)
        }
        await vault.sync()
        let current = try XCTUnwrap(markers.state())
        XCTAssertNotEqual(current.refreshRevision, before.refreshRevision)
        XCTAssertEqual(current.epoch, before.epoch)
        // Simulate the same interleaving with the rotation committed while a
        // previous request is still in flight and protected data then locks.
        try markers.save(before)
        try store.store("previous", for: saved)
        SyncProtocol.handler = { [self] _ in
            try store.store("rotated", for: saved)
            try markers.save(current)
            keychainLocked = true
            vault.lock()
            return (401, Data())
        }
        _ = await vault.saveLogin(LoginDraft(), itemID: nil, revision: nil)
        keychainLocked = false
        XCTAssertFalse(try markers.isMarked(saved))
        XCTAssertEqual(try store.refreshToken(for: saved), "rotated")
    }

    func testProviderDeniesCompletionOnSignOutEvenIfCacheStillExists() async throws {
        let provider = session(.autoFill(recordID: nil))
        await provider.unlock(password: TEST_PASSWORD)
        let receipt = try XCTUnwrap(provider.providerReceipt())
        XCTAssertTrue(provider.acceptsProviderReceipt(receipt))
        let services = ["https://login.example.com"]
        XCTAssertEqual(provider.autoFillLogin(id: Self.itemID, services: services)?.password, "public-password")
        XCTAssertNotNil(try provider.verificationCode(itemID: Self.itemID, at: .now))
        await vault.signOut(clearLocalData: {
            XCTAssertNotNil(self.disk)
            XCTAssertNil(provider.autoFillLogin(id: Self.itemID, services: services))
            XCTAssertNil(try provider.verificationCode(itemID: Self.itemID, at: .now))
            XCTAssertFalse(provider.canReleaseCredentials())
            XCTAssertFalse(provider.acceptsProviderReceipt(receipt))
            XCTAssertTrue(provider.items.isEmpty)
            self.disk = nil
        })
        XCTAssertFalse(provider.isUnlocked)
    }

    func testProviderRejectsMissingUnreadableOrReplacedCacheAndEpoch() async throws {
        let original = try XCTUnwrap(disk)
        for change in ["missing", "unreadable", "credential epoch", "account", "session epoch"] {
            let provider = session(.autoFill(recordID: nil))
            await provider.unlock(password: TEST_PASSWORD)
            let receipt = try XCTUnwrap(provider.providerReceipt())
            switch change {
            case "missing": disk = nil
            case "unreadable": failRead = true
            case "credential epoch": disk?.epoch = UUID()
            case "account":
                var body = try XCTUnwrap(JSONSerialization.jsonObject(with: server!) as? [String: Any])
                body["profile"] = ["id": UUID().uuidString]
                disk = cache(try JSONSerialization.data(withJSONObject: body))
            default: try markers.save(.init())
            }
            XCTAssertFalse(provider.canReleaseCredentials(), change)
            XCTAssertFalse(provider.isUnlocked, change)
            XCTAssertFalse(provider.acceptsProviderReceipt(receipt), change)
            XCTAssertTrue(provider.items.isEmpty)
            disk = original
            failRead = false
        }
    }

    private func signOutDuringPublication(holdLookup: Bool) async throws {
        suggestionEvents.removeAll()
        suggestionIDs = [Self.itemID]
        let suspended = expectation(description: "Apple store suspended")
        var resume: CheckedContinuation<Void, Never>?
        func pauseStore() async {
            await withCheckedContinuation { continuation in
                resume = continuation
                suspended.fulfill()
            }
            XCTAssertTrue(Task.isCancelled)
        }
        vault.codeSuggestionsEnabled = {
            if holdLookup { await pauseStore() }
            return true
        }
        vault.replaceCodeSuggestions = { [self] items in
            if !holdLookup { await pauseStore() }
            // Model a submitted store operation that ignores cancellation.
            suggestionIDs = items.map(\.id)
            XCTAssertEqual(suggestionIDs, [Self.itemID])
            suggestionEvents.append("publish")
            return "Updated"
        }
        let sync = Task { await vault.sync() }
        await fulfillment(of: [suspended], timeout: 3)
        XCTAssertFalse(vault.busy)
        let signingOut = expectation(description: "Cleanup intent recorded")
        let signOut = Task { await vault.signOut(beforeLock: { signingOut.fulfill() }) }
        await fulfillment(of: [signingOut], timeout: 3)
        XCTAssertNotNil(preferences.string(forKey: AutoFillIndex.pendingCleanupKey))
        XCTAssertTrue(suggestionEvents.isEmpty)
        XCTAssertNotNil(disk)
        resume?.resume()
        await signOut.value
        XCTAssertTrue(suggestionIDs.isEmpty)
        XCTAssertNil(preferences.object(forKey: AutoFillIndex.pendingCleanupKey))
        XCTAssertNil(vault.error)
        XCTAssertNil(disk)
        _ = await sync.value
        XCTAssertEqual(suggestionEvents, holdLookup ? ["clear"] : ["publish", "clear"])
        XCTAssertTrue(suggestionIDs.isEmpty)
    }

    func testSignOutCancelsPublicationSuspendedAtStoreState() async throws {
        try await signOutDuringPublication(holdLookup: true)
    }

    func testStoreLookupRechecksSharedCleanupAndAccountEpochBeforePublication() async throws {
        suggestionEvents.removeAll()
        vault.codeSuggestionsEnabled = { [self] in
            preferences.set(UUID().uuidString, forKey: AutoFillIndex.pendingCleanupKey)
            return true
        }
        let cleared = expectation(description: "Another provider requested removal")
        indexCleared = cleared
        await vault.refreshCodeSuggestions()
        await fulfillment(of: [cleared], timeout: 2)
        XCTAssertEqual(suggestionEvents, ["clear"])
        indexCleared = nil
        vault.codeSuggestionsEnabled = { [self] in
            do { try markers.save(.init()) }
            catch { XCTFail("Could not change account epoch") }
            return true
        }
        await vault.refreshCodeSuggestions()
        XCTAssertEqual(suggestionEvents, ["clear"])
        XCTAssertFalse(vault.isUnlocked)
    }

    func testSignOutDrainsSubmittedReplacementBeforeRemovingIdentities() async throws {
        try await signOutDuringPublication(holdLookup: false)
    }

    func testSignOutRemovalFailureKeepsCleanupObligationUntilRelaunch() async throws {
        failIndexCleanup = true
        await vault.signOut()
        XCTAssertNotNil(vault.error)
        XCTAssertNotNil(disk)
        XCTAssertNotNil(preferences.string(forKey: AutoFillIndex.pendingCleanupKey))
        failIndexCleanup = false
        let cleared = expectation(description: "Removal retried at launch")
        indexCleared = cleared
        vault = session()
        await fulfillment(of: [cleared], timeout: 2)
        XCTAssertNil(preferences.object(forKey: AutoFillIndex.pendingCleanupKey))
    }

    func testReplacementNotifiesUnlockedProviderAndClearsSuggestionsBeforePublishing() async throws {
        let provider = session(.autoFill(recordID: nil))
        await provider.unlock(password: TEST_PASSWORD)
        await provider.scheduledIndexUpdate?.value
        let old = try XCTUnwrap(provider.providerReceipt())
        let notified = expectation(description: "Replacing the account invalidates an unlocked provider")
        provider.unlockStateChanged = { [weak provider] in
            if provider?.isUnlocked == false { notified.fulfill() }
        }
        suggestionEvents.removeAll()
        vault.lock()
        acceptLogin()
        await vault.login(server: "https://next.invalid", email: TEST_EMAIL, password: TEST_PASSWORD, code: "", provider: 0)
        XCTAssertTrue(vault.canReleaseCredentials())
        await fulfillment(of: [notified], timeout: 2)
        XCTAssertFalse(provider.canReleaseCredentials())
        XCTAssertFalse(provider.acceptsProviderReceipt(old))
        XCTAssertNil(provider.autoFillLogin(id: Self.itemID, services: ["https://login.example.com"]))
        XCTAssertNil(try provider.verificationCode(itemID: Self.itemID, at: .now))
        await vault.scheduledIndexUpdate?.value
        XCTAssertEqual(suggestionEvents, ["clear", "publish"])
    }

    func testReplacementIndexFailureSurvivesInterruptedLoginAndRetriesOnRelaunch() async throws {
        vault.lock()
        acceptLogin()
        suggestionEvents.removeAll()
        failIndexCleanup = true
        failToken = true
        let attempted = expectation(description: "Removal scheduled even when token storage fails")
        indexCleared = attempted
        await vault.login(server: "https://next.invalid", email: TEST_EMAIL, password: TEST_PASSWORD, code: "", provider: 0)
        await fulfillment(of: [attempted], timeout: 2)
        XCTAssertNotNil(preferences.string(forKey: AutoFillIndex.pendingCleanupKey))
        XCTAssertEqual(suggestionEvents, ["clear"])
        failIndexCleanup = false
        indexCleared = nil
        vault = session()
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked)
        await vault.scheduledIndexUpdate?.value
        XCTAssertEqual(suggestionEvents, ["clear", "clear", "publish"])
        XCTAssertNil(preferences.string(forKey: AutoFillIndex.pendingCleanupKey))
    }

    func testReplacementCannotPublishUntilFailedIndexRemovalIsRetried() async throws {
        vault.lock()
        acceptLogin()
        suggestionEvents.removeAll()
        failIndexCleanup = true
        await vault.login(server: "https://other.invalid", email: TEST_EMAIL, password: TEST_PASSWORD, code: "", provider: 0)
        XCTAssertTrue(vault.isUnlocked)
        await vault.scheduledIndexUpdate?.value
        XCTAssertTrue(suggestionEvents.contains("clear"))
        XCTAssertFalse(suggestionEvents.contains("publish"))
        XCTAssertNotNil(preferences.string(forKey: AutoFillIndex.pendingCleanupKey))
        failIndexCleanup = false
        await vault.refreshCodeSuggestions()
        XCTAssertEqual(suggestionEvents.suffix(2), ["clear", "publish"])
        XCTAssertNil(preferences.string(forKey: AutoFillIndex.pendingCleanupKey))
    }

    #if os(macOS)
    func testDesktopCleanupRetainsObligationUntilLegacyFileIsGone() throws {
        let files = FileManager.default
        let root = directory.appendingPathComponent("cleanup")
        let legacy = root.appendingPathComponent("legacy")
        let shared = root.appendingPathComponent("vault-v1.json")
        let marker = root.appendingPathComponent("legacy-cache-needs-removal")
        try files.createDirectory(at: legacy, withIntermediateDirectories: true)
        let child = legacy.appendingPathComponent("unrelated")
        try Data([1]).write(to: child)
        try VaultStorage.save(XCTUnwrap(disk), to: shared)

        // A directory in place of the old cache is neither a file nor ENOENT.
        XCTAssertThrowsError(try VaultStorage.deleteDesktop(shared: shared, legacy: legacy))
        XCTAssertFalse(files.fileExists(atPath: shared.path))
        XCTAssertTrue(files.fileExists(atPath: marker.path))
        XCTAssertTrue(files.fileExists(atPath: child.path))
        try Data([0]).write(to: shared)
        XCTAssertThrowsError(try VaultStorage.loadDesktop(from: shared, legacy: legacy))
        XCTAssertTrue(files.fileExists(atPath: marker.path))
        try files.removeItem(at: legacy)
        XCTAssertThrowsError(try VaultStorage.loadDesktop(from: shared, legacy: legacy))
        XCTAssertFalse(files.fileExists(atPath: marker.path))
    }

    func testDesktopRetiresUnmarkedCopyFromEarlierMigration() throws {
        let files = FileManager.default
        let root = directory.appendingPathComponent("pre-marker")
        try files.createDirectory(at: root, withIntermediateDirectories: true)
        let legacy = root.appendingPathComponent("legacy.json")
        let shared = root.appendingPathComponent("vault-v1.json")
        try VaultStorage.save(XCTUnwrap(disk), to: legacy)
        let current = try cache(changedServer())
        try VaultStorage.save(current, to: shared)
        XCTAssertEqual(try VaultStorage.loadDesktop(from: shared, legacy: legacy), current)
        XCTAssertFalse(files.fileExists(atPath: legacy.path))
        XCTAssertEqual(try VaultStorage.loadSharedWithoutMigration(from: shared), current)
    }

    func testDesktopRetiresUnmarkedCacheAfterExtensionDeletedSharedFile() throws {
        let files = FileManager.default
        let old = try XCTUnwrap(disk)
        for failFirst in [false, true] {
            let root = directory.appendingPathComponent(UUID().uuidString)
            let container = root.appendingPathComponent("old-container")
            try files.createDirectory(at: container, withIntermediateDirectories: true)
            let legacy = container.appendingPathComponent("vault-v1.json")
            let shared = root.appendingPathComponent("vault-v1.json")
            let marker = root.appendingPathComponent("legacy-cache-needs-removal")
            let account = VaultRevocations(directory: root)
            let state = VaultRevocations.AccountState()
            try VaultStorage.save(old, to: legacy)
            try VaultStorage.save(old, to: shared)
            try account.save(state)
            try files.removeItem(at: shared)
            XCTAssertFalse(files.fileExists(atPath: marker.path))
            func launch() -> VaultSession {
                VaultSession(updatesAutoFillIndex: false, preferences: preferences, revokeSafariSession: {},
                    recovery: .init(directory: root), loadCache: { try VaultStorage.loadDesktop(from: shared, legacy: legacy) },
                    credentials: store, localPreferences: localPreferences)
            }
            if failFirst {
                defer { try? files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: container.path) }
                try files.setAttributes([.posixPermissions: 0o500], ofItemAtPath: container.path)
                XCTAssertNil(launch().cache)
                XCTAssertTrue(files.fileExists(atPath: marker.path))
                XCTAssertTrue(files.fileExists(atPath: legacy.path))
                XCTAssertFalse(files.fileExists(atPath: shared.path))
            }
            XCTAssertNil(launch().cache)
            XCTAssertFalse(files.fileExists(atPath: legacy.path))
            XCTAssertFalse(files.fileExists(atPath: marker.path))
            XCTAssertFalse(files.fileExists(atPath: shared.path))
            XCTAssertEqual(try account.state()?.epoch, state.epoch)
        }
    }

    func testDesktopRetriesLegacyRetirementAcrossRestartsWithOrWithoutSharedCache() throws {
        let files = FileManager.default
        let old = try XCTUnwrap(disk)
        for scenario in ["present", "deleted", "already retired"] {
            let root = directory.appendingPathComponent(UUID().uuidString)
            let container = root.appendingPathComponent("old-container")
            try files.createDirectory(at: container, withIntermediateDirectories: true)
            let legacy = container.appendingPathComponent("vault-v1.json")
            let shared = root.appendingPathComponent("vault-v1.json")
            let marker = root.appendingPathComponent("legacy-cache-needs-removal")
            try VaultStorage.save(old, to: legacy)
            func launch() -> VaultSession {
                VaultSession(updatesAutoFillIndex: false, preferences: preferences, revokeSafariSession: {},
                    recovery: .init(directory: root), loadCache: { try VaultStorage.loadDesktop(from: shared, legacy: legacy) },
                    persistCache: { try VaultStorage.save($0, to: shared) }, credentials: store, localPreferences: localPreferences)
            }
            // A readable cache in a non-writable directory really fails unlink.
            defer { try? files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: container.path) }
            try files.setAttributes([.posixPermissions: 0o500], ofItemAtPath: container.path)
            XCTAssertEqual(launch().cache, old)
            XCTAssertEqual(try VaultStorage.loadSharedWithoutMigration(from: shared), old)
            XCTAssertEqual(try VaultStorage.loadSharedWithoutMigration(from: legacy), old)
            XCTAssertTrue(files.fileExists(atPath: marker.path))
            let replacement = scenario == "deleted" ? nil : try cache(changedServer())
            if let replacement { try VaultStorage.save(replacement, to: shared) }
            else { try files.removeItem(at: shared) }
            XCTAssertEqual(launch().cache, replacement)
            XCTAssertTrue(files.fileExists(atPath: marker.path))
            XCTAssertTrue(files.fileExists(atPath: legacy.path))
            try files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: container.path)
            if scenario == "already retired" { try files.removeItem(at: legacy) }
            XCTAssertEqual(launch().cache, replacement)
            XCTAssertNil(try VaultStorage.loadSharedWithoutMigration(from: legacy))
            XCTAssertFalse(files.fileExists(atPath: marker.path))
            XCTAssertEqual(try VaultStorage.loadSharedWithoutMigration(from: shared), replacement)
        }
    }

    func testLegacyCacheCannotReturnAfterReplacementAndExtensionRevocation() async throws {
        vault.lock()
        let root = directory.appendingPathComponent("shared")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        let legacy = directory.appendingPathComponent("legacy.json")
        let shared = root.appendingPathComponent("vault-v1.json")
        let marker = VaultRevocations(directory: root)
        let old = try XCTUnwrap(disk)
        try VaultStorage.save(old, to: legacy)
        XCTAssertNil(try VaultStorage.loadSharedWithoutMigration(from: shared))
        XCTAssertEqual(try VaultStorage.migrateLegacyCache(from: legacy, to: shared), old)
        XCTAssertEqual(try VaultStorage.loadSharedWithoutMigration(from: shared), old)
        XCTAssertNil(try VaultStorage.loadSharedWithoutMigration(from: legacy))
        func launch(desktop: Bool) -> VaultSession {
            var records = store
            records.coversLegacyGroup = desktop
            records.deleteCache = { try FileManager.default.removeItem(at: shared) }
            return VaultSession(updatesAutoFillIndex: false, preferences: preferences, revokeSafariSession: {},
                readScope: desktop ? .fullVault : .autoFill(recordID: nil), recovery: .init(directory: root),
                apiFactory: { try VaultAPI(server: $0, protocolClasses: [SyncProtocol.self]) },
                loadCache: { try VaultStorage.loadSharedWithoutMigration(from: shared) },
                persistCache: { try VaultStorage.save($0, to: shared) }, credentials: records, localPreferences: localPreferences)
        }
        let desktop = launch(desktop: true)
        acceptLogin()
        await desktop.login(server: "https://next.invalid", email: TEST_EMAIL, password: TEST_PASSWORD, code: "", provider: 0)
        let current = try XCTUnwrap(VaultStorage.loadSharedWithoutMigration(from: shared))
        XCTAssertEqual(current.server, "https://next.invalid")
        desktop.lock()
        // Also simulate a legacy copy left behind by a pre-fix installation.
        try VaultStorage.save(old, to: legacy)
        let provider = launch(desktop: false)
        await provider.unlock(password: TEST_PASSWORD)
        SyncProtocol.handler = { _ in (401, Data()) }
        await provider.sync()
        XCTAssertTrue(try marker.isMarked(current))
        XCTAssertNil(try VaultStorage.loadSharedWithoutMigration(from: shared))
        XCTAssertEqual(try marker.state()?.pendingKeychainCleanup, try VaultBinding(current).fingerprint)
        XCTAssertNil(try VaultStorage.migrateLegacyCache(from: legacy, to: shared))
        let restarted = launch(desktop: true)
        XCTAssertNil(restarted.cache)
        XCTAssertNil(try marker.state()?.pendingKeychainCleanup)
        XCTAssertTrue(keychain.isEmpty)
        XCTAssertNil(try VaultStorage.migrateLegacyCache(from: legacy, to: shared))
        try marker.clear(current)
        XCTAssertNil(try VaultStorage.migrateLegacyCache(from: legacy, to: shared))
        XCTAssertNil(try VaultStorage.loadSharedWithoutMigration(from: shared))
    }

    func testLegacyMigrationRefusesRevocationOrPendingCleanupOnItsOwn() throws {
        let original = try XCTUnwrap(disk)
        let legacy = directory.appendingPathComponent("legacy.json")
        try VaultStorage.save(original, to: legacy)
        for pending in [false, true] {
            let root = directory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            let shared = root.appendingPathComponent("vault-v1.json")
            let marker = VaultRevocations(directory: root)
            if pending { try marker.save(.init(pendingKeychainCleanup: VaultBinding(original).fingerprint)) }
            else { try marker.revoke(original) }
            XCTAssertNil(try VaultStorage.migrateLegacyCache(from: legacy, to: shared))
            XCTAssertNil(try VaultStorage.loadSharedWithoutMigration(from: shared))
        }
    }
    #endif

    func testExtensionLeavesCleanupForTheAppThatCanDeleteLegacyRecords() async throws {
        vault.lock()
        coversLegacyGroup = false
        let provider = session(.autoFill(recordID: nil))
        await provider.unlock(password: TEST_PASSWORD)
        SyncProtocol.handler = { _ in (401, Data()) }
        _ = await provider.saveLogin(LoginDraft(), itemID: nil, revision: nil)
        XCTAssertNil(disk)
        XCTAssertTrue(keychain.isEmpty)
        XCTAssertNotNil(try markers.state()?.pendingKeychainCleanup)
        coversLegacyGroup = true
        failedDelete = "unlockKey"
        _ = session()
        XCTAssertNotNil(try markers.state()?.pendingKeychainCleanup)
        failedDelete = nil
        _ = session()
        XCTAssertNil(try markers.state()?.pendingKeychainCleanup)
    }

    func testFailedKeychainDeletionRetriesWithoutCacheOnRelaunch() async throws {
        failedDelete = "refreshToken"
        SyncProtocol.handler = { _ in (401, Data()) }
        await vault.sync()
        XCTAssertNil(disk)
        XCTAssertNotNil(keychain["refreshToken"])
        XCTAssertNotNil(try markers.state()?.pendingKeychainCleanup)
        _ = session()
        XCTAssertNotNil(try markers.state()?.pendingKeychainCleanup)
        failedDelete = nil
        _ = session()
        XCTAssertTrue(keychain.isEmpty)
        XCTAssertNil(try markers.state()?.pendingKeychainCleanup)
    }

    func testOldCleanupCannotDeleteNewerKeychainRecordsEvenWithoutCache() async throws {
        var next = try XCTUnwrap(disk)
        failedDelete = "unlockKey"
        SyncProtocol.handler = { _ in (401, Data()) }
        await vault.sync()
        XCTAssertNil(disk)
        XCTAssertNotNil(try markers.state()?.pendingKeychainCleanup)
        failedDelete = nil
        next.epoch = UUID()
        try store.store("new-session", for: next)
        keychain["unlockKey"] = "new-biometric"
        _ = session()
        XCTAssertEqual(try store.refreshToken(for: next), "new-session")
        XCTAssertEqual(keychain["unlockKey"], "new-biometric")
    }

    func testStaleRefreshRejectionCannotRevokeANewerLogin() async throws {
        var next = try XCTUnwrap(disk)
        next.epoch = UUID()
        SyncProtocol.handler = { [self] _ in
            disk = next
            try store.store("fresh", for: next)
            return (401, Data())
        }
        await vault.sync()
        XCTAssertFalse(markers.blocked(next))
        XCTAssertEqual(disk?.epoch, next.epoch)
        XCTAssertEqual(try store.refreshToken(for: next), "fresh")
        XCTAssertNotNil(keychain["unlockKey"])
    }

    func testFreshLoginRewrapsAtExactPayloadLimit() async throws {
        let saved = try XCTUnwrap(disk)
        let pending = VaultPendingStore(directory: directory)
        SyncProtocol.handler = { _ in throw URLError(.notConnectedToInternet) }
        for name in ["Public first draft", "Public second draft"] {
            var draft = LoginDraft()
            draft.name = name
            draft.password = "public fixture"
            let queued = await vault.saveLogin(draft, itemID: nil, revision: nil)
            XCTAssertTrue(queued, vault.error ?? "")
        }
        var legacy = try XCTUnwrap(pending.load())
        legacy.account.userKeyID = nil
        legacy.account.encryptedKey = "previous wrapper"
        try pending.rewrap(legacy)
        vault.lock()
        vault = session(limit: legacy.payloadSize)
        acceptLogin()
        await vault.login(server: saved.server, email: saved.email, password: TEST_PASSWORD, code: "", provider: 0)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
        XCTAssertFalse(vault.pendingOverBudget)
        XCTAssertEqual(vault.pendingItems.map(\.id), legacy.changes.map(\.id))
        XCTAssertEqual(try pending.load()?.account.encryptedKey, saved.encryptedKey)
        XCTAssertFalse(markers.blocked(try XCTUnwrap(disk)))
        await vault.discardPendingChange(try XCTUnwrap(vault.pendingItems.first).snapshot)
        XCTAssertNil(vault.error)
        XCTAssertFalse(vault.pendingOverBudget)
        XCTAssertNil(vault.pendingIssue)
        let remaining = try XCTUnwrap(pending.load())
        XCTAssertEqual(remaining.account.encryptedKey, saved.encryptedKey)
        XCTAssertEqual(remaining.changes.map(\.payload), [legacy.changes[1].payload])
        XCTAssertEqual(vault.pendingItems.map(\.id), [legacy.changes[1].id])
        vault.lock()
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked)
        XCTAssertEqual(vault.pendingItems.map(\.id), [legacy.changes[1].id])
    }

    func testFreshLoginCanResolveMalformedRecordForSameAccountOnly() async throws {
        let saved = try XCTUnwrap(disk)
        let url = directory.appendingPathComponent("pending-changes-v1.json")
        let bytes = try JSONSerialization.data(withJSONObject: [
            "version": 1, "accountID": saved.response().profile.id, "server": saved.server,
            "encryptedKey": saved.encryptedKey, "changes": [["id": "invalid"]]
        ] as [String: Any])
        let file = String(decoding: bytes, as: UTF8.self)
        vault.lock()
        acceptLogin()
        let accountID = try saved.response().profile.id
        for rejected in [String(file.dropLast()), file.replacingOccurrences(of: accountID, with: UUID().uuidString)] {
            try Data(rejected.utf8).write(to: url)
            await vault.login(server: saved.server, email: saved.email, password: TEST_PASSWORD, code: "", provider: 0)
            XCTAssertFalse(vault.isUnlocked)
            XCTAssertEqual(try Data(contentsOf: url), Data(rejected.utf8))
        }
        try Data(file.utf8).write(to: url)
        await vault.login(server: saved.server, email: saved.email, password: TEST_PASSWORD, code: "", provider: 0)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
        await vault.discardIsolated(try XCTUnwrap(vault.isolatedPending.first))
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        await vault.signOut()
        XCTAssertFalse(vault.isUnlocked)
        await vault.login(server: saved.server, email: saved.email, password: TEST_PASSWORD, code: "", provider: 0)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
        XCTAssertFalse(vault.hasPendingChanges)
    }

    func testInvalidGrantPreservesPendingQueueAndBlocksAllScopesUntilLogin() async throws {
        let saved = try XCTUnwrap(disk)
        seedAccountMetadata(saved)
        var draft = LoginDraft()
        draft.name = "Unsynced"; draft.password = "public fixture"
        SyncProtocol.handler = { _ in throw URLError(.notConnectedToInternet) }
        let queued = await vault.saveLogin(draft, itemID: nil, revision: nil)
        XCTAssertTrue(queued, vault.error ?? "")
        let pending = VaultPendingStore(directory: directory)
        let payload = try XCTUnwrap(pending.load()?.changes.first?.payload)
        SyncProtocol.handler = { _ in (400, Data(#"{"error":"invalid_grant"}"#.utf8)) }
        await vault.sync()
        XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(markers.blocked(saved))
        XCTAssertTrue(keychain.isEmpty); XCTAssertEqual(disk?.sync, saved.sync)
        assertAccountMetadataCleared()
        XCTAssertEqual(try pending.load()?.changes.first?.payload, payload)
        for scope in [VaultReadScope.fullVault, .autoFill(recordID: nil), .browser] {
            let other = session(scope)
            other.readUnlockKey = { _, _, _ in XCTFail("Biometry must be blocked"); return nil }
            let password = await other.unlock(password: TEST_PASSWORD)
            let biometric = await other.unlock()
            XCTAssertFalse(password); XCTAssertFalse(biometric); XCTAssertFalse(other.isUnlocked)
            assertAccountMetadataCleared()
        }
        XCTAssertEqual(try pending.load()?.changes.first?.payload, payload)
        acceptLogin()
        await vault.login(server: saved.server, email: saved.email, password: TEST_PASSWORD, code: "", provider: 0)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? ""); XCTAssertFalse(markers.blocked(saved))
        XCTAssertEqual(try store.refreshToken(for: XCTUnwrap(disk)), "rotated")
        XCTAssertEqual(try pending.load()?.changes.first?.payload, payload)
    }

    func testKDFDowngradeStopsAfterPreloginAndLegacyKeyCannotUnlock() async throws {
        let old = try XCTUnwrap(disk)
        let strong = KDFSettings(kdf: 1, kdfIterations: 4, kdfMemory: 64, kdfParallelism: 4)
        for weaker in [old.kdf, KDFSettings(kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4),
                       KDFSettings(kdf: 1, kdfIterations: 4, kdfMemory: 32, kdfParallelism: 4),
                       KDFSettings(kdf: 1, kdfIterations: 4, kdfMemory: 64, kdfParallelism: 2)] {
            XCTAssertThrowsError(try weaker.requireNoDowngrade(from: strong))
        }
        XCTAssertNoThrow(try strong.requireNoDowngrade(from: old.kdf))
        vault.lock()
        disk = EncryptedVault(version: 1, server: old.server, email: old.email, kdf: strong,
            encryptedKey: "0.public", encryptedPrivateKey: old.encryptedPrivateKey, sync: old.sync, syncedAt: .now)
        vault = session()
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(vault.error?.contains("web vault") == true)
        SyncProtocol.handler = { request in
            XCTAssertEqual(request.url?.path, "/identity/accounts/prelogin")
            return (200, try JSONEncoder().encode(old.kdf))
        }
        await vault.login(server: "https://OFFLINE.invalid:443/", email: TEST_EMAIL.uppercased(),
                          password: TEST_PASSWORD, code: "", provider: 0)
        XCTAssertTrue(vault.error?.contains("weaker") == true)
    }

    func testExpiredAccessTokenRefreshesOnceAndUnknownRevisionEndpointFallsBack() async throws {
        await vault.sync()
        var rejected = false
        SyncProtocol.handler = { [self] request in
            if request.url?.path == "/identity/connect/token" { refreshes += 1; return (200, Data(#"{"access_token":"new-public-token"}"#.utf8)) }
            if !rejected { rejected = true; return (401, Data()) }
            if request.url?.path == "/api/accounts/revision-date" { return (404, Data()) }
            return (200, server)
        }
        await vault.sync(automatic: true)
        XCTAssertEqual(refreshes, 2); XCTAssertNil(vault.syncIssue); XCTAssertTrue(vault.isUnlocked)
    }
    func testChangedAccountLocksAndDoesNotReplaceCache() async throws {
        let before = disk!.sync
        var root = try JSONSerialization.jsonObject(with: server!) as! [String: Any]
        root["profile"] = ["id": UUID().uuidString]
        server = try JSONSerialization.data(withJSONObject: root)
        await vault.sync()
        XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(vault.items.isEmpty)
        XCTAssertEqual(vault.syncIssue, .accountChanged); XCTAssertEqual(disk!.sync, before)
        try await assertRequiresOnlineLogin()
    }

    private func assertRequiresOnlineLogin() async throws {
        let original = try XCTUnwrap(disk)
        XCTAssertTrue(markers.blocked(original))
        for scope in [VaultReadScope.fullVault, .autoFill(recordID: nil), .browser] {
            let other = session(scope)
            other.cache = original
            other.readUnlockKey = { _, _, _ in XCTFail("Blocked before biometry"); return nil }
            let biometric = await other.unlock()
            other.cache = original
            let cached = await other.unlock(password: TEST_PASSWORD)
            XCTAssertFalse(cached || biometric || other.isUnlocked)
        }
    }

    private func changePrivateKey() throws {
        var root = try JSONSerialization.jsonObject(with: server!) as! [String: Any]
        var profile = root["profile"] as! [String: Any]
        profile["privateKey"] = "different-private-key"
        root["profile"] = profile
        server = try JSONSerialization.data(withJSONObject: root)
    }

    func testRecoveryRejectsChangedPrivateKeyAndRequiresOnlineLogin() async throws {
        vault.lock()
        try recovery.mark()
        try changePrivateKey()
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertEqual(vault.syncIssue, .accountChanged)
        try await assertRequiresOnlineLogin()
    }

    func testTrashRejectsChangedPrivateKeyAndRequiresOnlineLogin() async throws {
        let root = try JSONSerialization.jsonObject(with: server!) as! [String: Any]
        let original = (root["ciphers"] as! [[String: Any]])[0]
        try changePrivateKey()
        var submitted = false
        SyncProtocol.handler = { [self] request in
            switch request.url?.path {
            case "/identity/connect/token": return (200, Data(#"{"access_token":"fixture"}"#.utf8))
            case "/api/sync": return (200, server)
            default:
                if request.httpMethod == "PUT" { submitted = true; return (200, Data()) }
                return (200, try JSONSerialization.data(withJSONObject: original))
            }
        }
        let result = await vault.setTrashed(itemID: Self.itemID, trashed: true)
        XCTAssertFalse(result)
        XCTAssertTrue(submitted)
        XCTAssertEqual(vault.syncIssue, .accountChanged)
        try await assertRequiresOnlineLogin()
    }

    func testPasswordSaveRejectsChangedPrivateKeyAndRequiresOnlineLogin() async throws {
        try changePrivateKey()
        let result = await vault.savePassword(.init(service: "https://example.com", username: "fixture", password: "changed"),
                                              choice: .init(accessRevision: vault.accessRevision))
        XCTAssertFalse(result)
        XCTAssertEqual(vault.syncIssue, .accountChanged)
        try await assertRequiresOnlineLogin()
    }

    func testKeyChangePreservesPendingEditsThroughReauthentication() async throws {
        let initial = try XCTUnwrap(disk)
        let handler = SyncProtocol.handler
        SyncProtocol.handler = { _ in throw URLError(.notConnectedToInternet) }
        let saved = await vault.saveLogin(LoginDraft(name: "Public offline", password: "fixture"), itemID: nil, revision: nil)
        XCTAssertTrue(saved)
        let pending = VaultPendingStore(directory: directory)
        let payload = try XCTUnwrap(pending.load()?.changes.first?.payload)
        SyncProtocol.handler = handler
        try changePrivateKey()
        await vault.sync()
        try await assertRequiresOnlineLogin()
        XCTAssertEqual(try pending.load()?.changes.first?.payload, payload)
        server = initial.sync
        acceptLogin()
        await vault.login(server: initial.server, email: initial.email, password: TEST_PASSWORD, code: "", provider: 0)
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
        XCTAssertFalse(markers.blocked(initial))
        XCTAssertEqual(try pending.load()?.changes.first?.payload, payload)
    }
    func testAnotherProcessWriteCannotBeRolledBackByAnInFlightSync() async throws {
        let newer = cache(try changedServer())
        SyncProtocol.handler = { [self] request in
            if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            disk = newer
            return (200, server)
        }
        await vault.sync()
        XCTAssertEqual(disk!.sync, newer.sync); XCTAssertEqual(persisted, 0)
        XCTAssertTrue(vault.isUnlocked)
    }
    func testUserActionAndLockCancelSlowSyncWithoutBlockingOrResurrectingItems() async throws {
        for lock in [false, true] {
            let started = expectation(description: "Sync request started")
            SyncProtocol.handler = { request in
                if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
                started.fulfill(); return nil
            }
            let pending = Task { await vault.sync() }
            await fulfillment(of: [started], timeout: 3)
            XCTAssertTrue(vault.isSyncing); XCTAssertFalse(vault.busy)
            if lock { vault.lock() } else { vault.busy = true }
            let outcome = await pending.value
            XCTAssertEqual(outcome, .interrupted)
            XCTAssertFalse(vault.isSyncing); XCTAssertEqual(persisted, 0)
            if lock { XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(vault.items.isEmpty) }
            else { vault.busy = false; XCTAssertTrue(vault.isUnlocked) }
        }
    }
    private func waitForSync(timeout: Duration = .seconds(5), _ condition: () -> Bool,
                             file: StaticString = #filePath, line: UInt = #line) async throws {
        let deadline = ContinuousClock.now + timeout
        while !condition() && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertTrue(condition(), "Timed out waiting for automatic sync", file: file, line: line)
    }

    func testAutomaticLoopRepeatsAndStopsOnCancellation() async throws {
        let loop = Task { await vault.automaticSyncLoop(interval: .milliseconds(20)) }
        defer { loop.cancel() }
        try await waitForSync { persisted > 0 }
        XCTAssertEqual(reads, 1)
        server = try changedServer(); revision = 2
        // On a busy simulator the second read can start several seconds before the item is published.
        try await waitForSync(timeout: .seconds(15)) { vault.items.first?.favorite == true }
        XCTAssertEqual(reads, 2)
        loop.cancel(); await loop.value
        let count = reads
        try await Task.sleep(for: .milliseconds(70))
        XCTAssertEqual(reads, count); XCTAssertFalse(vault.isSyncing)
    }
    func testPushForcesSyncDespiteSameRevisionAndCoalescesBurst() async throws {
        let loop = Task { await vault.automaticSyncLoop(interval: .seconds(30)) }
        defer { loop.cancel() }
        // The listener retries until the initial sync has obtained a token.
        try await waitForSync { persisted > 0 && notifications.receive != nil }
        let receive = try XCTUnwrap(notifications.receive)
        XCTAssertEqual(reads, 1); XCTAssertEqual(notifications.starts, 1)
        server = try changedServer() // Same revision endpoint value, but a real item change.
        for _ in 0..<20 { await receive(.refresh) }
        try await waitForSync { vault.items.first?.favorite == true }
        // Observe another coalescing interval to catch a duplicate download.
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(reads, 2)
        XCTAssertTrue(vault.liveSyncConnected)
        loop.cancel(); await loop.value
        XCTAssertTrue(notifications.closed); XCTAssertFalse(vault.liveSyncConnected)
        await receive(.refresh)
        try await Task.sleep(for: .milliseconds(300)); XCTAssertEqual(reads, 2)
    }
    func testPushWaitsForWriteAndLogoutLocksImmediately() async throws {
        let loop = Task { await vault.automaticSyncLoop(interval: .seconds(30)) }
        defer { loop.cancel() }
        try await waitForSync { persisted > 0 && notifications.receive != nil }
        let receive = try XCTUnwrap(notifications.receive)
        vault.busy = true; server = try changedServer()
        await receive(.refresh)
        try await Task.sleep(for: .milliseconds(350)); XCTAssertEqual(reads, 1)
        vault.busy = false
        try await waitForSync { vault.items.first?.favorite == true }
        XCTAssertEqual(reads, 2)
        let previous = try XCTUnwrap(disk)
        let cleared = expectation(description: "Push logout removed suggestions")
        indexCleared = cleared
        let sites = ["example.com"]
        WebsiteLoginPreference.remember(Self.itemID, services: sites, in: preferences)
        seedAccountMetadata(previous)
        await receive(.logout)
        XCTAssertTrue(markers.blocked(previous)); XCTAssertNil(disk); XCTAssertTrue(keychain.isEmpty)
        XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(vault.items.isEmpty)
        XCTAssertTrue(notifications.closed); XCTAssertEqual(vault.syncIssue, .signInRequired)
        assertAccountMetadataCleared()
        XCTAssertNil(WebsiteLoginPreference.preferredID(services: sites, in: preferences))
        await fulfillment(of: [cleared], timeout: 2)
        XCTAssertNil(preferences.object(forKey: AutoFillIndex.pendingCleanupKey))
        await loop.value
    }
    func testReconnectCatchesMissedEventsAndPollingSurvivesSocketFailure() async throws {
        notifications.connected = true
        let loop = Task { await vault.automaticSyncLoop(interval: .milliseconds(50)) }
        defer { loop.cancel() }
        try await waitForSync { vault.liveSyncConnected && persisted >= 2 }
        notifications.fail = true
        try await waitForSync { !vault.liveSyncConnected }
        let before = reads
        server = try changedServer(); revision = 2
        try await waitForSync { vault.items.first?.favorite == true }
        XCTAssertGreaterThan(reads, before)
        notifications.fail = false
        let afterPoll = reads
        try await waitForSync { notifications.starts >= 2 && vault.liveSyncConnected && reads > afterPoll }
        loop.cancel(); await loop.value
        XCTAssertTrue(notifications.closed)
    }

    func testStaleDraftCannotSaveAfterAutomaticRefresh() async throws {
        let captured = vault.editRevision(itemID: Self.itemID)
        server = try changedServer(); revision = 2
        await vault.sync(automatic: true)
        var writes = 0
        let root = try JSONSerialization.jsonObject(with: server!) as! [String: Any]
        let cipher = (root["ciphers"] as! [[String: Any]])[0]
        SyncProtocol.handler = { [self] request in
            if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            if request.httpMethod == "PUT" { writes += 1 }
            if request.url?.path == "/api/sync" { return (200, server) }
            return (200, try JSONSerialization.data(withJSONObject: cipher))
        }
        var draft = LoginDraft(); draft.name = "Unsaved public draft"
        let saved = await vault.saveLogin(draft, itemID: Self.itemID, revision: captured)
        XCTAssertFalse(saved); XCTAssertEqual(writes, 0); XCTAssertTrue(vault.isUnlocked)
        XCTAssertEqual(draft.name, "Unsaved public draft")
    }
    func testNewRecoveryMarkerPreventsSyncFromClearingUncertainWrite() async throws {
        SyncProtocol.handler = { [self] request in
            if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            try recovery.mark(); return (200, server)
        }
        await vault.sync()
        XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(recovery.required); XCTAssertEqual(persisted, 0)
    }

    private func authorizeProtectedItems(_ count: Int) async throws -> [[String: Any]] {
        var root = try JSONSerialization.jsonObject(with: server!) as! [String: Any]
        var original = (root["ciphers"] as! [[String: Any]])[0]
        original["reprompt"] = 1
        let protected = (0..<count).map { _ -> [String: Any] in
            var item = original
            item["id"] = UUID().uuidString.lowercased()
            return item
        }
        root["ciphers"] = protected
        server = try JSONSerialization.data(withJSONObject: root)
        await vault.sync()
        XCTAssertEqual(vault.items.count, count)
        for item in vault.items {
            let authorized = await vault.authorizeItem(item.id, password: TEST_PASSWORD)
            XCTAssertTrue(authorized)
            XCTAssertTrue(vault.canReveal(item))
        }
        return protected
    }

    private func checkGrantAdoption(passkey: Bool) async throws {
        var protected = try await authorizeProtectedItems(5)
        protected[0]["revisionDate"] = "2026-10-12T03:00:00Z"
        protected[1]["reprompt"] = 2
        protected[2]["organizationId"] = UUID().uuidString
        protected[3]["viewPassword"] = false
        var root = try JSONSerialization.jsonObject(with: server!) as! [String: Any]
        root["ciphers"] = protected
        server = try JSONSerialization.data(withJSONObject: root)
        var posts = 0
        SyncProtocol.handler = { [self] request in
            switch request.url?.path {
            case "/identity/connect/token": return (200, Data(#"{"access_token":"fixture"}"#.utf8))
            case "/api/sync": return (200, server)
            case "/api/ciphers":
                posts += 1
                var saved = try JSONSerialization.jsonObject(with: SyncProtocol.body(request)) as! [String: Any]
                saved["id"] = UUID().uuidString
                saved["revisionDate"] = "2026-10-12T04:00:00Z"
                return (200, try JSONSerialization.data(withJSONObject: saved))
            default: throw URLError(.badURL)
            }
        }
        if passkey {
            let request = PasskeyRegistrationRequest(rpID: "example.com", userName: "public-user",
                userHandle: Data("fixture".utf8), clientDataHash: Data(repeating: 7, count: 32), algorithms: [-7], excludedIDs: [])
            let registered = await vault.registerPasskey(request)
            XCTAssertNotNil(registered, vault.error ?? "")
        } else {
            let saved = await vault.savePassword(.init(service: "https://new.example.com", username: "fixture", password: "changed"),
                                                 choice: .init(accessRevision: vault.accessRevision))
            XCTAssertTrue(saved, vault.error ?? "")
        }
        XCTAssertEqual(posts, 1)
        for (index, record) in protected.enumerated() {
            let id = record["id"] as! String
            let current = vault.items.first { $0.id == id }
            if index != 2 { XCTAssertNotNil(current) }
            XCTAssertEqual(current.map(vault.canReveal) ?? false, index == 4, "Grant at index " + String(index))
        }
    }

    func testPasswordSaveRechecksEveryGrantOnSnapshotAdoption() async throws {
        try await checkGrantAdoption(passkey: false)
    }

    func testPasskeyRegistrationRechecksEveryGrantOnSnapshotAdoption() async throws {
        try await checkGrantAdoption(passkey: true)
    }

    func testFreshSignInDropsUnchangedItemGrant() async throws {
        _ = try await authorizeProtectedItems(1)
        let previous = vault.unlockedSessionID
        acceptLogin()
        await vault.login(server: disk!.server, email: TEST_EMAIL, password: TEST_PASSWORD, code: "", provider: 0)
        XCTAssertTrue(vault.isUnlocked)
        XCTAssertNotEqual(previous, vault.unlockedSessionID)
        XCTAssertFalse(vault.canReveal(try XCTUnwrap(vault.items.first)))
    }

    func testMainAppRejectsStaleRevealCopyCodeAndDatabaseBeforeIdleTick() async throws {
        let saved = try XCTUnwrap(disk)
        for pending in [false, true] {
            for action in ["reveal", "copy", "display", "code", "database", "notification"] {
                disk = saved
                try recovery.clear()
                vault.lock()
                await vault.unlock(password: TEST_PASSWORD)
                vault.items[0].database = DatabaseConnection(driver: "mysql", host: "db.example.com", port: 3306,
                    database: "fixture", username: "user", password: "public", tls: "required")
                let item = try XCTUnwrap(vault.items.first)
                XCTAssertTrue(vault.canReveal(item))
                XCTAssertNotNil(try vault.displayedVerificationCode(itemID: item.id, at: .now))
                if pending { try recovery.mark() } else { disk = cache(try changedServer()) }
                switch action {
                case "reveal": XCTAssertFalse(vault.canReveal(item))
                case "copy":
                    vault.copyCredential("fixture", from: item, lifetime: 60) { _, _ in XCTFail("Copied stale value") }
                case "display": XCTAssertNil(try vault.displayedVerificationCode(itemID: item.id, at: .now))
                case "code": XCTAssertNil(try vault.verificationCode(itemID: item.id, at: .now))
                case "database":
                    vault.handOffDatabase(item, copy: { _, _ in XCTFail("Copied database password") },
                                          open: { _ in XCTFail("Opened stale connection") })
                default: vault.checkRevocation()
                }
                XCTAssertFalse(vault.isUnlocked, action)
                XCTAssertTrue(vault.items.isEmpty, action)
            }
        }
    }

    func testRetainedDetailCannotCopyOrRevealAfterSessionAdoptsNewItem() async throws {
        let old = try XCTUnwrap(vault.items.first)
        server = try changedServer()
        await vault.sync()
        XCTAssertFalse(vault.canReveal(old))
        vault.copyCredential("fixture", from: old, lifetime: 60) { _, _ in XCTFail("Stale row") }
        XCTAssertTrue(vault.canReveal(try XCTUnwrap(vault.items.first)))
    }

    #if os(macOS)
    func testProviderRejectsSnapshotReplacedAfterReadBeforeAdoption() async throws {
        let url = directory.appendingPathComponent("provider-cache.json")
        let initial = try XCTUnwrap(disk)
        let candidate = cache(try changedServer())
        let replacement = cache(try JSONSerialization.data(withJSONObject: [
            "profile": ["id": try initial.response().profile.id], "ciphers": []
        ]))
        try VaultStorage.save(initial, to: url)
        var replaceAfterRead = false
        let reader = VaultSession(updatesAutoFillIndex: false, preferences: preferences, revokeSafariSession: {},
            recovery: recovery, loadCache: {
                let read = try VaultStorage.loadSharedWithoutMigration(from: url)
                if replaceAfterRead {
                    replaceAfterRead = false
                    try VaultStorage.save(replacement, to: url)
                }
                return read
            }, snapshotURL: url, credentials: store, localPreferences: nil)
        await reader.unlock(password: TEST_PASSWORD)
        try VaultStorage.save(candidate, to: url)
        replaceAfterRead = true
        do {
            try await reader.refreshProviderCache()
            XCTFail("Adopted a stale provider response")
        } catch is CancellationError {}
        XCTAssertEqual(reader.cache, initial)
        XCTAssertFalse(reader.canReleaseCredentials())
        try await reader.refreshProviderCache()
        XCTAssertTrue(reader.items.isEmpty)
        XCTAssertTrue(reader.canReleaseCredentials())
    }
    #endif

    func testIdleChecksDoNotLoadUnchangedCacheAndCatchReplacementsAndRecovery() async throws {
        let url = directory.appendingPathComponent("fixture-cache.json")
        try VaultStorage.save(XCTUnwrap(disk), to: url)
        var loads = 0
        let reader = VaultSession(updatesAutoFillIndex: false, preferences: preferences, revokeSafariSession: {},
            recovery: recovery, loadCache: {
                loads += 1
                return try VaultStorage.loadSharedWithoutMigration(from: url)
            }, snapshotURL: url, credentials: store, localPreferences: nil)
        await reader.unlock(password: TEST_PASSWORD)
        let baseline = loads
        for _ in 0..<20 { reader.checkForDurableChanges() }
        XCTAssertEqual(loads, baseline)
        XCTAssertTrue(reader.isUnlocked)
        XCTAssertTrue(reader.canReveal(try XCTUnwrap(reader.items.first)))
        XCTAssertGreaterThan(loads, baseline)
        try VaultStorage.save(cache(try changedServer()), to: url)
        reader.checkForDurableChanges()
        for _ in 0..<100 where reader.isUnlocked { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertFalse(reader.isUnlocked)
        await reader.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(reader.isUnlocked)
        try recovery.mark()
        reader.checkForDurableChanges()
        XCTAssertFalse(reader.isUnlocked)
    }

    func testUnchangedProtectedItemKeepsAuthorizationButChangedRevisionRevokesIt() async throws {
        var root = try JSONSerialization.jsonObject(with: server!) as! [String: Any]
        var ciphers = root["ciphers"] as! [[String: Any]]; ciphers[0]["reprompt"] = 1; root["ciphers"] = ciphers
        server = try JSONSerialization.data(withJSONObject: root); disk = cache(server)
        vault.lock(); vault.cache = disk; await vault.unlock(password: TEST_PASSWORD)
        let authorized = await vault.authorizeItem(Self.itemID, password: TEST_PASSWORD)
        XCTAssertTrue(authorized)
        await vault.sync(); XCTAssertTrue(vault.canReveal(try XCTUnwrap(vault.items.first)))
        XCTAssertEqual(vault.editorAccess(itemID: Self.itemID, requires: \.canDuplicate), .allowed)
        server = try changedServer(); await vault.sync()
        XCTAssertFalse(vault.canReveal(try XCTUnwrap(vault.items.first)))
        XCTAssertEqual(vault.editorAccess(itemID: Self.itemID, requires: \.canDuplicate), .denied)
    }

    func testOfflineAndConflictLayoutsRetainTheCapturedDraft() async throws {
        let item = try XCTUnwrap(vault.items.first)
        // Re-evaluate the editor with a new item after sync, as its parent does.
        // @State must retain both the draft and the original revision.
        struct Fixture: View {
            let vault: VaultSession
            let id: String
            var body: some View {
                if let current = vault.items.first(where: { $0.id == id }) {
                    RecordlessLogin(vault: vault, item: current)
                }
            }
        }
        struct RecordlessLogin: View {
            let vault: VaultSession
            let item: VaultItem
            var body: some View { LoginEditor(vault: vault, item: item).environment(\.scenePhase, .active).unredacted() }
        }
        let view = Fixture(vault: vault, id: item.id)
        #if os(macOS)
        let host = NSHostingController(rootView: view.frame(width: 580, height: 680))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 580, height: 680), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentViewController = host; window.makeKeyAndOrderFront(nil)
        #else
        let host = UIHostingController(rootView: view)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
        host.view.frame = window.bounds
        #endif
        try await Task.sleep(for: .milliseconds(150))
        server = try changedServer(); revision = 2; await vault.sync(automatic: true)
        SyncProtocol.handler = { _ in throw URLError(.notConnectedToInternet) }
        await vault.sync()
        try await Task.sleep(for: .milliseconds(150))
        #if os(macOS)
        host.view.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
        host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        window.orderOut(nil)
        #else
        host.view.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image)
        window.isHidden = true
        #endif
        attachment.name = "Conflict preserves public draft"; attachment.lifetime = .keepAlways; add(attachment)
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
