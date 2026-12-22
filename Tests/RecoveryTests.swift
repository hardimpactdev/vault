import XCTest
import BitwardenSdk
import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif
@testable import Vault

final class RecoveryTests: XCTestCase {
    private static let itemID = "00000000-0000-0000-0000-000000000099"
    private static func sdk() async throws -> Client {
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
    private static func cipher(client: Client) async throws -> [String: Any] {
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
    private static func cache(_ object: [String: Any]) throws -> EncryptedVault {
        let raw = try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": [object]])
        return EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: raw, syncedAt: .now)
    }
    func testHistoryUsesSDKAndTrashNeverBecomesAnAutoFillCandidate() async throws {
        let client = try await Self.sdk()
        var object = try await Self.cipher(client: client)
        var stored = try Self.cache(object)
        let active = try await VaultReader.read(client: client, response: stored.response(), scope: .fullVault, vault: stored)
        XCTAssertEqual(active.items.first?.passwordHistory.first?.password, "previous-public-password")
        XCTAssertEqual(active.items.first?.password, "current-public-password")
        let fill = try await VaultReader.read(client: client, response: stored.response(), scope: .autoFill(recordID: nil), vault: stored)
        XCTAssertTrue(try XCTUnwrap(fill.items.first).passwordHistory.isEmpty)
        object["deletedDate"] = "2026-10-12T01:00:00Z"; stored = try Self.cache(object)
        let deleted = try await VaultReader.read(client: client, response: stored.response(), scope: .fullVault, vault: stored)
        XCTAssertTrue(deleted.items.isEmpty); XCTAssertTrue(deleted.sshKeys.isEmpty)
        let trash = try XCTUnwrap(deleted.trash.first)
        XCTAssertNil(trash.password); XCTAssertNil(trash.username); XCTAssertNil(trash.totp)
        XCTAssertTrue(trash.passwordHistory.isEmpty); XCTAssertTrue(trash.canRestore)
        let noFill = try await VaultReader.read(client: client, response: stored.response(), scope: .autoFill(recordID: Self.itemID), vault: stored)
        XCTAssertTrue(noFill.items.isEmpty); XCTAssertTrue(noFill.trash.isEmpty)
    }
    @MainActor func testMalformedHistoryDoesNotHideLoginAndRepromptStillApplies() async throws {
        let client = try await Self.sdk()
        var object = try await Self.cipher(client: client)
        object["passwordHistory"] = [["password": "public-unsupported-history"],
            ["password": "public-corrupt-ciphertext", "lastUsedDate": "2026-10-12T00:00:00Z"]]
        object["reprompt"] = 1
        let stored = try Self.cache(object)
        let vault = isolatedVaultSession()
        vault.cache = stored
        await vault.unlock(password: TEST_PASSWORD); defer { vault.lock() }
        let item = try XCTUnwrap(vault.items.first)
        XCTAssertEqual(item.password, "current-public-password")
        XCTAssertTrue(item.historyUnavailable)
        XCTAssertFalse(vault.canReveal(item))
        let authorized = await vault.authorizeItem(item.id, password: TEST_PASSWORD)
        XCTAssertTrue(authorized); XCTAssertTrue(vault.canReveal(item))
        vault.revokeItemAccess(item.id); XCTAssertFalse(vault.canReveal(item))
    }

    @MainActor func testRecoveryLayoutsWithPublicFixtures() async throws {
        let client = try await Self.sdk()
        let object = try await Self.cipher(client: client)
        var deleted = object
        deleted["id"] = "00000000-0000-0000-0000-000000000098"
        deleted["deletedDate"] = "2026-10-12T01:00:00Z"
        let original = try Self.cache(object)
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: original.sync) as? [String: Any])
        root["ciphers"] = [object, deleted]
        let vault = isolatedVaultSession()
        vault.cache = EncryptedVault(version: 1, server: original.server, email: original.email,
            kdf: original.kdf, encryptedKey: original.encryptedKey, encryptedPrivateKey: original.encryptedPrivateKey,
            sync: try JSONSerialization.data(withJSONObject: root), syncedAt: .now)
        await vault.unlock(password: TEST_PASSWORD); defer { vault.lock() }
        XCTAssertEqual(vault.items.count, 1); XCTAssertEqual(vault.trash.count, 1)
        var views: [(String, AnyView)] = [
            ("Trash public fixture", AnyView(NavigationStack { TrashPage(vault: vault, nav: VaultNavigation()) })),
            ("History public fixture", AnyView(NavigationStack {
                Form { PasswordHistoryGroup(vault: vault, itemID: Self.itemID, copy: { _ in }, expanded: true) }
                    .formStyle(.grouped)
                    .navigationTitle("Public recovery fixture")
            }))
        ]
        let item = try XCTUnwrap(vault.items.first)
        #if os(macOS)
        views.append(("Entry actions public fixture", AnyView(NavigationStack { ItemDetailView(vault: vault, item: item) })))
        #else
        views.append(("Entry actions public fixture", AnyView(NavigationStack { ItemDetailView(vault: vault, item: item) })))
        if UIDevice.current.userInterfaceIdiom != .pad {
            views.append(("iPhone overview", AnyView(ContentView(vault: vault).environment(\.scenePhase, .active))))
        }
        if UIDevice.current.userInterfaceIdiom == .pad {
            for scheme in [ColorScheme.light, .dark] {
                views.append(("iPad overview \(scheme)", AnyView(ContentView(vault: vault)
                    .environment(\.scenePhase, .active).environment(\.colorScheme, scheme))))
            }
            views.append(("iPad entry detail", AnyView(ContentView(vault: vault, selection: item.id)
                .environment(\.scenePhase, .active))))
            views.append(("iPad compact window", AnyView(ContentView(vault: vault)
                .environment(\.scenePhase, .active).environment(\.horizontalSizeClass, .compact)
                .frame(width: 540, height: 720))))
        }

        #endif
        for (name, view) in views {
            #if os(macOS)
            let host = NSHostingController(rootView: view.unredacted())
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 800, height: 600), styleMask: [.titled], backing: .buffered, defer: false)
            window.contentViewController = host; window.setContentSize(NSSize(width: 800, height: 600)); window.makeKeyAndOrderFront(nil)
            try await Task.sleep(for: .milliseconds(200))
            host.view.layoutSubtreeIfNeeded()
            let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
            host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
            let image = try XCTUnwrap(bitmap.representation(using: .png, properties: [:]))
            let attachment = XCTAttachment(data: image, uniformTypeIdentifier: "public.png")
            window.orderOut(nil)
            #else
            let host = UIHostingController(rootView: view.unredacted())
            let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
            let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
            host.view.frame = window.bounds
            try await Task.sleep(for: .milliseconds(200))
            host.view.layoutIfNeeded()
            let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
            let attachment = XCTAttachment(image: image)
            window.isHidden = true
            #endif
            attachment.name = name; attachment.lifetime = .keepAlways; add(attachment)
        }
    }

    @MainActor func testRecoveryDoesNotSendTokenFromDifferentEpoch() async throws {
        let client = try await Self.sdk()
        var cache = try await Self.cache(Self.cipher(client: client))
        cache.epoch = UUID()
        var value: String?
        let credentials = VaultCredentials(read: { value }, save: { value = $0 }, delete: { _ in }, deleteCache: {})
        try credentials.store("public-old", for: cache)
        cache.epoch = UUID()
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root); RecoveryProtocol.handler = nil }
        let recovery = VaultWriteRecovery(directory: root)
        try recovery.mark()
        RecoveryProtocol.handler = { _ in XCTFail("No refresh on mismatch"); return (500, Data()) }
        let session = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [RecoveryProtocol.self]) },
            loadCache: { cache }, persistCache: { _ in XCTFail() }, credentials: credentials, localPreferences: nil)
        let allowed = await session.unlock(password: TEST_PASSWORD)
        XCTAssertFalse(allowed); XCTAssertTrue(recovery.required)
        XCTAssertTrue(session.error?.contains("Sign in again") == true)
    }

    @MainActor func testSoftDeleteRestoreRoundTripPreservesCiphertextAndClearsLockState() async throws {
        let client = try await Self.sdk()
        let login = try await Self.cipher(client: client)
        let registration = PasskeyRegistrationRequest(rpID: "example.com", userName: "public-recovery",
            userHandle: Data([1, 2, 3]), clientDataHash: Data(repeating: 7, count: 32), algorithms: [-7], excludedIDs: [])
        let created = try await PasskeyRegistration.prepare(client: client, request: registration, existing: [],
            target: PasskeySaveTarget(raw: JSONSerialization.data(withJSONObject: login)), authorized: { true })
        let original = try XCTUnwrap(JSONSerialization.jsonObject(with: created.payload) as? [String: Any])
        var server = original
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory); RecoveryProtocol.handler = nil }
        var persisted: EncryptedVault?
        let recovery = VaultWriteRecovery(directory: directory)
        let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [RecoveryProtocol.self]) }, loadCache: { nil },
            persistCache: { persisted = $0 }, refreshToken: { "public-refresh" }, localPreferences: nil)
        vault.cache = try Self.cache(server)
        await vault.unlock(password: TEST_PASSWORD); defer { vault.lock() }
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
        var mutations: [String] = []
        RecoveryProtocol.handler = { request in
            let path = request.url!.path
            if path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer public-token")
            if path.hasSuffix("/delete") || path.hasSuffix("/restore") {
                XCTAssertEqual(request.httpMethod, "PUT")
                XCTAssertNil(request.httpBody); XCTAssertNil(request.httpBodyStream)
                mutations.append(path)
                server["deletedDate"] = path.hasSuffix("/delete") ? "2026-10-12T01:00:00Z" : NSNull()
                server["revisionDate"] = "2026-10-12T0\(mutations.count):00:00Z"
                return (200, Data())
            }
            if path == "/api/sync" { return (200, try! Self.cache(server).sync) }
            return (200, try! JSONSerialization.data(withJSONObject: server))
        }
        let deleted = await vault.setTrashed(itemID: Self.itemID, trashed: true)
        XCTAssertTrue(deleted, vault.error ?? "")
        XCTAssertTrue(vault.items.isEmpty); XCTAssertEqual(vault.trash.count, 1)
        XCTAssertFalse(recovery.required)
        let restored = await vault.setTrashed(itemID: Self.itemID, trashed: false)
        XCTAssertTrue(restored, vault.error ?? "")
        XCTAssertTrue(vault.trash.isEmpty)
        XCTAssertEqual(vault.items.first?.passwordHistory.first?.password, "previous-public-password")
        XCTAssertEqual(vault.items.first?.password, "current-public-password")
        let disk = try XCTUnwrap(persisted)
        XCTAssertFalse(String(decoding: disk.sync, as: UTF8.self).contains("previous-public-password"))
        XCTAssertFalse(String(decoding: disk.sync, as: UTF8.self).contains("current-public-password"))
        for key in ["key", "name", "notes", "login", "passwordHistory", "opaqueFutureField"] {
            XCTAssertEqual(NSDictionary(dictionary: [key: original[key]!]), NSDictionary(dictionary: [key: server[key]!]))
        }
        XCTAssertEqual(mutations, ["/api/ciphers/\(Self.itemID)/delete", "/api/ciphers/\(Self.itemID)/restore"])
        let assertion = PasskeyRequest(rpID: registration.rpID, clientDataHash: registration.clientDataHash,
            allowedIDs: [created.result.credentialId])
        let keys = try await Passkeys.read(client: client, cache: disk, request: assertion)
        XCTAssertEqual(keys.count, 1)
        let signed = try await Passkeys.assert(client: client, selected: XCTUnwrap(keys.first), request: assertion, stillAuthorized: { true })
        XCTAssertEqual(signed.credentialId, created.result.credentialId)
        vault.lock(); XCTAssertTrue(vault.trash.isEmpty); XCTAssertTrue(vault.items.isEmpty)
    }
    @MainActor func testChangedPermissionsRevisionAndAmbiguousWriteFailClosed() async throws {
        let client = try await Self.sdk()
        let original = try await Self.cipher(client: client)
        for mode in ["revision", "permission", "delete-permission", "organization", "connection", "wrong-state", "cache-failure"] {
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: directory); RecoveryProtocol.handler = nil }
            let recovery = VaultWriteRecovery(directory: directory)
            let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
                apiFactory: { try VaultAPI(server: $0, protocolClasses: [RecoveryProtocol.self]) }, loadCache: { nil },
                persistCache: { _ in if mode == "cache-failure" { throw VaultError.message("Public failure") } }, refreshToken: { "public-refresh" }, localPreferences: nil)
            vault.cache = try Self.cache(original)
            await vault.unlock(password: TEST_PASSWORD)
            XCTAssertTrue(vault.isUnlocked)
            var mutations = 0
            RecoveryProtocol.handler = { request in
                if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
                if request.url?.path.hasSuffix("/delete") == true { mutations += 1; return (mode == "connection" ? 503 : 200, Data()) }
                var current = original
                if mode == "revision" { current["revisionDate"] = "2026-10-12T02:00:00Z" }
                if mode == "permission" { current["edit"] = false }
                if mode == "delete-permission" { current["permissions"] = ["delete": false, "restore": false] }
                if mode == "organization" { current["organizationId"] = UUID().uuidString }
                if request.url?.path == "/api/sync" {
                    if mode == "cache-failure" { current["deletedDate"] = "2026-10-12T01:00:00Z" }
                    return (200, try! Self.cache(current).sync)
                }
                return (200, try! JSONSerialization.data(withJSONObject: current))
            }
            let result = await vault.setTrashed(itemID: Self.itemID, trashed: true)
            XCTAssertFalse(result, mode)
            let wrote = ["connection", "wrong-state", "cache-failure"].contains(mode)
            XCTAssertEqual(mutations, wrote ? 1 : 0, mode)
            XCTAssertTrue(recovery.required, mode)
            XCTAssertFalse(vault.isUnlocked, mode)
            XCTAssertTrue(vault.items.isEmpty, mode)
            XCTAssertTrue(vault.trash.isEmpty, mode)
            vault.lock()
        }
    }
}

private final class RecoveryProtocol: URLProtocol, @unchecked Sendable {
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
