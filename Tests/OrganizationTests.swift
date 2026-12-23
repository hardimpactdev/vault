import XCTest
import BitwardenSdk
import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif
@testable import Vault

@MainActor final class OrganizationTests: XCTestCase {
    private let userID = "060000fb-0922-4dd3-b170-6e15cb5df8c8"
    private let collectionID = "00000000-0000-0000-0000-000000000040"
    private let itemID = "00000000-0000-0000-0000-000000000041"
    private let connection = DatabaseConnection(driver: "postgresql", host: "db.example.test", port: 5432,
        database: "orbit", username: "reader", password: "public-database-test-password", tls: "verify-full")

    private func client() async throws -> Client {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        try await client.platform().loadFlags(flags: ["pm-34500-strict-cipher-decryption": true])
        let kdf = Kdf.pbkdf2(iterations: 600_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(userId: userID, kdfParams: kdf,
            email: TEST_EMAIL, accountCryptographicState: .v1(privateKey: ORG_TEST_PRIVATE_KEY),
            method: .masterPasswordUnlock(password: TEST_PASSWORD, masterPasswordUnlock: MasterPasswordUnlockData(
                kdf: kdf, masterKeyWrappedUserKey: ORG_TEST_WRAPPED_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        return client
    }

    private func fixture(client: Client, login: Bool = false, ssh: SshKeyView? = nil) async throws -> [String: Any] {
        try await client.crypto().initializeOrgCrypto(req: InitOrgCryptoRequest(organizationKeys: [ORG_TEST_ID: ORG_TEST_KEY]))
        let collection = try client.collections().encrypt(collectionView: CollectionView(id: collectionID,
            organizationId: ORG_TEST_ID, name: "Production", externalId: nil,
            hidePasswords: false, readOnly: true, manage: false, type: .sharedCollection))
        let view = CipherView(id: itemID, organizationId: ORG_TEST_ID, folderId: nil, collectionIds: [collectionID],
            key: nil, name: "Orbit production", notes: "Public database fixture", type: ssh != nil ? .sshKey : login ? .login : .secureNote,
            login: login ? LoginView(username: "public@example.test", password: "public-org-password",
                passwordRevisionDate: nil, uris: [LoginUriView(uri: "https://example.test", match: .host, uriChecksum: nil)],
                totp: "JBSWY3DPEHPK3PXP", autofillOnPageLoad: nil, fido2Credentials: nil) : nil,
            identity: nil, card: nil, secureNote: login || ssh != nil ? nil : SecureNoteView(type: .generic), sshKey: ssh,
            bankAccount: nil, driversLicense: nil, passport: nil, favorite: false, reprompt: .none,
            organizationUseTotp: false, edit: false, permissions: nil, viewPassword: true,
            localData: nil, attachments: nil, attachmentDecryptionFailures: nil, fields: connection.fields,
            passwordHistory: nil, creationDate: .now, deletedDate: nil, revisionDate: .now, archivedDate: nil, partial: false)
        let cipher = try await client.vault().ciphers().encrypt(cipherView: view).cipher
        let fields = (cipher.fields ?? []).map { ["name": $0.name as Any, "value": $0.value as Any, "type": $0.type.rawValue] as [String: Any] }
        var item: [String: Any] = ["id": itemID, "organizationId": ORG_TEST_ID, "collectionIds": [collectionID],
            "name": cipher.name as Any, "notes": cipher.notes as Any, "type": 2, "secureNote": ["type": 0],
            "fields": fields, "edit": false, "viewPassword": true, "revisionDate": "2026-10-11T00:00:00Z"]
        item["key"] = cipher.key
        if let ssh = cipher.sshKey {
            item["type"] = 5; item.removeValue(forKey: "secureNote")
            item["sshKey"] = ["privateKey": ssh.privateKey, "publicKey": ssh.publicKey as Any, "keyFingerprint": ssh.fingerprint as Any]
        }
        if let login = cipher.login {
            item["type"] = 1; item.removeValue(forKey: "secureNote")
            item["login"] = ["username": login.username as Any, "password": login.password as Any, "totp": login.totp as Any,
                             "uris": (login.uris ?? []).map { ["uri": $0.uri as Any, "match": 1, "uriChecksum": $0.uriChecksum as Any] }]
        }
        let personal = try await LoginDraft.payload(raw: nil,
            draft: LoginDraft(name: "Personal", username: "public", password: "public-password"), client: client)
        return ["profile": ["id": userID, "organizations": [["id": ORG_TEST_ID, "name": "Orbit", "key": ORG_TEST_KEY, "status": 2, "enabled": true]]],
            "collections": [["id": collectionID, "organizationId": ORG_TEST_ID, "name": collection.name,
                "readOnly": true, "hidePasswords": false, "manage": false]],
            "ciphers": [item, try JSONSerialization.jsonObject(with: personal)]]
    }

    private func cache(_ root: [String: Any]) throws -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 600_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: ORG_TEST_WRAPPED_KEY, encryptedPrivateKey: ORG_TEST_PRIVATE_KEY,
            sync: try JSONSerialization.data(withJSONObject: root), syncedAt: .now)
    }

    private func read(_ root: [String: Any], client: Client, scope: VaultReadScope = .fullVault) async throws -> VaultReader.Result {
        let cache = try cache(root)
        return try await VaultReader.read(client: client, response: cache.response(), scope: scope, vault: cache)
    }

    func testNativeAndSafariOffersFailAfterAnotherProcessReplacesSharedSnapshot() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("vault-v1.json")
        let root = try await fixture(client: client(), login: true)
        let original = try cache(root)
        let site = "https://example.test"
        func provider(_ scope: VaultReadScope) async -> VaultSession {
            let session = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {},
                readScope: scope, recovery: .init(directory: directory),
                loadCache: { try VaultStorage.loadSharedWithoutMigration(from: file) },
                credentials: .init(read: { nil }, save: { _ in }, delete: { _ in }, deleteCache: {}), localPreferences: nil)
            await session.unlock(password: TEST_PASSWORD)
            return session
        }
        for change in ["permission", "reprompt", "archived", "removed", "replacement", "revision"] {
            try VaultStorage.save(original, to: file)
            let native = await provider(.autoFill(recordID: nil))
            let safari = await provider(.browser)
            defer { native.lock(); safari.lock() }
            let receipt = try XCTUnwrap(native.providerReceipt())
            XCTAssertTrue(native.acceptsProviderReceipt(receipt))
            XCTAssertEqual(native.autoFillLogin(id: itemID, services: [site])?.password, "public-org-password")
            XCTAssertNotNil(try native.verificationCode(itemID: itemID, at: .now))

            var selections: [(SafariCredentialBroker, SafariFillRequest)] = []
            for mode in ["login", "code"] {
                let broker = SafariCredentialBroker(vault: safari)
                var request = SafariFillRequest(id: UUID().uuidString, action: "list", url: site,
                    tab: 1, document: UUID().uuidString, mode: mode)
                let list = await broker.handle(request)
                XCTAssertEqual(list.suggestions?.first?.id, itemID)
                request.action = "select"; request.itemID = itemID; request.token = try XCTUnwrap(list.token)
                selections.append((broker, request))
            }
            var changed = root
            var rows = try XCTUnwrap(root["ciphers"] as? [[String: Any]])
            switch change {
            case "permission": rows[0]["viewPassword"] = false
            case "reprompt": rows[0]["reprompt"] = 1
            case "archived": rows[0]["archivedDate"] = "2026-10-12T00:00:00Z"
            case "removed": rows.removeFirst()
            case "replacement":
                let replacement = try await fixture(client: client(), login: true)
                rows[0] = try XCTUnwrap((replacement["ciphers"] as? [[String: Any]])?.first)
            default: rows[0]["revisionDate"] = "2026-10-12T00:00:00Z"
            }
            changed["ciphers"] = rows
            // Same account and epoch, no notification, still-open pickers.
            try VaultStorage.save(cache(changed), to: file)
            XCTAssertNil(native.autoFillLogin(id: itemID, services: [site]), change)
            XCTAssertNil(try native.verificationCode(itemID: itemID, at: .now), change)
            XCTAssertFalse(native.canReleaseCredentials(), change)
            XCTAssertNil(native.providerReceipt(), change)
            XCTAssertFalse(native.acceptsProviderReceipt(receipt), change)
            for (broker, selection) in selections {
                let reply = await broker.handle(selection)
                XCTAssertNil(reply.credential, change)
                XCTAssertEqual(reply.status, "locked", change)
            }
        }
    }

    func testSharedSSHPrivateKeyRequiresCurrentCollectionViewPermission() async throws {
        let client = try await client()
        let key = try client.ssh().generateSshKey(keyAlgorithm: .ed25519)
        var root = try await fixture(client: client, ssh: key)
        let session = isolatedVaultSession()
        session.cache = try cache(root); await session.unlock(password: TEST_PASSWORD)
        defer { session.lock() }
        let source = try XCTUnwrap(session.sshPrivateKeySource(itemID: itemID))
        let value = try await session.sshPrivateKey(itemID: itemID, source: source)
        XCTAssertEqual(value, key.privateKey, "Read-only collection may still permit viewing")
        var collections = try XCTUnwrap(root["collections"] as? [[String: Any]])
        collections[0]["hidePasswords"] = true; root["collections"] = collections
        session.cache = try cache(root) // The old summary must not override fresh restrictions.
        do {
            _ = try await session.sshPrivateKey(itemID: itemID, source: source)
            XCTFail("Hidden-password collection must deny export")
        } catch {}
        root["collections"] = []
        session.cache = try cache(root)
        do {
            _ = try await session.sshPrivateKey(itemID: itemID, source: source)
            XCTFail("Missing collection access must deny export")
        } catch {}
    }

    func testDuplicateDatabaseKeepsOrganizationCollectionsAndAllConnectionFields() async throws {
        let client = try await client()
        let root = try await fixture(client: client)
        var source = try XCTUnwrap((root["ciphers"] as? [[String: Any]])?.first)
        source["edit"] = true
        let raw = try JSONSerialization.data(withJSONObject: source)
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
        let isolated = try await EntryDuplicate.client(for: cipher, vault: cache(root), unlocked: client)
        let payload = try await EntryDuplicate.payload(raw: raw, name: "Database copy", notes: "New note", login: nil, client: isolated)
        var copy = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        copy["id"] = UUID().uuidString; copy["revisionDate"] = "2026-10-12T00:00:00Z"
        copy["edit"] = true; copy["viewPassword"] = true
        let result = try EntryDuplicate.verify(saved: JSONSerialization.data(withJSONObject: copy), payload: payload, sourceID: itemID)
        let view = try await isolated.vault().ciphers().decrypt(cipher: result.sdkValue())
        XCTAssertEqual(view.organizationId, ORG_TEST_ID); XCTAssertEqual(view.collectionIds, [collectionID])
        XCTAssertEqual(view.name, "Database copy")
        XCTAssertEqual(NSDictionary(dictionary: ["fields": copy["fields"]!]), NSDictionary(dictionary: ["fields": source["fields"]!]))
        let sourceView = try await isolated.vault().ciphers().decrypt(cipher: cipher.sdkValue())
        XCTAssertEqual(view.fields, sourceView.fields)
        XCTAssertNotEqual(result.id, itemID)
    }

    func testOrganizationDatabaseAndCollectionSDKRoundTrip() async throws {
        let client = try await client()
        let root = try await fixture(client: client)
        let encrypted = try cache(root)
        let serialized = String(decoding: encrypted.sync, as: UTF8.self)
        for secret in [connection.password, connection.host, "Production", "Orbit production"] {
            XCTAssertFalse(serialized.contains(secret))
        }
        let result = try await read(root, client: client)
        XCTAssertEqual(result.skipped, 0)
        XCTAssertEqual(result.items.count, 2)
        XCTAssertEqual(result.organizations.first?.name, "Orbit")
        XCTAssertEqual(result.collections.first?.name, "Production")
        XCTAssertEqual(result.collections.first?.readOnly, true)
        let item = try XCTUnwrap(result.items.first { $0.id == itemID })
        XCTAssertEqual(item.database, connection)
        XCTAssertEqual(item.typeLabel, "Database")
        XCTAssertTrue(item.displayFields.isEmpty)
        XCTAssertFalse(item.canEdit)
        XCTAssertFalse(item.serverAllowsEdit)
        XCTAssertTrue(VaultScope.collection(ORG_TEST_ID, collectionID).includes(item))
        XCTAssertFalse(VaultScope.personal.includes(item))
        XCTAssertTrue(VaultSearch.matches(item, query: "postgresql orbit db.example.test"))
        XCTAssertFalse(VaultSearch.matches(item, query: connection.password))
        XCTAssertNil(WebsiteIconDomain.host(for: item))
        let autoFill = try await read(root, client: client, scope: .autoFill(recordID: nil))
        XCTAssertEqual(autoFill.items.count, 1)
        XCTAssertFalse(autoFill.items.contains { $0.database != nil })
    }

    func testReadOnlySharedAttachmentCopy() async throws {
        let sdk = try await client()
        var root = try await fixture(client: sdk, login: true)
        var rows = try XCTUnwrap(root["ciphers"] as? [[String: Any]])
        let source = try XCTUnwrap(try cache(root).response().ciphers.first)
        let text = "-----BEGIN PRIVATE KEY-----\nZml4dHVyZQ==\n-----END PRIVATE KEY-----\n"
        let file = try AttachmentUpload.encrypt(bytes: Data(text.utf8), name: "AuthKey_Example.p8",
                                                cipher: source.sdkValue(), client: sdk)
        rows[0]["attachments"] = [["id": "fixture", "fileName": try XCTUnwrap(file.attachment.fileName),
                                   "key": try XCTUnwrap(file.attachment.key), "size": String(file.contents.count)]]
        root["ciphers"] = rows
        let server = try SharedEditHarness(root: root, cache: cache)
        defer { server.close() }
        let vault = try XCTUnwrap(server.vault)
        await vault.unlock(password: TEST_PASSWORD)
        let item = try XCTUnwrap(vault.items.first { $0.id == itemID })
        XCTAssertFalse(item.canManageAttachments)
        XCTAssertEqual(item.attachments.first?.name, "AuthKey_Example.p8")

        let original = try XCTUnwrap(SharedEditingProtocol.handler)
        var lockDuringDownload = false
        SharedEditingProtocol.handler = { [itemID] request in
            switch request.url?.path {
            case "/api/ciphers/\(itemID)/attachment/fixture":
                return (200, Data(#"{"id":"fixture","url":"/download"}"#.utf8))
            case "/download":
                XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
                if lockDuringDownload { vault.lock() }
                return (200, file.contents)
            default: return try original(request)
            }
        }
        var copied: [String] = []
        try await AttachmentText.copy("fixture", from: item, vault: vault) { value in
            vault.copyCredential(value, from: item, lifetime: 60) { value, lifetime in
                XCTAssertEqual(lifetime, 60)
                copied.append(value)
            }
        }
        XCTAssertEqual(copied, [text])
        lockDuringDownload = true
        do {
            try await AttachmentText.copy("fixture", from: item, vault: vault) { _ in XCTFail("Copied after lock") }
            XCTFail("Lock must cancel the copy")
        } catch is CancellationError {}
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertEqual(server.writes, 0)

        var collections = try XCTUnwrap(root["collections"] as? [[String: Any]])
        collections[0]["hidePasswords"] = true
        root["collections"] = collections
        let restricted = try await read(root, client: sdk)
        XCTAssertTrue(try XCTUnwrap(restricted.items.first { $0.id == itemID }).attachments.isEmpty)
    }

    func testMembershipRemovalAndRestrictionsFailClosed() async throws {
        let client = try await client()
        var root = try await fixture(client: client)
        var ciphers = try XCTUnwrap(root["ciphers"] as? [[String: Any]])
        for permission: Bool? in [false, nil] {
            ciphers[0]["viewPassword"] = permission
            root["ciphers"] = ciphers
            let result = try await read(root, client: client)
            let item = try XCTUnwrap(result.items.first { $0.id == itemID })
            XCTAssertFalse(item.canViewSecrets)
            XCTAssertNil(item.database); XCTAssertNil(item.password); XCTAssertNil(item.totp); XCTAssertNil(item.notes)
            XCTAssertTrue(item.fields.isEmpty); XCTAssertTrue(item.attachments.isEmpty)
            XCTAssertFalse(VaultSearch.matches(item, query: connection.host))
        }
        for (status, enabled) in [(0, true), (1, true), (-1, true), (2, false)] {
            root["profile"] = ["id": userID, "organizations": [["id": ORG_TEST_ID, "name": "Orbit", "key": ORG_TEST_KEY, "status": status, "enabled": enabled]]]
            let result = try await read(root, client: client)
            XCTAssertEqual(result.items.map(\.name), ["Personal"])
            XCTAssertTrue(result.organizations.isEmpty); XCTAssertTrue(result.collections.isEmpty)
        }
        // A previously used reader/client must not retain a removed membership.
        root["profile"] = ["id": userID]
        let removed = try await read(root, client: client)
        XCTAssertEqual(removed.items.map(\.name), ["Personal"])
        XCTAssertTrue(removed.organizations.isEmpty)
    }

    func testBrokenOrganizationDoesNotBlockOtherVaults() async throws {
        let client = try await client()
        var root = try await fixture(client: client)
        var profile = try XCTUnwrap(root["profile"] as? [String: Any])
        var organizations = try XCTUnwrap(profile["organizations"] as? [[String: Any]])
        organizations.append(["id": "00000000-0000-0000-0000-000000000099", "name": "Broken", "key": "invalid", "status": 2, "enabled": true])
        profile["organizations"] = organizations; root["profile"] = profile
        let result = try await read(root, client: client)
        XCTAssertEqual(result.items.count, 2)
        XCTAssertEqual(result.organizations.map(\.name), ["Orbit"])
        XCTAssertEqual(result.unavailableOrganizations, 1)
    }

    func testOrganizationLoginAutofillHonorsVisibility() async throws {
        let client = try await client()
        var root = try await fixture(client: client, login: true)
        let visible = try await read(root, client: client, scope: .autoFill(recordID: itemID))
        let item = try XCTUnwrap(visible.items.first)
        XCTAssertEqual(visible.items.count, 1)
        XCTAssertEqual(item.password, "public-org-password")
        XCTAssertFalse(item.canEdit)
        XCTAssertTrue(DomainMatcher.matches(item, services: ["https://example.test/login"]))
        XCTAssertFalse(AutoFillIndex.identities(for: visible.items).isEmpty)
        var ciphers = try XCTUnwrap(root["ciphers"] as? [[String: Any]])
        ciphers[0]["viewPassword"] = false; root["ciphers"] = ciphers
        let hidden = try await read(root, client: client, scope: .autoFill(recordID: itemID))
        XCTAssertTrue(hidden.items.isEmpty)
        let full = try await read(root, client: client)
        let restricted = try XCTUnwrap(full.items.first { $0.id == itemID })
        XCTAssertNil(restricted.password); XCTAssertNil(restricted.totp)
        XCTAssertTrue(restricted.fields.isEmpty)
        XCTAssertTrue(AutoFillIndex.identities(for: full.items).isEmpty)
    }

    func testDatabaseSchemaRejectsAmbiguityAndUnprotectedPasswords() {
        XCTAssertEqual(DatabaseConnection.parse(type: .secureNote, fields: connection.fields), connection)
        XCTAssertNil(DatabaseConnection.parse(type: .login, fields: connection.fields))
        XCTAssertNil(DatabaseConnection.parse(type: .secureNote, fields: connection.fields + [connection.fields[0]]))
        for (name, value, type) in [("vault.schema", "2", FieldType.text), ("password", "plain", .text),
                                  ("port", "65536", .text), ("host", "user:password@example.test/path", .text),
                                  ("driver", "unknown", .text), ("tls", "unknown", .text)] {
            let fields = connection.fields.filter { $0.name != name } + [FieldView(name: name, value: value, type: type, linkedId: nil)]
            XCTAssertNil(DatabaseConnection.parse(type: .secureNote, fields: fields))
        }
    }

    func testDatabaseLayoutWithPublicFixture() async throws {
        let client = try await client()
        let result = try await read(try await fixture(client: client), client: client)
        let session = isolatedVaultSession()
        session.cache = nil; session.items = result.items
        session.organizations = result.organizations; session.collections = result.collections
        session.isUnlocked = true
        captureLayout(session)
    }

    private func captureLayout(_ session: VaultSession) {
        #if os(macOS)
        let controller = NSHostingController(rootView: MacContentView(vault: session, selection: itemID)
            .environment(\.scenePhase, .active).unredacted())
        let host = controller.view
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1060, height: 740), styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        window.contentViewController = controller
        window.setContentSize(NSSize(width: 1060, height: 740)); window.makeKeyAndOrderFront(nil)
        host.layoutSubtreeIfNeeded(); RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        if let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) {
            host.cacheDisplay(in: host.bounds, to: bitmap)
            if let data = bitmap.representation(using: .png, properties: [:]) {
                let attachment = XCTAttachment(data: data, uniformTypeIdentifier: "public.png")
                attachment.name = "Database detail - public fixture"; attachment.lifetime = .keepAlways; add(attachment)
            }
        }
        window.orderOut(nil)
        #else
        let host = UIHostingController(rootView: ContentView(vault: session, selection: itemID)
            .environment(\.scenePhase, .active).environment(\.horizontalSizeClass, .regular).unredacted())
        let window = UIWindow(frame: CGRect(x: 0, y: 0, width: 1194, height: 834))
        window.rootViewController = host; window.makeKeyAndVisible()
        host.view.frame = window.bounds; host.view.layoutIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in
            host.view.drawHierarchy(in: host.view.bounds, afterScreenUpdates: true)
        }
        let attachment = XCTAttachment(image: image)
        attachment.name = "Database detail - public fixture"; attachment.lifetime = .keepAlways; add(attachment)
        window.isHidden = true
        #endif
    }

    func testOfflineUnlockAndLockClearSharedMetadata() async throws {
        let client = try await client()
        let root = try await fixture(client: client)
        let session = isolatedVaultSession()
        session.cache = try cache(root)
        await session.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(session.isUnlocked)
        XCTAssertEqual(session.organizations.count, 1)
        XCTAssertEqual(session.collections.count, 1)
        XCTAssertEqual(session.items.count, 2)
        session.lock()
        XCTAssertTrue(session.organizations.isEmpty); XCTAssertTrue(session.collections.isEmpty); XCTAssertTrue(session.items.isEmpty)
        XCTAssertFalse(session.isUnlocked)
    }
    private func editableServer(login: Bool = true, missingTLS: Bool = false) async throws -> SharedEditHarness {
        let sdk = try await client()
        var root = try await fixture(client: sdk, login: login)
        var ciphers = try XCTUnwrap(root["ciphers"] as? [[String: Any]])
        let fields = try XCTUnwrap(ciphers[0]["fields"] as? [[String: Any]])
        ciphers[0]["fields"] = missingTLS ? Array(fields.dropLast()) : []
        ciphers[0]["edit"] = true
        ciphers[0]["opaqueFutureCiphertext"] = ciphers[0]["notes"]
        root["ciphers"] = ciphers
        var collections = try XCTUnwrap(root["collections"] as? [[String: Any]])
        collections[0]["readOnly"] = false; root["collections"] = collections
        let server = try SharedEditHarness(root: root, cache: cache)
        await server.vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(server.vault.isUnlocked, server.vault.error ?? "")
        XCTAssertTrue(server.vault.items.first(where: { $0.id == itemID })?.sharedEditable == true)
        return server
    }

    func testPasswordSaveRejectsExplicitSharedUpdateAndCreatesPersonalLoginAfterRefresh() async throws {
        let server = try await editableServer(); defer { server.close() }
        let vault = try XCTUnwrap(server.vault)
        let shared = try XCTUnwrap(vault.items.first { $0.id == itemID })
        let request = PasswordSaveRequest(service: "https://example.test", username: "public@example.test",
                                          password: "public-org-password")
        XCTAssertTrue(shared.canEdit)
        XCTAssertFalse(request.matches(shared))
        let updated = await vault.savePassword(request, choice: .init(accessRevision: vault.accessRevision, item: shared),
                                               explicitSelection: true)
        XCTAssertFalse(updated)
        XCTAssertEqual(server.writes, 0)
        let created = await vault.savePassword(request, choice: .init(accessRevision: vault.accessRevision))
        XCTAssertTrue(created, vault.error ?? "")
        XCTAssertEqual(server.writes, 1)
        XCTAssertEqual(vault.items.filter(request.matches).map(\.organizationID), [nil])
        XCTAssertTrue(vault.items.contains { $0.id == itemID && $0.canEdit && $0.organizationID == ORG_TEST_ID })
    }

    func testAutoFillPasswordSaveFiltersWritableSharedLoginFromMatchingAndSearch() async throws {
        let server = try await editableServer(); defer { server.close() }
        let result = try await read(server.root, client: client(), scope: .autoFill(recordID: nil))
        let shared = try XCTUnwrap(result.items.first { $0.id == itemID })
        XCTAssertTrue(shared.canEdit)
        let request = PasswordSaveRequest(service: "https://example.test", username: "public@example.test",
                                          password: "public-new-password")
        XCTAssertTrue(result.items.filter(request.matches).isEmpty)
        XCTAssertTrue(PasswordSave.updateTargets(in: result.items, search: shared.name).isEmpty)
        XCTAssertEqual(PasswordSave.updateTargets(in: result.items, search: "").map(\.name), ["Personal"])
    }

    func testSharedPermissionMatrixRequiresExplicitViewAndEdit() async throws {
        let server = try await editableServer(); defer { server.close() }
        let original = server.root
        for (readOnly, hidden, manage, expected) in [(false, false, false, true), (false, false, true, true), (true, false, false, false), (false, true, false, false), (true, true, true, false)] {
            var root = original
            var collections = try XCTUnwrap(root["collections"] as? [[String: Any]])
            collections[0]["readOnly"] = readOnly; collections[0]["hidePasswords"] = hidden; collections[0]["manage"] = manage
            root["collections"] = collections
            let response = try cache(root).response()
            XCTAssertEqual(OrganizationEditing.canEdit(response.ciphers[0], response: response), expected)
        }
        for flag in ["edit", "viewPassword"] {
            server.root = original; var ciphers = server.ciphers; ciphers[0][flag] = false; server.ciphers = ciphers
            let response = try cache(server.root).response()
            XCTAssertFalse(OrganizationEditing.canEdit(response.ciphers[0], response: response))
        }
    }

    func testSharedLoginEditUsesOrganizationKeyPreservesMetadataAndHistory() async throws {
        let server = try await editableServer(); defer { server.close() }
        let old = try XCTUnwrap(server.vault.items.first { $0.id == itemID })
        let source = server.ciphers[0]
        var draft = LoginDraft(name: "Shared login edited", username: "new-public-user", password: "new-public-password", notes: "Shared notes", websites: "https://example.test", totp: "jbsw-y3dp ehpk-3pxp-aa======")
        var props = EntryProperties(item: old); try props.setTags(["Orbit", "Laravel Cloud"]); draft.properties = props
        let saved = await server.vault.saveLogin(draft, itemID: itemID, revision: server.vault.editRevision(itemID: itemID))
        XCTAssertTrue(saved, server.vault.error ?? ""); XCTAssertEqual(server.writes, 1)
        let updated = try XCTUnwrap(server.vault.items.first { $0.id == itemID })
        XCTAssertEqual(updated.password, draft.password); XCTAssertEqual(updated.tags, ["Orbit", "Laravel Cloud"])
        XCTAssertTrue(server.vault.isUnlocked)
        XCTAssertEqual(updated.totp, "JBSWY3DPEHPK3PXPAA")
        XCTAssertEqual(updated.passwordHistory.first?.password, old.password)
        let raw = try XCTUnwrap(server.ciphers.first { $0["id"] as? String == itemID })
        XCTAssertEqual(raw["key"] as? String, source["key"] as? String)
        XCTAssertEqual(raw["opaqueFutureCiphertext"] as? String, source["opaqueFutureCiphertext"] as? String)
        XCTAssertEqual(raw["organizationId"] as? String, ORG_TEST_ID)
        XCTAssertEqual(raw["collectionIds"] as? [String], [collectionID])
        let personal = try await client()
        do { _ = try await personal.vault().ciphers().decrypt(cipher: JSONDecoder().decode(EncryptedCipher.self, from: SharedEditHarness.data(raw)).sdkValue()); XCTFail("Organization ciphertext decrypted without its key") }
        catch {}
        XCTAssertNil(try server.pending.load()); XCTAssertFalse(server.recovery.required)
    }

    func testDuplicateEditableSharedLoginStaysInItsOrganizationAndCollection() async throws {
        let server = try await editableServer(); defer { server.close() }
        let old = try XCTUnwrap(server.vault.items.first { $0.id == itemID })
        XCTAssertTrue(server.vault.duplicateAllowsEditing(old))
        var draft = LoginDraft(name: "Shared login copy", username: "copy-public-user", password: "copy-public-password",
            notes: "Copied shared notes", websites: "https://example.test", totp: old.totp ?? "")
        // LoginEditor always attaches EntryProperties when duplicating a login.
        var props = EntryProperties(item: old)
        props.fields.append(CustomFieldDraft(name: "Environment", value: "staging", type: .text))
        try props.setTags(["Orbit"])
        draft.properties = props
        let copyID = await server.vault.duplicateEntry(itemID: itemID, revision: server.vault.editRevision(itemID: itemID),
            name: draft.name, notes: draft.notes, login: draft)
        let id = try XCTUnwrap(copyID, server.vault.error ?? "")
        XCTAssertNotEqual(id, itemID); XCTAssertEqual(server.writes, 1)
        let raw = try XCTUnwrap(server.ciphers.first { $0["id"] as? String == id })
        XCTAssertEqual(raw["organizationId"] as? String, ORG_TEST_ID)
        XCTAssertEqual(raw["collectionIds"] as? [String], [collectionID])
        let copy = try XCTUnwrap(server.vault.items.first { $0.id == id })
        XCTAssertEqual(copy.organizationID, ORG_TEST_ID)
        XCTAssertEqual(copy.collectionIDs, [collectionID])
        XCTAssertEqual(copy.name, draft.name); XCTAssertEqual(copy.username, draft.username); XCTAssertEqual(copy.password, draft.password)
        XCTAssertEqual(copy.tags, ["Orbit"])
        XCTAssertTrue(copy.fields.contains { $0.name == "Environment" && $0.value == "staging" })
        let source = try XCTUnwrap(server.ciphers.first { $0["id"] as? String == itemID })
        XCTAssertEqual(source["revisionDate"] as? String, "2026-10-11T00:00:00Z")
        let personal = try await client()
        do { _ = try await personal.vault().ciphers().decrypt(cipher: JSONDecoder().decode(EncryptedCipher.self, from: SharedEditHarness.data(raw)).sdkValue()); XCTFail("Organization ciphertext decrypted without its key") }
        catch {}
    }

    func testDuplicateEditableSharedNoteStaysInOrgAndSharedDatabaseStaysReadOnly() async throws {
        let noteServer = try await editableServer(login: false); defer { noteServer.close() }
        let note = try XCTUnwrap(noteServer.vault.items.first { $0.id == itemID })
        XCTAssertFalse(note.canEdit) // Generic duplicate path (not LoginEditor)
        let copyID = await noteServer.vault.duplicateEntry(itemID: itemID, revision: noteServer.vault.editRevision(itemID: itemID),
            name: "Shared note copy", notes: "Copied shared note body")
        let id = try XCTUnwrap(copyID, noteServer.vault.error ?? "")
        let raw = try XCTUnwrap(noteServer.ciphers.first { $0["id"] as? String == id })
        XCTAssertEqual(raw["organizationId"] as? String, ORG_TEST_ID)
        XCTAssertEqual(raw["collectionIds"] as? [String], [collectionID])
        let copy = try XCTUnwrap(noteServer.vault.items.first { $0.id == id })
        XCTAssertEqual(copy.name, "Shared note copy"); XCTAssertEqual(copy.notes, "Copied shared note body")

        // A shared Orbit database entry remains read-only even if collection/item flags allow edits.
        let sdk = try await client()
        var root = try await fixture(client: sdk, login: false)
        var ciphers = try XCTUnwrap(root["ciphers"] as? [[String: Any]])
        ciphers[0]["edit"] = true; root["ciphers"] = ciphers
        var collections = try XCTUnwrap(root["collections"] as? [[String: Any]])
        collections[0]["readOnly"] = false; root["collections"] = collections
        let result = try await read(root, client: sdk)
        let db = try XCTUnwrap(result.items.first { $0.id == itemID })
        XCTAssertNotNil(db.database)
        XCTAssertFalse(db.sharedEditable)
        XCTAssertFalse(db.canEdit)
        XCTAssertFalse(db.canEditDatabase)
        XCTAssertFalse(db.canEditRecord)
        XCTAssertFalse(db.canEditProperties)
    }

    func testSharedDatabaseRepairIsRejectedBeforeSubmission() async throws {
        let server = try await editableServer(login: false, missingTLS: true)
        defer { server.close() }
        let item = try XCTUnwrap(server.vault.items.first { $0.id == itemID })
        XCTAssertNil(item.database)
        var properties = EntryProperties(item: item)
        properties.fields.append(CustomFieldDraft(name: "tls", value: connection.tls))
        XCTAssertEqual(DatabaseConnection.parse(type: .secureNote, fields: properties.fields.map(\.sdkValue)), connection)
        let revision = server.vault.editRevision(itemID: itemID)
        let saved = await server.vault.saveProperties(properties, itemID: itemID, revision: revision)
        XCTAssertNil(saved)
        XCTAssertTrue(server.vault.error?.contains("Database") == true, server.vault.error ?? "")
        var note = RecordDraft(kind: .secureNote, item: item)
        note.properties = properties
        let edited = await server.vault.saveRecord(note, itemID: itemID, revision: revision)
        XCTAssertNil(edited)
        XCTAssertTrue(server.vault.error?.contains("Database") == true, server.vault.error ?? "")
        XCTAssertTrue(server.vault.isUnlocked)
        XCTAssertEqual(server.writes, 0)
        XCTAssertNil(try server.pending.load())
    }

    func testSharedNoteEditAndCreateLoginAndNoteOnline() async throws {
        let server = try await editableServer(login: false); defer { server.close() }
        let target = SharedDestination(organizationID: ORG_TEST_ID, collectionIDs: [collectionID])
        var note = RecordDraft(kind: .secureNote); note.name = "Edited shared note"; note.notes = "Public new body"
        let saved = await server.vault.saveRecord(note, itemID: itemID, revision: server.vault.editRevision(itemID: itemID))
        XCTAssertEqual(saved, itemID, server.vault.error ?? "")
        note.name = "New shared note"
        let created = await server.vault.saveRecord(note, itemID: nil, revision: nil, shared: target)
        XCTAssertNotNil(created, server.vault.error ?? "")
        let login = await server.vault.saveLogin(LoginDraft(name: "New shared login", username: "public", password: "public-password"), itemID: nil, revision: nil, shared: target)
        XCTAssertTrue(login, server.vault.error ?? ""); XCTAssertEqual(server.writes, 3)
        XCTAssertEqual(server.vault.items.filter { $0.organizationID == ORG_TEST_ID }.count, 3)
        XCTAssertNil(try server.pending.load())
    }

    func testSharedOfflineEditsAndCreationNeverQueue() async throws {
        let server = try await editableServer(); defer { server.close() }; server.online = false
        let target = SharedDestination(organizationID: ORG_TEST_ID, collectionIDs: [collectionID])
        let saved = await server.vault.saveLogin(LoginDraft(name: "Offline shared"), itemID: itemID, revision: server.vault.editRevision(itemID: itemID))
        XCTAssertFalse(saved); XCTAssertEqual(server.vault.error, OrganizationEditing.offline)
        let created = await server.vault.saveLogin(LoginDraft(name: "Offline shared new"), itemID: nil, revision: nil, shared: target)
        XCTAssertFalse(created); XCTAssertNil(try server.pending.load()); XCTAssertEqual(server.writes, 0)
    }

    func testSharedRevokedCollectionAndStaleRevisionRejectBeforeWrite() async throws {
        for change in ["readOnly", "hidePasswords", "revision", "opaque", "organization"] {
            let server = try await editableServer(); defer { server.close() }
            let revision = server.vault.editRevision(itemID: itemID)
            if ["readOnly", "hidePasswords"].contains(change) {
                var rows = server.root["collections"] as! [[String: Any]]; rows[0][change] = true; server.root["collections"] = rows
            } else {
                var rows = server.ciphers
                if change == "revision" { rows[0]["revisionDate"] = "2026-10-13T01:00:00Z" }
                if change == "opaque" { rows[0]["opaqueFutureCiphertext"] = rows[0]["name"] }
                if change == "organization" { rows[0]["organizationId"] = UUID().uuidString }
                server.ciphers = rows
            }
            let saved = await server.vault.saveLogin(LoginDraft(name: "Blocked save"), itemID: itemID, revision: revision)
            XCTAssertFalse(saved, change); XCTAssertEqual(server.writes, 0, change); XCTAssertNil(try server.pending.load())
            XCTAssertGreaterThan(server.revocations, 0, "Fresh access must revoke stale browser sessions even when saving is rejected")
        }
    }

    func testSharedLostReplyAndRevokedRightsAfterWriteRequireRecovery() async throws {
        for lost in [true, false] {
            let server = try await editableServer(); defer { server.close() }
            server.lostReply = lost
            if !lost { server.afterWrite = {
                var rows = server.root["collections"] as! [[String: Any]]; rows[0]["readOnly"] = true; server.root["collections"] = rows
            } }
            let saved = await server.vault.saveLogin(LoginDraft(name: "Unconfirmed shared save"), itemID: itemID, revision: server.vault.editRevision(itemID: itemID))
            XCTAssertFalse(saved); XCTAssertFalse(server.vault.isUnlocked); XCTAssertTrue(server.recovery.required)
            XCTAssertEqual(server.writes, 1); XCTAssertNil(try server.pending.load())
        }
    }

    func testSharedTagManagementAndFolderAssignmentOnline() async throws {
        let server = try await editableServer(); defer { server.close() }
        let result = await server.vault.applyTags(try server.vault.previewTags(.assign("Orbit", [itemID])))
        XCTAssertTrue(result.complete, result.issue ?? "")
        let merged = await server.vault.applyTags(try server.vault.previewTags(.rename("Orbit", "Launch")))
        XCTAssertTrue(merged.complete, merged.issue ?? "")
        let sdk = try await client()
        let folderID = "00000000-0000-0000-0000-000000000090"
        let folder = try sdk.vault().folders().encrypt(folder: FolderView(id: folderID, name: "Personal folder", revisionDate: .now))
        server.root["folders"] = [["id": folderID, "name": folder.name]]
        var properties = EntryProperties(item: try XCTUnwrap(server.vault.items.first { $0.id == itemID })); properties.folderID = folderID
        let saved = await server.vault.saveProperties(properties, itemID: itemID, revision: server.vault.editRevision(itemID: itemID))
        XCTAssertEqual(saved, itemID, server.vault.error ?? "")
        XCTAssertEqual(server.vault.items.first { $0.id == itemID }?.folderID, folderID)
        let preview = try server.vault.previewFolderDeletion(XCTUnwrap(server.vault.folders.first))
        XCTAssertFalse(preview.canApply)
        properties.folderID = nil
        let unfiled = await server.vault.saveProperties(properties, itemID: itemID, revision: server.vault.editRevision(itemID: itemID))
        XCTAssertEqual(unfiled, itemID, server.vault.error ?? ""); XCTAssertNil(try server.pending.load())
    }

    func testSharedMissingAmbiguousAndRotatedAccessRejectCreation() async throws {
        for change in ["missingFlag", "duplicateCollection", "missingCollection", "duplicateOrganization", "key", "membership"] {
            let server = try await editableServer(); defer { server.close() }
            var collections = server.root["collections"] as! [[String: Any]]
            var profile = server.root["profile"] as! [String: Any]
            var orgs = profile["organizations"] as! [[String: Any]]
            switch change {
            case "missingFlag": collections[0].removeValue(forKey: "hidePasswords")
            case "duplicateCollection": collections.append(collections[0])
            case "missingCollection": collections = []
            case "duplicateOrganization": orgs.append(orgs[0])
            case "key": orgs[0]["key"] = "invalid-public-fixture-key"
            default: orgs[0]["status"] = 1
            }
            server.root["collections"] = collections; profile["organizations"] = orgs; server.root["profile"] = profile
            let saved = await server.vault.saveLogin(LoginDraft(name: "Denied creation"), itemID: nil, revision: nil,
                shared: SharedDestination(organizationID: ORG_TEST_ID, collectionIDs: [collectionID]))
            XCTAssertFalse(saved, change); XCTAssertEqual(server.writes, 0); XCTAssertNil(try server.pending.load())
        }
    }

    func testSharedCollectionDisclosureAndMultipleCollectionPermissions() async throws {
        let server = try await editableServer(); defer { server.close() }
        var rows = server.root["collections"] as! [[String: Any]]
        rows[0]["hidePasswords"] = true; server.root["collections"] = rows
        await server.vault.sync()
        let hidden = try XCTUnwrap(server.vault.items.first { $0.id == itemID })
        XCTAssertFalse(hidden.canViewSecrets); XCTAssertNil(hidden.password); XCTAssertNil(hidden.notes)
        XCTAssertTrue(hidden.fields.isEmpty); XCTAssertFalse(hidden.canEdit)
        let autoFill = try await read(server.root, client: client(), scope: .autoFill(recordID: itemID))
        XCTAssertTrue(autoFill.items.isEmpty)
        let secondID = "00000000-0000-0000-0000-000000000042"
        var second = rows[0]; second["id"] = secondID; second["hidePasswords"] = false; second["readOnly"] = true
        rows.append(second); server.root["collections"] = rows
        var ciphers = server.ciphers; ciphers[0]["collectionIds"] = [collectionID, secondID]; server.ciphers = ciphers
        let response = try cache(server.root).response()
        XCTAssertTrue(OrganizationEditing.canEdit(response.ciphers[0], response: response))
        XCTAssertThrowsError(try OrganizationEditing.validate(SharedDestination(organizationID: ORG_TEST_ID, collectionIDs: [collectionID, secondID]), in: response))
    }

    func testSharedOfflinePropertiesAndTagsNeverQueue() async throws {
        let server = try await editableServer(); defer { server.close() }
        let preview = try server.vault.previewTags(.assign("Offline", [itemID]))
        let props = EntryProperties(item: server.vault.items.first { $0.id == itemID })
        server.online = false; await server.vault.sync()
        XCTAssertEqual(server.vault.syncIssue, .offline)
        let saved = await server.vault.saveProperties(props, itemID: itemID, revision: server.vault.editRevision(itemID: itemID))
        XCTAssertNil(saved)
        let result = await server.vault.applyTags(preview)
        XCTAssertFalse(result.complete); XCTAssertEqual(result.completed, 0)
        XCTAssertEqual(server.writes, 0); XCTAssertNil(try server.pending.load())
    }

    func testSharedCacheFailureAndLockAfterSubmissionNeverReplay() async throws {
        for failure in ["cache", "lock"] {
            let server = try await editableServer(); defer { server.close() }
            server.afterWrite = {
                if failure == "cache" { server.failPersist = true } else { server.vault.lock() }
            }
            let saved = await server.vault.saveLogin(LoginDraft(name: "Shared uncertain save"), itemID: itemID,
                revision: server.vault.editRevision(itemID: itemID))
            XCTAssertFalse(saved); XCTAssertFalse(server.vault.isUnlocked)
            XCTAssertTrue(server.recovery.required); XCTAssertNil(try server.pending.load()); XCTAssertEqual(server.writes, 1)
        }
    }

    func testSharedAttachmentURLRenewalAllowsEditButMetadataChangeBlocksIt() async throws {
        let server = try await editableServer(); defer { server.close() }
        var attachment: [String: Any] = ["id": "public-file", "size": "12", "fileName": server.ciphers[0]["name"]!,
                                         "url": "https://example.test/old", "opaque": ["v": "original"]]
        server.ciphers[0]["attachments"] = [attachment]
        await server.vault.sync(force: true)
        let revision = server.vault.editRevision(itemID: itemID)
        attachment["url"] = "https://example.test/new"
        server.ciphers[0]["attachments"] = [attachment]
        let saved = await server.vault.saveLogin(LoginDraft(name: "After URL renewal"), itemID: itemID, revision: revision)
        XCTAssertTrue(saved, server.vault.error ?? "")
        XCTAssertEqual(server.writes, 1)
        let index = try XCTUnwrap(server.ciphers.firstIndex { $0["id"] as? String == itemID })
        attachment["opaque"] = ["v": "changed"]
        server.ciphers[index]["attachments"] = [attachment]
        let rejected = await server.vault.saveLogin(LoginDraft(name: "Stale edit"), itemID: itemID,
                                                     revision: server.vault.editRevision(itemID: itemID))
        XCTAssertFalse(rejected)
        XCTAssertEqual(server.writes, 1)
    }

    func testSharedCollectionOrderingDoesNotCauseFalseConflict() async throws {
        let server = try await editableServer(); defer { server.close() }
        let secondID = "00000000-0000-0000-0000-000000000042"
        var collections = server.root["collections"] as! [[String: Any]]
        var second = collections[0]; second["id"] = secondID; collections.append(second); server.root["collections"] = collections
        var ciphers = server.ciphers; ciphers[0]["collectionIds"] = [collectionID, secondID]; server.ciphers = ciphers
        await server.vault.sync()
        ciphers[0]["collectionIds"] = [secondID, collectionID]; server.ciphers = ciphers
        server.afterWrite = {
            var rows = server.ciphers
            let index = rows.firstIndex { $0["id"] as? String == self.itemID }!
            rows[index]["collectionIds"] = [self.collectionID, secondID]; server.ciphers = rows
        }
        let saved = await server.vault.saveLogin(LoginDraft(name: "Same shared collections"), itemID: itemID,
            revision: server.vault.editRevision(itemID: itemID))
        XCTAssertTrue(saved, server.vault.error ?? ""); XCTAssertEqual(server.writes, 1)
    }

    func testSharedEditingPublicLayouts() async throws {
        let server = try await editableServer()
        let vault = server.vault!
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            func capture<V: View>(_ view: V, _ title: String) async throws {
                try await captureMoreTypes(view.environment(\.colorScheme, scheme), name: "Shared \(title) \(name)")
            }
            let item = try XCTUnwrap(vault.items.first { $0.id == itemID })
            try await capture(ItemDetailView(vault: vault, item: item, inColumn: true), "login detail")
            try await capture(LoginEditor(vault: vault, item: item), "login editor")
            try await capture(LoginEditor(vault: vault, collectionID: collectionID), "new login")
            try await capture(LoginEditor(vault: vault, collectionID: "revoked-collection"), "collection access changed")
            try await capture(EntryPropertiesEditor(vault: vault, item: item), "properties")
            try await capture(TagChangePreviewView(vault: vault, preview: vault.previewTags(.assign("Orbit", [itemID]))), "tag preview")
            try await capture(TagManagementView(vault: vault), "tag management")
            let previous = vault.editRevision(itemID: itemID)
            var rows = server.ciphers; rows[0]["revisionDate"] = name == "light" ? "2026-10-13T03:00:00Z" : "2026-10-13T04:00:00Z"; server.ciphers = rows
            await vault.sync()
            try await capture(VaultSheet(title: "Shared entry changed", primary: SheetAction(title: "Done") {}) {
                OrganizationEditorSection(vault: vault, itemID: self.itemID, collectionID: .constant(""))
                VaultEditConflict(vault: vault, itemID: self.itemID, revision: previous) { _ in }
            }, "conflict")
            server.online = false; await vault.sync()
            try await capture(LoginEditor(vault: vault, item: item), "offline editor")
            try await capture(EntryPropertiesEditor(vault: vault, item: item), "offline properties")
            try await capture(TagChangePreviewView(vault: vault, preview: vault.previewTags(.assign("Orbit", [itemID]))), "offline tags")
            server.online = true; await vault.sync()
            var collections = server.root["collections"] as! [[String: Any]]
            collections[0]["readOnly"] = true; server.root["collections"] = collections; await vault.sync()
            try await capture(ItemDetailView(vault: vault, item: item, inColumn: true), "read only")
            XCTAssertFalse(vault.items.first { $0.id == itemID }?.canDuplicate ?? true)
            collections[0]["hidePasswords"] = true; server.root["collections"] = collections; await vault.sync()
            try await capture(ItemDetailView(vault: vault, item: item, inColumn: true), "hidden contents")
            collections[0]["hidePasswords"] = false; collections[0]["readOnly"] = false; server.root["collections"] = collections; await vault.sync()
        }
        server.close()
        let notes = try await editableServer(login: false); defer { notes.close() }
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            let item = try XCTUnwrap(notes.vault.items.first { $0.id == itemID })
            try await captureMoreTypes(RecordEditor(vault: notes.vault, kind: .secureNote, item: item).environment(\.colorScheme, scheme), name: "Shared note editor \(name)")
            try await captureMoreTypes(RecordEditor(vault: notes.vault, kind: .secureNote, collectionID: collectionID).environment(\.colorScheme, scheme), name: "Shared new note \(name)")
            notes.online = false; await notes.vault.sync()
            try await captureMoreTypes(RecordEditor(vault: notes.vault, kind: .secureNote, item: item).environment(\.colorScheme, scheme), name: "Shared offline note \(name)")
            notes.online = true; await notes.vault.sync()
        }
    }

    private func captureMoreTypes<V: View>(_ content: V, name: String) async throws {
        let view = content.environment(\.scenePhase, .active).unredacted()
        #if os(macOS)
        let host = NSHostingController(rootView: view)
        // Installing the controller can reset the window to an empty content size.
        // Propose the detail viewport and let fixed-size sheets report their own size.
        host.sizingOptions = []
        let size = host.sizeThatFits(in: NSSize(width: 560, height: 640))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentViewController = host
        window.setContentSize(size)
        window.appearance = NSAppearance(named: name.hasSuffix("dark") ? .darkAqua : .aqua)
        window.makeKeyAndOrderFront(nil)
        defer { window.orderOut(nil) }
        window.layoutIfNeeded()
        host.view.layoutSubtreeIfNeeded()
        let bounds = host.view.bounds
        let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: bounds), "\(name) at \(bounds)")
        host.view.cacheDisplay(in: bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        #else
        let host = UIHostingController(rootView: view)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene); window.rootViewController = host
        window.overrideUserInterfaceStyle = name.hasSuffix("dark") ? .dark : .light; window.makeKeyAndVisible()
        host.view.frame = window.bounds; try await Task.sleep(for: .milliseconds(200)); host.view.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image); window.isHidden = true
        #endif
        attachment.name = name; attachment.lifetime = .keepAlways; add(attachment)
    }

}


@MainActor private final class SharedEditHarness {
    var root: [String: Any]
    var disk: EncryptedVault
    var vault: VaultSession!
    var online = true
    var writes = 0
    var revocations = 0
    var lostReply = false
    var failPersist = false
    var afterWrite: (() -> Void)?
    let directory: URL
    var recovery: VaultWriteRecovery { .init(directory: directory) }
    var pending: VaultPendingStore { .init(directory: directory) }
    var ciphers: [[String: Any]] {
        get { root["ciphers"] as! [[String: Any]] }
        set { root["ciphers"] = newValue }
    }
    static func data(_ value: Any) throws -> Data { try JSONSerialization.data(withJSONObject: value) }
    init(root: [String: Any], cache: ([String: Any]) throws -> EncryptedVault) throws {
        self.root = root; disk = try cache(root)
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: { self.revocations += 1 }, recovery: recovery,
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [SharedEditingProtocol.self]) },
            loadCache: { self.disk }, persistCache: { if self.failPersist { throw CocoaError(.fileWriteUnknown) }; self.disk = $0 }, refreshToken: { "public-token" }, localPreferences: nil)
        SharedEditingProtocol.handler = { [self] request in
            guard online else { throw URLError(.notConnectedToInternet) }
            let path = request.url!.path
            if path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            if path == "/api/accounts/revision-date" { return (200, Data("1".utf8)) }
            if path == "/api/sync" { return (200, try Self.data(self.root)) }
            if request.httpMethod == "GET" {
                let rows = path.hasPrefix("/api/folders/") ? self.root["folders"] as? [[String: Any]] ?? [] : ciphers
                guard let row = rows.first(where: { $0["id"] as? String == request.url!.lastPathComponent }) else { return (404, Data()) }
                return (200, try Self.data(row))
            }
            writes += 1
            let body = try XCTUnwrap(JSONSerialization.jsonObject(with: SharedEditingProtocol.body(request)) as? [String: Any])
            var saved = path == "/api/ciphers/create" ? try XCTUnwrap(body["cipher"] as? [String: Any]) : body
            if path == "/api/ciphers/create" {
                XCTAssertEqual(body["collectionIds"] as? [String], saved["collectionIds"] as? [String]); saved["id"] = UUID().uuidString
                // Like Vaultwarden, the reply carries the member's rights on the new item.
                saved["edit"] = saved["edit"] ?? true; saved["viewPassword"] = saved["viewPassword"] ?? true
            }
            saved["revisionDate"] = String(format: "2026-10-13T02:00:%02dZ", writes)
            var values = ciphers; values.removeAll { $0["id"] as? String == saved["id"] as? String }; values.append(saved); ciphers = values
            afterWrite?()
            if lostReply { throw URLError(.networkConnectionLost) }
            return (200, try Self.data(saved))
        }
    }
    func close() { vault.lock(); SharedEditingProtocol.handler = nil; try? FileManager.default.removeItem(at: directory) }
}

private final class SharedEditingProtocol: URLProtocol, @unchecked Sendable {
    @MainActor static var handler: ((URLRequest) throws -> (Int, Data))?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let reference = FixtureProtocolReference(value: self)
        Task { @MainActor in reference.value.respond() }
    }
    @MainActor private func respond() {
            do {
                let (status, data) = try SharedEditingProtocol.handler!(request)
                client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: data); client?.urlProtocolDidFinishLoading(self)
            } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
    static func body(_ request: URLRequest) throws -> Data {
        if let bytes = request.httpBody { return bytes }
        let stream = try XCTUnwrap(request.httpBodyStream); stream.open(); defer { stream.close() }
        var data = Data(), buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            guard count >= 0 else { throw URLError(.cannotDecodeRawData) }
            if count == 0 { break }; data.append(buffer, count: count)
        }
        return data
    }
}
