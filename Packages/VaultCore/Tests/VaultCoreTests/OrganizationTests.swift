import XCTest
import BitwardenSdk
@testable import VaultCore

@MainActor final class OrganizationTests: OrganizationFixture {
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
}
