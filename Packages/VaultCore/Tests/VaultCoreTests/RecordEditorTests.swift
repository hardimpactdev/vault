import XCTest
import BitwardenSdk
@testable import VaultCore

final class RecordEditorTests: RecordEditorFixture {
    func testAllRecordFieldsRoundTripAndEditsPreserveOpaqueContent() async throws {
        let client = try await Self.sdk()
        for kind in RecordKind.allCases {
            var original = try await Self.fixture(kind, client: client)
            let sourceCipher = try JSONDecoder().decode(EncryptedCipher.self, from: Self.data(original))
            let bytes = Data("Public record attachment".utf8)
            let file = try AttachmentUpload.encrypt(bytes: bytes, name: "public-record.txt", cipher: sourceCipher.sdkValue(), client: client)
            original["attachments"] = [["id": "public-file", "fileName": file.attachment.fileName!, "key": file.attachment.key!, "size": String(file.contents.count)]]
            var draft = Self.draft(kind); draft.name += " changed"; draft.notes = "Changed public notes"
            if let first = draft.fields.first { draft.values[first.id] = "Changed public field" }
            let payload = try await RecordDraft.payload(raw: Self.data(original), draft: draft, client: client)
            let cipher = try await RecordDraft.verify(saved: payload, payload: payload, kind: kind, client: client)
            let view = try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue())
            XCTAssertEqual(view.name, draft.name); XCTAssertEqual(view.notes, draft.notes)
            XCTAssertEqual(view.card, draft.card); XCTAssertEqual(view.identity, draft.identity)
            XCTAssertEqual(view.fields?.first?.value, "Public fixture notes")
            let attachment = try XCTUnwrap(view.attachments?.first)
            XCTAssertEqual(try client.vault().attachments().decryptBuffer(cipher: cipher.sdkValue(), attachment: attachment, buffer: file.contents), bytes)
            let saved = try Self.object(payload)
            for key in ["key", "favorite", "folderId", "fields", "futureEncryptedField", "attachments"] {
                XCTAssertEqual(NSDictionary(dictionary: [key: saved[key]!]), NSDictionary(dictionary: [key: original[key]!]), key)
            }
            let nested = kind == .card ? "card" : kind == .identity ? "identity" : "secureNote"
            XCTAssertEqual((saved[nested] as? [String: Any])?["futureEncryptedField"] as? String, original["notes"] as? String)
            XCTAssertFalse(String(decoding: payload, as: UTF8.self).contains("Changed public"))
            XCTAssertFalse(String(decoding: payload, as: UTF8.self).contains("4111111111111111"))
            draft.values = [:]
            let cleared = try await RecordDraft.payload(raw: payload, draft: draft, client: client)
            let opened = try await client.vault().ciphers().decrypt(cipher: JSONDecoder().decode(EncryptedCipher.self, from: cleared).sdkValue())
            XCTAssertEqual(opened.card, draft.card); XCTAssertEqual(opened.identity, draft.identity)
        }
    }

    func testRecordSaveAllowsRenewedAttachmentURLButRejectsChangedMetadata() async throws {
        let client = try await Self.sdk()
        for kind in RecordKind.allCases {
            var original = try await Self.fixture(kind, client: client)
            let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: Self.data(original))
            let file = try AttachmentUpload.encrypt(bytes: Data("Public".utf8), name: "fixture.txt",
                                                    cipher: cipher.sdkValue(), client: client)
            var attachment = ["id": "public-file", "fileName": try XCTUnwrap(file.attachment.fileName),
                              "key": try XCTUnwrap(file.attachment.key), "size": String(file.contents.count),
                              "url": "https://example.org/old", "opaque": "preserve"]
            original["attachments"] = [attachment]
            let payload = try await RecordDraft.payload(raw: Self.data(original), draft: Self.draft(kind), client: client)
            var saved = try Self.object(payload)
            attachment["url"] = "https://example.org/renewed"
            saved["attachments"] = [attachment]
            let verified = try await RecordDraft.verify(saved: Self.data(saved), payload: payload, kind: kind, client: client)
            XCTAssertEqual(verified.id, Self.itemID)
            for key in ["id", "size", "opaque"] {
                var altered = attachment
                altered[key] = "99999"
                saved["attachments"] = [altered]
                do {
                    _ = try await RecordDraft.verify(saved: Self.data(saved), payload: payload, kind: kind, client: client)
                    XCTFail("Accepted changed attachment \(key)")
                } catch is VaultError {}
            }
        }
    }

    func testReadOnlyLegacyDeletedAndAlteredResponsesAreRejected() async throws {
        let client = try await Self.sdk()
        let original = try await Self.fixture(.card, client: client)
        for change: [String: Any] in [["organizationId": UUID().uuidString], ["edit": false], ["viewPassword": false],
            ["deletedDate": Self.revision], ["archivedDate": Self.revision], ["key": NSNull()], ["partialData": "restricted"]] {
            var restricted = original; restricted.merge(change) { _, new in new }
            do {
                _ = try await RecordDraft.payload(raw: Self.data(restricted), draft: Self.draft(.card), client: client)
                XCTFail("Restricted entry accepted")
            } catch {}
        }
        let payload = try await RecordDraft.payload(raw: Self.data(original), draft: Self.draft(.card), client: client)
        for key in ["fields", "futureEncryptedField", "card", "key"] {
            var changed = try Self.object(payload); changed.removeValue(forKey: key)
            do { _ = try await RecordDraft.verify(saved: Self.data(changed), payload: payload, kind: .card, client: client); XCTFail(key) } catch {}
        }
    }

    @MainActor func testCreateAndEditPersistOnlyVerifiedCiphertext() async throws {
        let client = try await Self.sdk()
        for kind in RecordKind.allCases {
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: directory); RecordProtocol.handler = nil }
            let recovery = VaultWriteRecovery(directory: directory)
            var persisted: EncryptedVault?
            var server: [String: Any] = [:]
            var writes: [String] = []
            let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
                apiFactory: { try VaultAPI(server: $0, protocolClasses: [RecordProtocol.self]) }, loadCache: { nil },
                persistCache: { persisted = $0 }, refreshToken: { "public-refresh" }, localPreferences: nil)
            vault.cache = try Self.cache([]); await vault.unlock(password: TEST_PASSWORD)
            RecordProtocol.handler = { request in
                if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
                XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer public-token")
                if request.httpMethod != "GET" {
                    writes.append(request.httpMethod!)
                    server = try Self.object(RecordProtocol.body(request))
                    server["id"] = Self.itemID; server["revisionDate"] = Self.revision
                }
                return (200, try Self.data(server))
            }
            var draft = Self.draft(kind)
            let created = await vault.saveRecord(draft, itemID: nil, revision: nil)
            XCTAssertEqual(created, Self.itemID, vault.error ?? "")
            draft.name = "Edited public entry"
            let edited = await vault.saveRecord(draft, itemID: Self.itemID, revision: Self.revision)
            XCTAssertEqual(edited, Self.itemID, vault.error ?? "")
            XCTAssertEqual(writes, ["POST", "PUT"]); XCTAssertFalse(recovery.required)
            let cached = try XCTUnwrap(persisted)
            XCTAssertFalse(String(decoding: cached.sync, as: UTF8.self).contains("Edited public entry"))
            let cipher = try XCTUnwrap(cached.response().ciphers.first)
            let opened = try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue())
            XCTAssertEqual(opened.name, draft.name); XCTAssertEqual(opened.card, draft.card); XCTAssertEqual(opened.identity, draft.identity)
            vault.lock(); XCTAssertTrue(vault.items.isEmpty)
        }
    }

    @MainActor func testChangedPermissionsRepromptAndUncertainWritesFailClosed() async throws {
        let client = try await Self.sdk()
        let initial = try await Self.fixture(.identity, client: client)
        for mode in ["revision", "permission", "hidden", "reprompt", "new-reprompt", "connection", "cache", "wrong-id", "lost-field", "lock"] {
            var original = initial
            if mode == "reprompt" { original["reprompt"] = 1 }
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: directory); RecordProtocol.handler = nil }
            let recovery = VaultWriteRecovery(directory: directory)
            let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
                apiFactory: { try VaultAPI(server: $0, protocolClasses: [RecordProtocol.self]) }, loadCache: { nil },
                persistCache: { _ in if mode == "cache" { throw VaultError.message("Public cache failure") } }, refreshToken: { "public-refresh" }, localPreferences: nil)
            vault.cache = try Self.cache([original]); await vault.unlock(password: TEST_PASSWORD)
            var writes = 0
            RecordProtocol.handler = { request in
                if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
                if request.httpMethod == "PUT" {
                    writes += 1
                    if mode == "connection" { return (503, Data()) }
                    var saved = try Self.object(RecordProtocol.body(request))
                    if mode == "wrong-id" { saved["id"] = UUID().uuidString }
                    if mode == "lost-field" { saved.removeValue(forKey: "fields") }
                    return (200, try Self.data(saved))
                }
                var current = original
                if mode == "revision" { current["revisionDate"] = "2026-10-12T02:00:00Z" }
                if mode == "permission" { current["edit"] = false }
                if mode == "hidden" { current["viewPassword"] = false }
                if mode == "new-reprompt" { current["reprompt"] = 1 }
                return (200, try Self.data(current))
            }
            if mode == "lock" { vault.lock() }
            let saved = await vault.saveRecord(Self.draft(.identity), itemID: Self.itemID, revision: Self.revision)
            XCTAssertNil(saved, mode)
            let submitted = ["connection", "cache", "wrong-id", "lost-field"].contains(mode)
            XCTAssertEqual(writes, submitted ? 1 : 0, mode); XCTAssertEqual(recovery.required, submitted, mode)
            if submitted {
                XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(vault.items.isEmpty)
                let retry = await vault.saveRecord(Self.draft(.identity), itemID: Self.itemID, revision: Self.revision)
                XCTAssertNil(retry); XCTAssertEqual(writes, 1)
            }
            vault.lock()
        }
    }
}
