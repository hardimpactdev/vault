import XCTest
import BitwardenSdk
import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif
@testable import Vault

final class EntryPropertiesTests: XCTestCase {
    private static let revision = "2026-10-12T00:00:00Z"
    private static let itemID = "00000000-0000-0000-0000-000000000081"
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
    private static func data(_ object: [String: Any]) throws -> Data { try JSONSerialization.data(withJSONObject: object) }
    private static func object(_ data: Data) throws -> [String: Any] { try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any]) }
    private static func cache(_ objects: [[String: Any]]) throws -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try data(["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": objects]), syncedAt: .now)
    }

    private static func fixture(client: Client) async throws -> Data {
        var draft = LoginDraft(); draft.name = "Public login"; draft.username = "public-user"; draft.password = "public-password"
        draft.properties = EntryProperties()
        draft.properties?.fields = [CustomFieldDraft(name: "Label", value: "public text"),
            CustomFieldDraft(name: "Secret", value: "public hidden", type: .hidden),
            CustomFieldDraft(name: "Enabled", value: "true", type: .boolean)]
        var raw = try object(await LoginDraft.payload(raw: nil, draft: draft, client: client))
        raw["id"] = itemID; raw["revisionDate"] = revision
        raw["opaqueFutureData"] = raw["name"]
        var fields = raw["fields"] as! [[String: Any]]
        fields[0]["futureMetadata"] = "preserve-me"
        fields.append(["name": NSNull(), "value": NSNull(), "type": 0])
        fields.append(["name": raw["name"]!, "value": NSNull(), "type": 3, "linkedId": 100])
        raw["fields"] = fields
        return try data(raw)
    }
    private static func item(_ raw: Data, client: Client) async throws -> VaultItem {
        let result = try await VaultReader.read(client: client, response: cache([object(raw)]).response(), scope: .fullVault)
        return try XCTUnwrap(result.items.first)
    }
    private static func legacyLogin(client: Client) throws -> [String: Any] {
        func encrypt(_ value: String) throws -> String {
            try client.vault().folders().encrypt(folder: FolderView(id: nil, name: value, revisionDate: .now)).name
        }
        return ["id": itemID, "type": 1, "revisionDate": revision,
            "name": try encrypt("Legacy code login"), "notes": try encrypt("Public notes"),
            "favorite": true, "folderId": "00000000-0000-0000-0000-000000000080",
            "login": ["username": try encrypt("public-user"), "password": try encrypt("public-password"),
                "totp": try encrypt("JBSWY3DPEHPK3PXP"), "autofillOnPageLoad": true,
                "passwordRevisionDate": revision,
                "uris": [["uri": try encrypt("https://old.example.com"), "match": 1]]],
            "fields": [["name": try encrypt("Recovery"), "value": try encrypt("public-recovery"), "type": 1],
                       ["name": NSNull(), "value": NSNull(), "type": 0]],
            "passwordHistory": [["password": try encrypt("public-old-password"), "lastUsedDate": "2024-05-31T11:20:58.456Z"]]]
    }

    func testPasswordUpdateUpgradesOnlyCompleteLegacyRecords() async throws {
        let client = try await Self.sdk()
        var source = try Self.legacyLogin(client: client)
        let request = PasswordSaveRequest(service: "https://old.example.com", username: "public-user", password: "changed")
        let raw = try Self.data(source)
        let item = try await Self.item(raw, client: client)
        XCTAssertTrue(request.matches(item))
        let payload = try await PasswordSave.payload(raw: raw, request: request, client: client)
        let updated = try await Self.item(payload, client: client)
        XCTAssertEqual(updated.password, request.password)
        XCTAssertEqual(updated.passwordHistory.map(\.password), ["public-password", "public-old-password"])
        XCTAssertEqual(updated.totp, item.totp)
        XCTAssertEqual(updated.uris.map(\.uri), item.uris.map(\.uri))
        XCTAssertEqual(updated.fields, item.fields)
        for key in ["partialData", "unknownCiphertext"] {
            source[key] = source["name"]
            do {
                _ = try await PasswordSave.payload(raw: Self.data(source), request: request, client: client)
                XCTFail("Unmapped data crossed a key change")
            } catch {}
            source.removeValue(forKey: key)
        }
    }

    func testResponseRejectsEquivalentUnicodeAndRestrictedData() async throws {
        let client = try await Self.sdk()
        var original = try Self.object(await Self.fixture(client: client))
        original["opaque"] = [["data": "e\u{301}"]]
        let payload = try Self.data(original)
        var changed = original
        changed["opaque"] = [["data": "\u{e9}"]]
        XCTAssertThrowsError(try EntryProperties.verify(saved: Self.data(changed), payload: payload))
        changed = original
        changed["partialData"] = "restricted"
        XCTAssertThrowsError(try EntryProperties.verify(saved: Self.data(changed), payload: payload))
    }

    func testExplicitRepromptPatchPreservesUnrelatedCiphertext() async throws {
        let client = try await Self.sdk()
        let raw = try await Self.fixture(client: client)
        let before = try Self.object(raw)
        var draft = EntryProperties(item: try await Self.item(raw, client: client))
        draft.reprompt = .password
        let payload = try await EntryProperties.payload(raw: raw, draft: draft, client: client)
        let after = try Self.object(payload)
        XCTAssertEqual(after["reprompt"] as? Int, 1)
        for key in ["name", "notes", "key", "login", "fields"] {
            XCTAssertTrue(EncryptedRecordMutation.equalJSON(try XCTUnwrap(before[key]), try XCTUnwrap(after[key])), key)
        }
    }

    func testEncryptedTagsPreserveUnrelatedCiphertextAndRejectMalformedMarkers() async throws {
        let client = try await Self.sdk()
        let raw = try await Self.fixture(client: client)
        var properties = EntryProperties(item: try await Self.item(raw, client: client))
        try properties.setTags([" Orbit ", "Laravel Cloud", "orbit"])
        let tagged = try await EntryProperties.payload(raw: raw, draft: properties, client: client)
        let item = try await Self.item(tagged, client: client)
        XCTAssertEqual(item.tags, ["Orbit", "Laravel Cloud"])
        let text = String(decoding: tagged, as: UTF8.self)
        for value in ["Orbit", "Laravel Cloud", VaultTags.fieldName] { XCTAssertFalse(text.contains(value)) }
        let before = try Self.object(raw)["fields"] as! [[String: Any]]
        let after = try Self.object(tagged)["fields"] as! [[String: Any]]
        XCTAssertEqual(NSArray(array: before), NSArray(array: Array(after.prefix(before.count))))
        var unchanged = EntryProperties(item: item); unchanged.favorite.toggle()
        let saved = try await EntryProperties.payload(raw: tagged, draft: unchanged, client: client)
        XCTAssertEqual(NSArray(array: after), NSArray(array: try Self.object(saved)["fields"] as! [[String: Any]]))
        var invalidObject = try Self.object(tagged)
        var duplicateFields = try XCTUnwrap(invalidObject["fields"] as? [[String: Any]])
        duplicateFields.append(try XCTUnwrap(duplicateFields.last))
        invalidObject["fields"] = duplicateFields
        let invalidRaw = try Self.data(invalidObject)
        var draft = EntryProperties(item: try await Self.item(invalidRaw, client: client))
        XCTAssertNotNil(draft.tagIssue)
        XCTAssertThrowsError(try draft.setTags(["New"]))
        draft.favorite.toggle()
        _ = try await EntryProperties.payload(raw: invalidRaw, draft: draft, client: client)
        draft.fields.removeAll { $0.name == VaultTags.fieldName }
        do { _ = try await EntryProperties.payload(raw: invalidRaw, draft: draft, client: client); XCTFail("Malformed marker was dropped") }
        catch {}
    }

    /// A tag typed in "New tag" but not added is kept on Save (V16).
    func testCustomFieldMovesUseVisibleNeighborsAndBoundaries() throws {
        var draft = EntryProperties()
        let a = CustomFieldDraft(name: "A")
        let b = CustomFieldDraft(name: "B")
        draft.fields = [a]
        try draft.setTags(["Public"])
        let marker = try XCTUnwrap(draft.fields.last)
        draft.fields.append(b)
        XCTAssertFalse(draft.canMove(a.id, .up))
        XCTAssertTrue(draft.canMove(a.id, .down))
        XCTAssertTrue(draft.canMove(b.id, .up))
        XCTAssertFalse(draft.canMove(b.id, .down))
        XCTAssertFalse(draft.canMove(marker.id, .up))
        draft.move(a.id, .down)
        XCTAssertEqual(draft.fields, [b, marker, a])
        draft.move(a.id, .up)
        XCTAssertEqual(draft.fields, [a, marker, b])
        draft.fields = [marker, a]
        XCTAssertFalse(draft.canMove(a.id, .up))
        draft.fields = [b, marker]
        XCTAssertFalse(draft.canMove(b.id, .down))
        draft.move(b.id, .down)
        XCTAssertEqual(draft.fields, [b, marker])
    }

    func testTypedTagCommitsOnSaveAndKeepsInvalidText() throws {
        var properties = EntryProperties()
        var typed = "  "
        XCTAssertNil(properties.commitTypedTag(&typed))
        XCTAssertEqual(properties.tags, [])
        XCTAssertEqual(typed, "  ")
        typed = "Orbit"
        XCTAssertNil(properties.commitTypedTag(&typed))
        XCTAssertEqual(properties.tags, ["Orbit"])
        XCTAssertEqual(typed, "")
        typed = "Laravel Cloud"
        XCTAssertNil(properties.commitTypedTag(&typed))
        XCTAssertEqual(typed, "")
        XCTAssertEqual(Set(properties.tags), ["Orbit", "Laravel Cloud"])
    }

    func testTagFilteringNormalizationAndProtectedEntries() throws {
        XCTAssertEqual(try VaultTags.normalize(["Orbit", "orbit", "Laravel Cloud"]), ["Orbit", "Laravel Cloud"])
        XCTAssertThrowsError(try VaultTags.normalize([""]))
        XCTAssertThrowsError(try VaultTags.normalize(["line\nbreak"]))
        XCTAssertThrowsError(try VaultTags.normalize(Array(repeating: "a", count: 33)))
        var item = VaultItem(id: "public", name: "Public", username: nil, password: nil, notes: nil, uris: [], requiresMasterPassword: false)
        item.fields = [FieldView(name: VaultTags.fieldName, value: try VaultTags.encoded(["Orbit", "Laravel Cloud"]), type: .hidden, linkedId: nil)]
        var filter = VaultTagFilter(selected: ["orbit", "Other"])
        XCTAssertTrue(filter.includes(item, canReveal: true))
        filter.match = .all
        XCTAssertFalse(filter.includes(item, canReveal: true))
        filter.selected = ["orbit", "LARAVEL CLOUD"]
        XCTAssertTrue(filter.includes(item, canReveal: true))
        XCTAssertFalse(filter.includes(item, canReveal: false))
        filter.selected = []
        XCTAssertTrue(filter.includes(item, canReveal: false))
    }

    func testLegacyLoginWebsiteEditUpgradesWithoutLosingOTPFieldsOrHistory() async throws {
        let client = try await Self.sdk()
        try await client.platform().loadFlags(flags: ["pm-34500-strict-cipher-decryption": true])
        var object = try Self.legacyLogin(client: client)
        // Vaultwarden's current API emits this legacy alias on imported items.
        var wireLogin = object["login"] as! [String: Any]
        wireLogin["uri"] = (wireLogin["uris"] as! [[String: Any]])[0]["uri"]
        object["login"] = wireLogin
        let raw = try Self.data(object)
        let before = try JSONDecoder().decode(EncryptedCipher.self, from: raw)
        let old = try await client.vault().ciphers().decrypt(cipher: before.sdkValue(includeHistory: true))
        var draft = LoginDraft(name: old.name, username: old.login?.username ?? "", password: old.login?.password ?? "",
            notes: old.notes ?? "", websites: "https://old.example.com\nhttps://id.laravel.com", totp: old.login?.totp ?? "")
        draft.properties = EntryProperties(item: try await Self.item(raw, client: client))
        let payload = try await LoginDraft.payload(raw: raw, draft: draft, client: client)
        let saved = try EntryProperties.verify(saved: payload, payload: payload)
        let view = try await client.vault().ciphers().decrypt(cipher: saved.sdkValue(includeHistory: true))
        XCTAssertNotNil(saved.key)
        XCTAssertEqual(saved.id, before.id)
        XCTAssertEqual(saved.revisionDate, before.revisionDate)
        XCTAssertEqual(view.name, old.name); XCTAssertEqual(view.notes, old.notes)
        XCTAssertEqual(view.login?.totp, old.login?.totp)
        XCTAssertEqual(view.login?.password, old.login?.password)
        XCTAssertEqual(view.login?.username, old.login?.username)
        XCTAssertEqual(view.login?.uris?.compactMap(\.uri), draft.addresses)
        XCTAssertEqual(view.login?.uris?.first?.match, .host)
        XCTAssertEqual(view.fields, old.fields)
        XCTAssertEqual(view.passwordHistory, old.passwordHistory)
        XCTAssertEqual(view.folderId, old.folderId); XCTAssertEqual(view.favorite, old.favorite)
        let result = try Self.object(payload)
        let login = try XCTUnwrap(result["login"] as? [String: Any])
        XCTAssertEqual(login["autofillOnPageLoad"] as? Bool, true)
        XCTAssertNil(login["uri"])
        XCTAssertEqual(login["passwordRevisionDate"] as? String, Self.revision)
        XCTAssertEqual(result["lastKnownRevisionDate"] as? String, Self.revision)
        XCTAssertFalse(String(decoding: payload, as: UTF8.self).contains("public-password"))
        XCTAssertEqual(try Self.object(raw) as NSDictionary, object as NSDictionary)
    }

    @MainActor func testLegacyLoginSaveAcceptsVaultwardenWebsiteAliasAndPersistsVerifiedCache() async throws {
        let client = try await Self.sdk()
        var original = try Self.legacyLogin(client: client)
        original.removeValue(forKey: "folderId")
        var login = original["login"] as! [String: Any]
        login["uri"] = (login["uris"] as! [[String: Any]])[0]["uri"]
        original["login"] = login
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory); PropertiesProtocol.handler = nil }
        var persisted: EncryptedVault?, writes = 0
        let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: VaultWriteRecovery(directory: directory),
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [PropertiesProtocol.self]) }, loadCache: { nil },
            persistCache: { persisted = $0 }, refreshToken: { "public-refresh" }, localPreferences: nil)
        vault.cache = try Self.cache([original]); await vault.unlock(password: TEST_PASSWORD)
        let item = try XCTUnwrap(vault.items.first)
        let draft = LoginDraft(name: item.name, username: item.username ?? "", password: item.password ?? "",
            notes: item.notes ?? "", websites: "https://old.example.com\nhttps://id.laravel.com",
            totp: item.totp ?? "", properties: EntryProperties(item: item))
        PropertiesProtocol.handler = { request in
            if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            if request.httpMethod == "GET" { return (200, try Self.data(original)) }
            writes += 1
            var response = try Self.object(PropertiesProtocol.body(request))
            var savedLogin = response["login"] as! [String: Any]
            savedLogin["uri"] = (savedLogin["uris"] as! [[String: Any]])[0]["uri"]
            response["login"] = savedLogin
            return (200, try Self.data(response))
        }
        let result = await vault.saveLogin(draft, itemID: item.id, revision: Self.revision)
        XCTAssertTrue(result, vault.error ?? "")
        XCTAssertEqual(writes, 1)
        let saved = try XCTUnwrap(persisted).response().ciphers.first!
        XCTAssertNotNil(saved.key)
        let verified = try await client.vault().ciphers().decrypt(cipher: saved.sdkValue(includeHistory: true))
        XCTAssertEqual(verified.login?.totp, item.totp)
        XCTAssertEqual(verified.login?.password, item.password)
        XCTAssertEqual(verified.login?.uris?.compactMap(\.uri), draft.addresses)
        XCTAssertEqual(verified.fields, item.fields)
        XCTAssertEqual(verified.passwordHistory?.first?.password, "public-old-password")
        // A different compatibility URL is not silently normalized away.
        var invalidLogin = login
        invalidLogin["uri"] = "conflicting-website"
        XCTAssertThrowsError(try LoginDraft.withoutLegacyWebsiteAlias(invalidLogin))
        vault.lock()
    }

    func testLegacyOTPOnlyLoginWithoutOtherFieldsCanAddWebsite() async throws {
        let client = try await Self.sdk()
        var object = try Self.legacyLogin(client: client)
        var login = object["login"] as! [String: Any]
        for key in ["password", "username", "uris"] { login.removeValue(forKey: key) }
        object["login"] = login
        for key in ["fields", "passwordHistory", "notes"] { object.removeValue(forKey: key) }
        let draft = LoginDraft(name: "Legacy code login", websites: "https://id.laravel.com", totp: "JBSWY3DPEHPK3PXP")
        let result = try await LoginDraft.payload(raw: Self.data(object), draft: draft, client: client)
        let saved = try JSONDecoder().decode(EncryptedCipher.self, from: result)
        let view = try await client.vault().ciphers().decrypt(cipher: saved.sdkValue())
        XCTAssertEqual(view.login?.totp, draft.totp)
        XCTAssertEqual(view.login?.uris?.compactMap(\.uri), draft.addresses)
    }

    func testOTPUpgradeRefusesOpaqueLegacyMetadataAndVerifiesPreservedFields() async throws {
        let client = try await Self.sdk()
        let original = try Self.legacyLogin(client: client)
        let seed = "JBSWY3DPEHPK3PXQ"
        let payload = try await OTPUpdate.payload(raw: Self.data(original), seed: seed, client: client)
        let saved = try EntryProperties.verify(saved: payload, payload: payload)
        let view = try await client.vault().ciphers().decrypt(cipher: saved.sdkValue(includeHistory: true))
        XCTAssertEqual(view.login?.totp, seed)
        XCTAssertEqual(view.passwordHistory?.first?.password, "public-old-password")
        for level in ["top", "login", "uris", "fields"] {
            var object = original
            var login = original["login"] as! [String: Any]
            var uris = login["uris"] as! [[String: Any]]
            var fields = original["fields"] as! [[String: Any]]
            switch level {
            case "top": object["opaque"] = original["name"]
            case "login": login["opaque"] = original["name"]
            case "uris": uris[0]["opaque"] = original["name"]
            default: fields[0]["opaque"] = original["name"]
            }
            login["uris"] = uris
            object["login"] = login
            object["fields"] = fields
            do {
                _ = try await OTPUpdate.payload(raw: Self.data(object), seed: seed, client: client)
                XCTFail("Unsafe key upgrade at " + level)
            } catch {}
        }
        var damaged = try Self.object(payload)
        damaged.removeValue(forKey: "fields")
        XCTAssertThrowsError(try EntryProperties.verify(saved: Self.data(damaged), payload: payload))
    }

    func testLegacyLoginRefusesUnmappedOrMalformedContentBeforeProducingPayload() async throws {
        let client = try await Self.sdk()
        let original = try Self.legacyLogin(client: client)
        let draft = LoginDraft(name: "Legacy code login", websites: "https://id.laravel.com", totp: "JBSWY3DPEHPK3PXP")
        var variants: [[String: Any]] = []
        for (key, value) in [("attachments", [["id": "fixture"]] as Any), ("futureCiphertext", "opaque" as Any),
            ("passwordHistory", [["password": "invalid", "lastUsedDate": "invalid"]] as Any),
            ("organizationId", Self.itemID as Any), ("edit", false as Any)] {
            var changed = original; changed[key] = value; variants.append(changed)
        }
        for (key, value) in [("fido2Credentials", [["credentialId": "fixture"]] as Any),
            ("uri", "conflicting-website" as Any),
            ("uris", [["uri": "invalid", "match": 255]] as Any), ("futureSecret", "opaque" as Any)] {
            var changed = original, login = original["login"] as! [String: Any]
            login[key] = value; changed["login"] = login; variants.append(changed)
        }
        for value in variants {
            do {
                _ = try await LoginDraft.payload(raw: Self.data(value), draft: draft, client: client)
                XCTFail("Unsupported legacy data must not produce an update")
            } catch {}
        }
    }

    func testEditReorderDeleteAndPreserveUnchangedAndOpaqueFields() async throws {
        let client = try await Self.sdk()
        let raw = try await Self.fixture(client: client)
        var draft = EntryProperties(item: try await Self.item(raw, client: client))
        draft.fields.swapAt(0, 2)
        draft.fields[1].value = "changed hidden"
        draft.fields.append(CustomFieldDraft(name: "Added", value: "new text"))
        draft.favorite = true; draft.folderID = "00000000-0000-0000-0000-000000000080"
        let payload = try await EntryProperties.payload(raw: raw, draft: draft, client: client)
        let saved = try EntryProperties.verify(saved: payload, payload: payload)
        let view = try await client.vault().ciphers().decrypt(cipher: saved.sdkValue())
        XCTAssertEqual(view.fields?.map(\.name), ["Enabled", "Secret", "Label", nil, "Public login", "Added"])
        XCTAssertEqual(view.fields?[1].value, "changed hidden")
        XCTAssertEqual(view.login?.password, "public-password")
        XCTAssertEqual(view.folderId, draft.folderID); XCTAssertTrue(view.favorite)
        let before = try Self.object(raw), after = try Self.object(payload)
        for key in ["login", "key", "name", "opaqueFutureData"] { XCTAssertEqual(NSDictionary(dictionary: [key: before[key]!]), NSDictionary(dictionary: [key: after[key]!])) }
        XCTAssertEqual(NSDictionary(dictionary: (before["fields"] as! [[String: Any]])[0]), NSDictionary(dictionary: (after["fields"] as! [[String: Any]])[2]))
        XCTAssertFalse(String(decoding: payload, as: UTF8.self).contains("changed hidden"))
        draft.fields = []
        let empty = try await EntryProperties.payload(raw: raw, draft: draft, client: client)
        let emptied = try await Self.item(empty, client: client)
        XCTAssertTrue(emptied.fields.isEmpty)
    }
    func testMalformedDatabaseNotesKeepAllRawFieldsOnNotesEdit() async throws {
        let client = try await Self.sdk()
        var database = DatabaseConnection(driver: "mysql", host: "localhost", port: 3306, database: "app",
                                          username: "public", password: "fixture", tls: "disabled")
        database.sshHost = "jump"; database.sshUser = "fixture"; database.sshPort = 2222
        var record = RecordDraft(kind: .secureNote)
        record.name = "Public connection"; record.database = database
        let payload = try await RecordDraft.payload(raw: nil, draft: record, client: client)
        var object = try Self.object(payload)
        let originals = try XCTUnwrap(object["fields"] as? [[String: Any]])
        for name in ["ssh.user", "ssh.port", "ssh.host", "driver"] {
            var fields = originals
            if name == "ssh.user" || name == "ssh.port" {
                fields = zip(originals, database.fields).compactMap { raw, field in
                    field.name?.hasPrefix("ssh.") == true && field.name != name ? nil : raw
                }
            } else {
                let index = try XCTUnwrap(database.fields.firstIndex { $0.name == name })
                fields[index]["type"] = 1
            }
            fields[0]["opaque"] = "preserve"
            fields.append(["name": object["name"]!, "value": object["name"]!, "type": 0])
            object["fields"] = fields
            let raw = try Self.data(object)
            let item = try await Self.item(raw, client: client)
            XCTAssertTrue(item.canEditRecord)
            XCTAssertNil(item.database)
            var draft = RecordDraft(kind: .secureNote, item: item)
            draft.notes = "Notes only"
            draft.properties = EntryProperties(item: item)
            XCTAssertEqual(draft.properties?.fields.count, fields.count)
            let edited = try await RecordDraft.payload(raw: raw, draft: draft, client: client)
            let saved = try await Self.item(edited, client: client)
            XCTAssertEqual(saved.notes, draft.notes)
            XCTAssertEqual(NSArray(array: try XCTUnwrap(Self.object(edited)["fields"] as? [[String: Any]])), NSArray(array: fields))
            do {
                _ = try await RecordDraft.payload(raw: raw, draft: record, client: client)
                XCTFail("The Database editor must not overwrite an invalid schema")
            } catch is VaultError {}
        }
    }

    func testDatabaseFieldsRemainIntactAndReservedNamesAreRejected() async throws {
        let client = try await Self.sdk()
        let database = DatabaseConnection(driver: "postgresql", host: "localhost", port: 5432, database: "app", username: "public", password: "public-db-secret", tls: "required")
        var record = RecordDraft(kind: .secureNote); record.name = "Database"; record.database = database
        let raw = try await RecordDraft.payload(raw: nil, draft: record, client: client)
        var draft = EntryProperties(item: try await Self.item(raw, client: client))
        XCTAssertTrue(draft.fields.isEmpty)
        draft.fields = [CustomFieldDraft(name: "Environment", value: "Public fixture")]
        let payload = try await EntryProperties.payload(raw: raw, draft: draft, client: client)
        let saved = try await Self.item(payload, client: client)
        XCTAssertEqual(saved.database, database)
        let before = try Self.object(raw)["fields"] as! [[String: Any]]
        let after = try Self.object(payload)["fields"] as! [[String: Any]]
        XCTAssertEqual(NSArray(array: before), NSArray(array: Array(after.prefix(before.count))))
        draft.fields.append(CustomFieldDraft(name: "password", value: "overwrite"))
        do { _ = try await EntryProperties.payload(raw: raw, draft: draft, client: client); XCTFail("Reserved field accepted") } catch {}
    }
    func testInvalidFieldsAndRestrictedEntriesAreRejected() async throws {
        let client = try await Self.sdk(); let raw = try await Self.fixture(client: client)
        let original = EntryProperties(item: try await Self.item(raw, client: client))
        var attempts: [EntryProperties] = []
        var draft = original; draft.fields.append(CustomFieldDraft(name: "")); attempts.append(draft)
        draft = original; draft.fields.append(CustomFieldDraft(name: "Link", type: .linked)); attempts.append(draft)
        draft = original; draft.fields[4].name = "Changed link"; attempts.append(draft)
        draft = original; draft.fields.append(draft.fields[0]); attempts.append(draft)
        draft = original; draft.fields[2].value = "yes"; attempts.append(draft)
        for draft in attempts { do { _ = try await EntryProperties.payload(raw: raw, draft: draft, client: client); XCTFail("Invalid fields accepted") } catch {} }
        for change: [String: Any] in [["edit": false], ["viewPassword": false], ["reprompt": 0, "organizationId": UUID().uuidString], ["partialData": "restricted"], ["archivedDate": Self.revision]] {
            var changed = try Self.object(raw); changed.merge(change) { _, new in new }
            do { _ = try await EntryProperties.payload(raw: Self.data(changed), draft: original, client: client); XCTFail("Restricted entry accepted") } catch {}
        }
    }
    func testNewRecordPropertiesAndFilters() async throws {
        let client = try await Self.sdk()
        for kind in RecordKind.allCases {
            var draft = RecordDraft(kind: kind); draft.name = "Public record"
            draft.properties = EntryProperties(); draft.properties?.favorite = true
            draft.properties?.fields = [CustomFieldDraft(name: "Custom", value: "Public value")]
            let payload = try await RecordDraft.payload(raw: nil, draft: draft, client: client)
            let item = try await Self.item(payload, client: client)
            XCTAssertEqual(item.fields.first?.value, "Public value")
            XCTAssertTrue(VaultSection.favorites.includes(item)); XCTAssertTrue(VaultScope.favorites.includes(item))
            XCTAssertFalse(VaultScope.folder(UUID().uuidString).includes(item))
        }
    }
    @MainActor func testPropertyWritesRejectChangedAccessAndUncertainResults() async throws {
        let client = try await Self.sdk(); let raw = try await Self.fixture(client: client)
        let original = try Self.object(raw)
        for mode in ["success", "revision", "permission", "reprompt", "lost-field", "cache"] {
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: directory); PropertiesProtocol.handler = nil }
            let recovery = VaultWriteRecovery(directory: directory)
            var persisted: EncryptedVault?
            let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
                apiFactory: { try VaultAPI(server: $0, protocolClasses: [PropertiesProtocol.self]) }, loadCache: { nil },
                persistCache: { if mode == "cache" { throw VaultError.message("Public failure") }; persisted = $0 }, refreshToken: { "public-refresh" }, localPreferences: nil)
            vault.cache = try Self.cache([original]); await vault.unlock(password: TEST_PASSWORD)
            var writes = 0
            PropertiesProtocol.handler = { request in
                if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
                if request.httpMethod == "PUT" {
                    writes += 1; var result = try Self.object(PropertiesProtocol.body(request))
                    if mode == "lost-field" { result.removeValue(forKey: "fields") }
                    return (200, try Self.data(result))
                }
                var current = original
                if mode == "revision" { current["revisionDate"] = "2026-10-12T02:00:00Z" }
                if mode == "permission" { current["edit"] = false }
                if mode == "reprompt" { current["reprompt"] = 1 }
                return (200, try Self.data(current))
            }
            var draft = EntryProperties(item: try XCTUnwrap(vault.items.first)); draft.favorite = true
            let id = await vault.saveProperties(draft, itemID: Self.itemID, revision: Self.revision)
            let submitted = ["success", "lost-field", "cache"].contains(mode)
            XCTAssertEqual(writes, submitted ? 1 : 0, mode)
            if mode == "success" { XCTAssertEqual(id, Self.itemID); XCTAssertNotNil(persisted); XCTAssertTrue(vault.items.first?.favorite == true) }
            else { XCTAssertNil(id); if submitted { XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(recovery.required) } }
            vault.lock()
        }
    }
    @MainActor func testFolderCreateRenameEncryptsCacheAndClearsOnLock() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory); PropertiesProtocol.handler = nil }
        var persisted: EncryptedVault?; var server: [String: Any] = [:]; var writes = 0
        let folderID = "00000000-0000-0000-0000-000000000080"
        let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: VaultWriteRecovery(directory: directory),
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [PropertiesProtocol.self]) }, loadCache: { nil },
            persistCache: { persisted = $0 }, refreshToken: { "public-refresh" }, localPreferences: nil)
        vault.cache = try Self.cache([]); await vault.unlock(password: TEST_PASSWORD)
        PropertiesProtocol.handler = { request in
            if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            if request.httpMethod != "GET" { writes += 1; XCTAssertEqual(request.httpMethod, writes == 1 ? "POST" : "PUT"); server = try Self.object(PropertiesProtocol.body(request)); server["id"] = folderID }
            return (200, try Self.data(server))
        }
        let created = await vault.saveFolder(name: "Public folder", folder: nil)
        XCTAssertEqual(created, folderID, vault.error ?? "")
        let folder = try XCTUnwrap(vault.folders.first)
        let renamed = await vault.saveFolder(name: "Renamed folder", folder: folder)
        XCTAssertEqual(renamed, folderID, vault.error ?? ""); XCTAssertEqual(writes, 2)
        XCTAssertEqual(vault.folders.first?.name, "Renamed folder")
        XCTAssertFalse(String(decoding: try XCTUnwrap(persisted).sync, as: UTF8.self).contains("Renamed folder"))
        let stale = await vault.saveFolder(name: "Stale rename", folder: folder)
        XCTAssertNil(stale); XCTAssertEqual(writes, 2)
        vault.lock(); XCTAssertTrue(vault.folders.isEmpty)
    }
    @MainActor func testAllEditorsCheckSelectedFolderBeforeWriting() async throws {
        let client = try await Self.sdk()
        let original = try Self.object(await Self.fixture(client: client))
        let folderID = "00000000-0000-0000-0000-000000000080"
        let encrypted = try client.vault().folders().encrypt(folder: FolderView(id: folderID, name: "Public folder", revisionDate: .now))
        for editor in ["login", "record", "properties"] {
            for available in [true, false] {
                let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
                defer { try? FileManager.default.removeItem(at: directory); PropertiesProtocol.handler = nil }
                let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: VaultWriteRecovery(directory: directory),
                    apiFactory: { try VaultAPI(server: $0, protocolClasses: [PropertiesProtocol.self]) }, loadCache: { nil },
                    persistCache: { _ in }, refreshToken: { "public-refresh" }, localPreferences: nil)
                vault.cache = try Self.cache([original]); await vault.unlock(password: TEST_PASSWORD)
                var writes = 0; var folderReads = 0
                PropertiesProtocol.handler = { request in
                    if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
                    if request.url?.path.contains("/folders/") == true {
                        folderReads += 1
                        return available ? (200, try Self.data(["id": folderID, "name": encrypted.name])) : (404, Data())
                    }
                    if request.httpMethod != "GET" { writes += 1; return (200, try PropertiesProtocol.body(request)) }
                    return (200, try Self.data(original))
                }
                var properties = EntryProperties(); properties.folderID = folderID
                if editor == "properties" {
                    properties = EntryProperties(item: try XCTUnwrap(vault.items.first)); properties.folderID = folderID
                    let result = await vault.saveProperties(properties, itemID: Self.itemID, revision: Self.revision)
                    XCTAssertEqual(result != nil, available, vault.error ?? "")
                } else if editor == "login" {
                    var draft = LoginDraft(); draft.name = "Public login"; draft.properties = properties
                    let result = await vault.saveLogin(draft, itemID: nil, revision: nil)
                    XCTAssertEqual(result, available, vault.error ?? "")
                } else {
                    var draft = RecordDraft(kind: .secureNote); draft.name = "Public note"; draft.properties = properties
                    let result = await vault.saveRecord(draft, itemID: nil, revision: nil)
                    XCTAssertEqual(result != nil, available, vault.error ?? "")
                }
                XCTAssertEqual(folderReads, 1); XCTAssertEqual(writes, available ? 1 : 0)
                vault.lock()
            }
        }
    }

    @MainActor func testPublicPropertiesLayout() async throws {
        let client = try await Self.sdk()
        let vault = isolatedVaultSession()
        do {
            vault.cache = try Self.cache([await Self.object(await Self.fixture(client: client))])
            await vault.unlock(password: TEST_PASSWORD)
            let item = try XCTUnwrap(vault.items.first)
            let view = EntryPropertiesEditor(vault: vault, item: item).environment(\.scenePhase, .active).unredacted()
            #if os(macOS)
            let host = NSHostingController(rootView: view)
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 580, height: 680), styleMask: [.titled], backing: .buffered, defer: false)
            window.contentViewController = host; window.makeKeyAndOrderFront(nil)
            try await Task.sleep(for: .milliseconds(200)); host.view.layoutSubtreeIfNeeded()
            let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
            host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
            let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
            window.orderOut(nil)
            #else
            let host = UIHostingController(rootView: view)
            let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
            let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
            host.view.frame = window.bounds
            try await Task.sleep(for: .milliseconds(200)); host.view.layoutIfNeeded()
            let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
            let attachment = XCTAttachment(image: image)
            window.isHidden = true
            #endif
            attachment.name = "Public custom fields editor"; attachment.lifetime = .keepAlways; add(attachment)
            vault.lock()
        }
    }
}

private final class PropertiesProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var handler: ((URLRequest) throws -> (Int, Data))?
    static func body(_ request: URLRequest) throws -> Data {
        if let body = request.httpBody { return body }
        let stream = try XCTUnwrap(request.httpBodyStream); stream.open(); defer { stream.close() }
        var data = Data(); var buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable { let count = stream.read(&buffer, maxLength: buffer.count); if count <= 0 { break }; data.append(contentsOf: buffer.prefix(count)) }
        return data
    }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        do {
            let (status, data) = try Self.handler?(request) ?? (500, Data())
            client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data); client?.urlProtocolDidFinishLoading(self)
        } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
}
