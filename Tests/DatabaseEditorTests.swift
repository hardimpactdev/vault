import XCTest
import BitwardenSdk
@testable import Vault

final class DatabaseEditorTests: XCTestCase {
    func testTLSFollowsHostUntilSelectedAndWarnsForPublicPlaintext() {
        var policy = DatabaseTLSPolicy()
        XCTAssertEqual(policy.mode(host: "127.0.0.1"), "disabled")
        XCTAssertEqual(policy.mode(host: "db.example.com"), "required")
        policy.selection = "disabled"
        XCTAssertTrue(policy.warns(host: "db.example.com", sshHost: " "))
        XCTAssertFalse(policy.warns(host: "db.example.com", sshHost: "bastion"))
        policy = DatabaseTLSPolicy(originalHost: "old", originalMode: "verify-full")
        XCTAssertEqual(policy.mode(host: "localhost"), "verify-full")
    }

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

    private static func draft(_ connection: DatabaseConnection) -> RecordDraft {
        var draft = RecordDraft(kind: .secureNote)
        draft.name = "Public database"; draft.notes = "Public fixture"
        draft.database = connection
        return draft
    }

    private static let tunnel: DatabaseConnection = {
        var value = DatabaseConnection(driver: "mysql", host: "127.0.0.1", port: 3306, database: "app",
                                       username: "app", password: "public-secret", tls: "disabled")
        value.sshHost = "app-server-1"; value.sshUser = "forge"; value.sshPort = 2222
        return value
    }()

    private static func decrypt(_ payload: Data, client: Client) async throws -> CipherView {
        let cipher = try JSONDecoder().decode(EncryptedCipher.self, from: payload)
        return try await client.vault().ciphers().decrypt(cipher: cipher.sdkValue())
    }

    func testNewDatabaseEntryEncryptsItsFieldsAndReadsBack() async throws {
        let client = try await Self.sdk()
        let payload = try await RecordDraft.payload(raw: nil, draft: Self.draft(Self.tunnel), client: client)

        XCTAssertFalse(String(decoding: payload, as: UTF8.self).contains("public-secret"))
        let view = try await Self.decrypt(payload, client: client)
        XCTAssertEqual(view.type, .secureNote)
        XCTAssertEqual(DatabaseConnection.parse(type: .secureNote, fields: view.fields ?? []), Self.tunnel)
        XCTAssertEqual(view.fields?.first { $0.name == "password" }?.type, .hidden)
    }

    func testEditingKeepsOtherFieldsAndPlainEditsStayRefused() async throws {
        let client = try await Self.sdk()
        var original = try JSONSerialization.jsonObject(
            with: try await RecordDraft.payload(raw: nil, draft: Self.draft(Self.tunnel), client: client)) as! [String: Any]
        original["id"] = "00000000-0000-0000-0000-000000000091"; original["revisionDate"] = "2026-10-12T00:00:00Z"
        // A custom field the editor does not show: its encrypted name and value reuse the item's own
        // encrypted notes ("Public fixture") and name ("Public database").
        var fields = original["fields"] as! [[String: Any]]
        fields.append(["name": original["notes"]!, "value": original["name"]!, "type": 0])
        original["fields"] = fields
        let raw = try JSONSerialization.data(withJSONObject: original)

        let changed = DatabaseConnection(driver: "postgresql", host: "10.1.0.2", port: 5432, database: "app",
                                     username: "app", password: "rotated", tls: "required")
        let edited = try await RecordDraft.payload(raw: raw, draft: Self.draft(changed), client: client)
        let view = try await Self.decrypt(edited, client: client)
        XCTAssertEqual(DatabaseConnection.parse(type: .secureNote, fields: view.fields ?? []), changed)
        XCTAssertNil(view.fields?.first { $0.name == "ssh.host" }, "Clearing SSH removes its fields")
        XCTAssertEqual(view.fields?.first { $0.name == "Public fixture" }?.value, "Public database")

        var plain = RecordDraft(kind: .secureNote); plain.name = "Plain edit"
        do {
            _ = try await RecordDraft.payload(raw: raw, draft: plain, client: client)
            XCTFail("A plain note edit must not drop the Database fields")
        } catch {}
    }

    func testDatabaseEditPreservesTagsLinkedFieldsAndOpaqueMetadataExactly() async throws {
        let client = try await Self.sdk()
        var draft = Self.draft(Self.tunnel)
        draft.properties = EntryProperties()
        draft.properties?.favorite = true
        draft.properties?.folderID = "00000000-0000-0000-0000-000000000090"
        draft.properties?.fields = [CustomFieldDraft(name: "Custom", value: "public-value")]
        try draft.properties?.setTags(["Production", "Work"])
        let sourcePayload = try await RecordDraft.payload(raw: nil, draft: draft, client: client)
        var source = try XCTUnwrap(JSONSerialization.jsonObject(with: sourcePayload) as? [String: Any])
        var fields = source["fields"] as! [[String: Any]]
        fields[fields.count - 1]["futureMetadata"] = "keep-tag-metadata"
        fields.append(["name": source["name"]!, "value": NSNull(), "type": 3, "linkedId": 100, "futureMetadata": "keep-linked-metadata"])
        source["fields"] = fields
        let original = try JSONSerialization.data(withJSONObject: source)
        let before = try await Self.decrypt(original, client: client)
        let changed = DatabaseConnection(driver: "mysql", host: "db.example.com", port: 3306,
            database: "app", username: "app", password: "public-secret", tls: "disabled")
        let edited = try await RecordDraft.payload(raw: original, draft: Self.draft(changed), client: client)
        let after = try await Self.decrypt(edited, client: client)
        XCTAssertEqual(try VaultTags.read(after.fields ?? []), ["Production", "Work"])
        XCTAssertEqual((after.fields ?? []).filter { !DatabaseConnection.fieldNames.contains($0.name ?? "") },
                       (before.fields ?? []).filter { !DatabaseConnection.fieldNames.contains($0.name ?? "") })
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: edited) as? [String: Any])
        XCTAssertEqual(object["favorite"] as? Bool, true); XCTAssertEqual(object["folderId"] as? String, draft.properties?.folderID)
        let preserved = Array((object["fields"] as! [[String: Any]]).suffix(3))
        XCTAssertEqual(NSArray(array: preserved), NSArray(array: fields.suffix(3)))
    }

    func testOrphanedSSHFieldsRequireRawNoteEditing() {
        let base = Self.tunnel.fields.filter { $0.name?.hasPrefix("ssh.") != true }
        for name in ["ssh.user", "ssh.port"] {
            let orphan = base + Self.tunnel.fields.filter { $0.name == name }
            XCTAssertNil(DatabaseConnection.parse(type: .secureNote, fields: orphan))
            for host in ["", " ", "-invalid"] {
                let fields = orphan + [FieldView(name: "ssh.host", value: host, type: .text, linkedId: nil)]
                XCTAssertNil(DatabaseConnection.parse(type: .secureNote, fields: fields))
            }
        }
    }

    func testEveryDatabaseAndSSHFieldRequiresItsSchemaType() {
        for field in Self.tunnel.fields {
            let wrong = FieldView(name: field.name, value: field.value, type: field.type == .hidden ? .text : .hidden, linkedId: nil)
            let fields = Self.tunnel.fields.map { $0.name == field.name ? wrong : $0 }
            XCTAssertNil(DatabaseConnection.parse(type: .secureNote, fields: fields), field.name ?? "")
        }
    }

    func testNotesOnlyEditPreservesEveryDatabaseFieldAndOpaqueValue() async throws {
        let client = try await Self.sdk()
        let draft = Self.draft(Self.tunnel)
        let payload = try await RecordDraft.payload(raw: nil, draft: draft, client: client)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        var fields = try XCTUnwrap(object["fields"] as? [[String: Any]])
        fields[0]["futureMetadata"] = "untouched"
        fields.insert(["name": object["notes"]!, "value": object["name"]!, "type": 0], at: 1)
        object["fields"] = fields
        var changed = draft
        changed.notes = "Only the notes changed"
        let raw = try JSONSerialization.data(withJSONObject: object)
        let edited = try await RecordDraft.payload(raw: raw, draft: changed, client: client)
        let saved = try XCTUnwrap(JSONSerialization.jsonObject(with: edited) as? [String: Any])
        XCTAssertEqual(NSArray(array: try XCTUnwrap(saved["fields"] as? [[String: Any]])), NSArray(array: fields))
        let view = try await Self.decrypt(edited, client: client)
        XCTAssertEqual(view.notes, changed.notes)
    }

    func testEditorPreservesUntouchedWhitespaceAndMergesOnlyChangedDatabaseValues() async throws {
        let client = try await Self.sdk()
        let connection = DatabaseConnection(driver: "mysql", host: "db.example.org", port: 3306,
            database: "  ledger  ", username: " reader ", password: " literal ", tls: "required")
        var original = Self.draft(connection)
        original.name = "  Finance  "
        let payload = try await RecordDraft.payload(raw: nil, draft: original, client: client)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        var fields = try XCTUnwrap(object["fields"] as? [[String: Any]])
        for i in fields.indices { fields[i]["future"] = ["position": i] }
        fields.reverse()
        object["fields"] = fields
        let raw = try JSONSerialization.data(withJSONObject: object)
        var item = VaultItem(id: UUID().uuidString, name: original.name, username: nil, password: nil,
                             notes: original.notes, uris: [], requiresMasterPassword: false)
        item.database = connection
        var input = DatabaseEditor.Input(item: item)
        input.notes = "Only notes"
        let notesOnly = try XCTUnwrap(input.draft)
        XCTAssertEqual(notesOnly.name, original.name)
        XCTAssertEqual(notesOnly.database, connection)
        let edited = try await RecordDraft.payload(raw: raw, draft: notesOnly, client: client)
        let saved = try XCTUnwrap(JSONSerialization.jsonObject(with: edited) as? [String: Any])
        XCTAssertEqual(try XCTUnwrap(saved["fields"] as? NSArray), NSArray(array: fields))

        input.username = "  writer  "
        let changed = try XCTUnwrap(input.draft)
        XCTAssertEqual(changed.database?.database, connection.database)
        XCTAssertEqual(changed.database?.username, "writer")
        let updated = try await RecordDraft.payload(raw: edited, draft: changed, client: client)
        let result = try XCTUnwrap(JSONSerialization.jsonObject(with: updated) as? [String: Any])
        let after = try XCTUnwrap(result["fields"] as? [[String: Any]])
        let view = try await Self.decrypt(updated, client: client)
        XCTAssertEqual(DatabaseConnection.parse(type: .secureNote, fields: view.fields ?? []), changed.database)
        let index = try XCTUnwrap(view.fields?.firstIndex { $0.name == "username" })
        XCTAssertNotEqual(after[index]["value"] as? String, fields[index]["value"] as? String)
        fields[index]["value"] = after[index]["value"]
        XCTAssertEqual(NSArray(array: after), NSArray(array: fields))
    }

    func testRemovingSSHFieldsAndEditingACustomFieldUsesOriginalIdentity() async throws {
        let client = try await Self.sdk()
        var draft = Self.draft(Self.tunnel)
        draft.properties = EntryProperties()
        draft.properties?.fields = [CustomFieldDraft(name: "Token", value: "e\u{301}", type: .hidden)]
        let payload = try await RecordDraft.payload(raw: nil, draft: draft, client: client)
        var source = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        var fields = try XCTUnwrap(source["fields"] as? [[String: Any]])
        let index = fields.count - 1
        fields[index]["opaque"] = "keep"
        source["fields"] = fields
        draft.database?.sshHost = nil
        draft.database?.sshPort = nil
        draft.database?.sshUser = nil
        draft.properties?.fields[0].sourceIndex = index
        draft.properties?.fields[0].value = "\u{e9}"
        let edited = try await RecordDraft.payload(raw: JSONSerialization.data(withJSONObject: source), draft: draft, client: client)
        let result = try XCTUnwrap(JSONSerialization.jsonObject(with: edited) as? [String: Any])
        let updated = try XCTUnwrap(result["fields"] as? [[String: Any]])
        XCTAssertEqual(updated.last?["opaque"] as? String, "keep")
        XCTAssertEqual(updated.last?["name"] as? String, fields[index]["name"] as? String)
        let view = try await Self.decrypt(edited, client: client)
        XCTAssertTrue(ExactUTF8.equal(view.fields?.last?.value, "\u{e9}"))
        XCTAssertEqual(DatabaseConnection.parse(type: .secureNote, fields: view.fields ?? []), draft.database)
    }

    func testInvalidDatabaseValuesAreRefusedBeforeEncryption() async throws {
        let client = try await Self.sdk()
        var bad = Self.tunnel
        bad.sshHost = "-oProxyCommand=evil"
        do {
            _ = try await RecordDraft.payload(raw: nil, draft: Self.draft(bad), client: client)
            XCTFail("An option-like SSH host must be refused")
        } catch {}
    }
}
