import XCTest
import BitwardenSdk
@testable import Vault
@testable import VaultCore

final class DatabaseEditorViewTests: DatabaseEditorFixture {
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
}
