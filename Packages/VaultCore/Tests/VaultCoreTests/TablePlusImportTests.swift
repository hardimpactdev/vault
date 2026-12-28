import XCTest
@testable import VaultCore

final class TablePlusImportTests: XCTestCase {
    private func plist(_ entries: [[String: Any]]) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: entries, format: .xml, options: 0)
    }

    func testMapsSSHAndDirectConnectionsAndLeavesOtherDriversOut() throws {
        let connections = try TablePlusConnection.parse(plist([
            ["ID": "A", "ConnectionName": "bakery.example", "Driver": "MariaDB", "DatabaseHost": "127.0.0.1",
             "DatabasePort": "3306", "DatabaseName": "bakery", "DatabaseUser": "bakery",
             "isOverSSH": true, "ServerAddress": "app-server-1", "ServerPort": "22", "ServerUser": "forge"],
            ["ID": "B", "ConnectionName": "Acme - Postgres", "Driver": "PostgreSQL", "DatabaseHost": "",
             "DatabasePort": "", "DatabaseName": "acme", "DatabaseUser": "acme",
             "isOverSSH": true, "ServerAddress": "203.0.113.51", "ServerPort": "2222", "ServerUser": ""],
            ["ID": "C", "ConnectionName": "Local", "Driver": "MySQL", "DatabaseHost": "localhost",
             "DatabasePort": "3307", "DatabaseName": "app", "DatabaseUser": "root", "isOverSSH": false],
            ["ID": "D", "ConnectionName": "Server root", "Driver": "MySQL", "DatabaseName": "", "DatabaseUser": "root",
             "isOverSSH": true, "ServerAddress": "10.8.0.4"],
            ["ID": "E", "ConnectionName": "Cache", "Driver": "Redis", "DatabaseHost": "127.0.0.1"],
        ]))

        XCTAssertEqual(connections.map(\.id), ["A", "B", "C", "D"])
        let linda = try XCTUnwrap(connections[0].connection)
        XCTAssertEqual(linda.driver, "mysql"); XCTAssertEqual(linda.sshHost, "app-server-1")
        XCTAssertNil(linda.sshPort); XCTAssertEqual(linda.sshUser, "forge")
        XCTAssertEqual(connections[0].summary, "bakery via app-server-1")

        let acme = try XCTUnwrap(connections[1].connection)
        XCTAssertEqual(acme.driver, "postgresql"); XCTAssertEqual(acme.host, "127.0.0.1")
        XCTAssertEqual(acme.port, 5432); XCTAssertEqual(acme.sshPort, 2222); XCTAssertNil(acme.sshUser)

        let local = try XCTUnwrap(connections[2].connection)
        XCTAssertNil(local.sshHost); XCTAssertEqual(local.host, "127.0.0.1"); XCTAssertEqual(local.port, 3307)

        XCTAssertNil(connections[3].connection)
        XCTAssertEqual(connections[3].problem, "No database name")
    }

    private func fixture(_ id: String) -> [String: Any] {
        ["ID": id, "Driver": "MySQL", "ConnectionName": "Public DB", "DatabaseName": "app",
         "DatabaseUser": "public", "isOverSSH": true, "ServerAddress": "jump"]
    }

    @MainActor func testDuplicateIDsRejectBothNamesBeforeImportAndKeepOtherRows() async throws {
        var second = fixture(" A ")
        second["ConnectionName"] = "Second database"
        let rows = try TablePlusConnection.parse(plist([fixture("A"), fixture("B"), second]))
        XCTAssertEqual(rows.map(\.name), ["Public DB", "Public DB", "Second database"])
        XCTAssertNotNil(rows[1].connection)
        var batch = TablePlusImportBatch(existingNames: [])
        for row in [rows[0], rows[2]] {
            XCTAssertNil(row.connection)
            XCTAssertTrue(row.problem?.contains("Duplicate connection ID") == true)
            let result = try await batch.importConnection(row) { _ in XCTFail("Ambiguous ID reached import") }
            XCTAssertEqual(result, row.problem)
        }
    }

    func testLiteralNamesAndUsernameSurviveImport() throws {
        var entry = fixture("A")
        entry["ConnectionName"] = "  Production  "
        entry["DatabaseName"] = "  orders  "
        entry["DatabaseUser"] = " client\t"
        entry["Driver"] = " PostgreSQL "
        entry["DatabasePort"] = " 5433 "
        let row = try XCTUnwrap(TablePlusConnection.parse(plist([entry])).first)
        let connection = try XCTUnwrap(row.connection)
        XCTAssertEqual(row.name, "  Production  ")
        XCTAssertEqual(connection.database, "  orders  ")
        XCTAssertEqual(connection.username, " client\t")
        XCTAssertEqual(connection.driver, "postgresql")
        XCTAssertEqual(connection.port, 5433)
    }

    func testInvalidOrBlankIdentifiersCannotBeImported() throws {
        for key in ["DatabaseName", "DatabaseUser"] {
            for invalid in ["", " \n\t", 123, ["value"], String(repeating: "x", count: 8193)] as [Any] {
                var entry = fixture("A")
                entry[key] = invalid
                let row = try XCTUnwrap(TablePlusConnection.parse(plist([entry])).first)
                XCTAssertNil(row.connection)
                XCTAssertNotNil(row.problem)
            }
        }
    }

    func testOnlyAbsentOrBlankPortsUseDefaults() throws {
        for value in [nil, "", "  \n"] as [String?] {
            var entry = fixture("A")
            entry["DatabasePort"] = value
            entry["ServerPort"] = value
            let connection = try XCTUnwrap(TablePlusConnection.parse(plist([entry])).first?.connection)
            XCTAssertEqual(connection.port, 3306)
            XCTAssertNil(connection.sshPort)
        }
        var entry = fixture("B")
        entry["DatabasePort"] = 65535
        entry["ServerPort"] = " 1 "
        let connection = try XCTUnwrap(TablePlusConnection.parse(plist([entry])).first?.connection)
        XCTAssertEqual(connection.port, 65535)
        XCTAssertEqual(connection.sshPort, 1)
    }

    func testInvalidDatabaseAndSSHPortsAreReportedIndividually() throws {
        for key in ["DatabasePort", "ServerPort"] {
            for value in ["bad", "1.5", "+42", "0", "-1", "65536", 0, 65536, true, [22]] as [Any] {
                var invalid = fixture("A")
                invalid[key] = value
                let rows = try TablePlusConnection.parse(plist([invalid, fixture("B")]))
                XCTAssertNil(rows[0].connection, "\(key) \(value)")
                XCTAssertTrue(rows[0].problem?.contains(key == "DatabasePort" ? "database port" : "SSH port") == true)
                XCTAssertNotNil(rows[1].connection)
            }
        }
    }

    @MainActor func testBatchSkipsSameNameAfterFirstSuccessfulSave() async throws {
        let items = try TablePlusConnection.parse(plist([fixture("A"), fixture("B")]))
        var batch = TablePlusImportBatch(existingNames: [])
        var writes: [String] = []
        var results: [String: String] = [:]
        for item in items {
            results[item.id] = try await batch.importConnection(item) { _ in writes.append(item.id) }
        }
        XCTAssertEqual(writes, ["A"])
        XCTAssertEqual(results, ["A": "Imported", "B": "Skipped: already in Vault"])
    }

    @MainActor func testBatchDoesNotReserveNameOnFailure() async throws {
        let items = try TablePlusConnection.parse(plist([fixture("A"), fixture("B")]))
        var batch = TablePlusImportBatch(existingNames: [])
        do {
            _ = try await batch.importConnection(items[0]) { _ in throw VaultError.message("Offline") }
            XCTFail("Expected failure")
        } catch is VaultError {}
        let result = try await batch.importConnection(items[1]) { _ in }
        XCTAssertEqual(result, "Imported")
    }

    func testPreservesVerificationAndRefusesAmbiguousMenuIndex() throws {
        let entries = try TablePlusConnection.parse(plist((["verify-ca", "VERIFY_IDENTITY", 4] as [Any]).enumerated().map { index, mode in
            ["Driver": "MySQL", "ID": "fixture-\(index)", "DatabaseHost": "localhost", "DatabaseName": "app",
             "DatabaseUser": "test", "tLSMode": mode]
        }))
        XCTAssertEqual(entries.map { $0.connection?.tls }, ["verify-ca", "verify-full", nil])
        XCTAssertNotNil(entries.last?.problem)
    }

    func testRefusesOptionLikeSSHValuesAndOtherFiles() throws {
        let connections = try TablePlusConnection.parse(plist([
            ["ID": "X", "ConnectionName": "Bad", "Driver": "MySQL", "DatabaseName": "app", "DatabaseUser": "app",
             "isOverSSH": true, "ServerAddress": "-oProxyCommand=evil"],
        ]))
        XCTAssertNil(connections[0].connection)
        XCTAssertEqual(connections[0].problem, "Unsupported values")
        XCTAssertThrowsError(try TablePlusConnection.parse(Data("not a plist".utf8)))
    }

    // V13: TablePlus's tLSMode is an undocumented per-driver index, so remote direct
    // connections default to required TLS, like DatabaseURL.parse.
    func testRemoteDirectConnectionsRequireTLS() throws {
        let connections = try TablePlusConnection.parse(plist([
            ["ID": "R", "ConnectionName": "Remote", "Driver": "PostgreSQL", "DatabaseHost": "db.example.com",
             "DatabaseName": "app", "DatabaseUser": "app", "isOverSSH": false, "tLSMode": 0],
            ["ID": "P", "ConnectionName": "Private", "Driver": "MySQL", "DatabaseHost": "10.8.0.4",
             "DatabaseName": "app", "DatabaseUser": "app", "isOverSSH": false],
            ["ID": "L", "ConnectionName": "Local", "Driver": "MySQL", "DatabaseHost": "localhost",
             "DatabaseName": "app", "DatabaseUser": "app", "isOverSSH": false],
            ["ID": "S", "ConnectionName": "Tunnel", "Driver": "MySQL", "DatabaseHost": "db.example.com",
             "DatabaseName": "app", "DatabaseUser": "app", "isOverSSH": true, "ServerAddress": "203.0.113.5"],
        ]))
        XCTAssertEqual(connections.map { $0.connection?.tls }, ["required", "disabled", "disabled", "disabled"])
    }
}
