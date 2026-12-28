import XCTest
@testable import VaultCore

final class DatabaseURLTests: XCTestCase {
    func testLaravelCloudLinkFillsEverythingButTheDatabase() throws {
        let fields = try XCTUnwrap(DatabaseURLFields.parse(
            "mysql://abc:def@db-0c5e1b2a-7f34-4d8e-9a61-3b2f8e4d7c10.eu-central-1.public.db.cloud.example?name=Cloud%20-%20acme_app"))
        XCTAssertEqual(fields.name, "Cloud - acme_app")
        XCTAssertEqual(fields.driver, "mysql")
        XCTAssertEqual(fields.username, "abc"); XCTAssertEqual(fields.password, "def")
        XCTAssertEqual(fields.host, "db-0c5e1b2a-7f34-4d8e-9a61-3b2f8e4d7c10.eu-central-1.public.db.cloud.example")
        XCTAssertEqual(fields.port, ""); XCTAssertEqual(fields.database, "")
        XCTAssertEqual(fields.tls, "required")
    }

    func testStrictPrivateAddressesAndTLS() {
        for host in ["localhost", "db.local", "127.9.9.9", "10.0.0.1", "172.31.0.1", "192.168.1.1",
                     "100.64.0.1", "100.127.255.255", "169.254.1.1", "::1", "[::1]", "fd00::2", "fc00::1", "febf::1"] {
            XCTAssertTrue(DatabaseURLFields.isLocalOrPrivate(host), host)
        }
        for host in ["10.0.0.1.example.org", "foo.127.0.0.1", "a.internal", "a.test", "010.0.0.1",
                     "100.128.0.1", "100.63.0.1", "172.32.0.1", "feC0::1", "fc00::1.example", "10.0.0.1\0.example"] {
            XCTAssertFalse(DatabaseURLFields.isLocalOrPrivate(host), host)
        }
        XCTAssertEqual(DatabaseURLFields.parse("postgres://[::1]/db?sslmode=verify_full")?.tls, "verify-full")
        XCTAssertNil(DatabaseURLFields.parse("postgres://example.org/db?sslmode=verify-future"))
        XCTAssertNil(DatabaseURLFields.parse("postgres://example.org/db?sslmode=disable&sslmode=verify-ca"))
    }

    func testDecodingPortsPathsAndTLSModes() throws {
        let pg = try XCTUnwrap(DatabaseURLFields.parse("postgres://u%40x:p%2Fw@10.1.0.2:6543/app%20db?sslmode=disable"))
        XCTAssertEqual(pg.driver, "postgresql"); XCTAssertEqual(pg.username, "u@x"); XCTAssertEqual(pg.password, "p/w")
        XCTAssertEqual(pg.port, "6543"); XCTAssertEqual(pg.database, "app db"); XCTAssertEqual(pg.tls, "disabled")
        XCTAssertEqual(DatabaseURLFields.parse("mysql://127.0.0.1/app")?.tls, "disabled")
        XCTAssertEqual(DatabaseURLFields.parse("mysql://h.example/app?ssl-mode=VERIFY_IDENTITY")?.tls, "verify-full")
        XCTAssertNil(DatabaseURLFields.parse("https://example.com"))
        XCTAssertNil(DatabaseURLFields.parse("mysql:///nohost"))
    }

    func testClientURLRoundTripsThroughTheEditorParser() throws {
        let connection = DatabaseConnection(driver: "mysql", host: "db-123.cloud.example", port: 3306, database: "production",
                                            username: "a@b", password: "p:w/d?#&=%", tls: "required")
        let url = try XCTUnwrap(connection.clientURL(name: "Cloud - acme_app - production"))
        XCTAssertEqual(url.absoluteString, "mysql://a%40b@db-123.cloud.example:3306/production"
                       + "?name=Cloud%20-%20acme_app%20-%20production&ssl-mode=REQUIRED")
        let fields = try XCTUnwrap(DatabaseURLFields.parse(url.absoluteString))
        XCTAssertEqual(fields, DatabaseURLFields(name: "Cloud - acme_app - production", driver: "mysql", host: "db-123.cloud.example",
                                                 port: "3306", database: "production", username: "a@b", password: "", tls: "required", explicitTLS: true))
        for tls in ["disabled", "required", "verify-ca", "verify-full"] {
            for driver in ["mysql", "postgresql"] {
                let other = DatabaseConnection(driver: driver, host: "10.0.0.2", port: 5432, database: "app db", username: "u", password: "p", tls: tls)
                let parsed = try XCTUnwrap(DatabaseURLFields.parse(try XCTUnwrap(other.clientURL(name: "x")).absoluteString))
                XCTAssertEqual(parsed.driver, driver); XCTAssertEqual(parsed.tls, tls); XCTAssertEqual(parsed.database, "app db")
            }
        }
    }

    func testSSHHostCannotChangeHandoffAuthorityOrTriggerCopy() throws {
        var db = DatabaseConnection(driver: "mysql", host: "localhost", port: 3306, database: "db",
                                    username: "db-user", password: "fixture", tls: "required", sshUser: "a+b")
        for host in ["a@b", "a/b", "a?b", "a#b", "a\\b", "a%2fb", "a b", "a\nb", "a\u{7f}",
                     "a\0", "a:22", "[a]", "[::1", "::1]", "[::1]:80", "-option", "a;b"] {
            db.sshHost = host
            XCTAssertNil(DatabaseConnection.parse(type: .secureNote, fields: db.fields), host)
            XCTAssertNil(db.clientURL(name: "Fixture"), host)
            db.handOff(name: "Fixture", copy: { _, _ in XCTFail(host) }, open: { _ in XCTFail(host) })
        }
        for host in ["::1", "[::1]", "build_alias"] {
            db.sshHost = host
            XCTAssertNotNil(DatabaseConnection.parse(type: .secureNote, fields: db.fields))
            let parts = try XCTUnwrap(URLComponents(url: XCTUnwrap(db.clientURL(name: "Fixture")), resolvingAgainstBaseURL: false))
            XCTAssertEqual(parts.host, host == "::1" ? "[::1]" : host)
            XCTAssertEqual(parts.user, "a+b")
            XCTAssertEqual(parts.port, 22)
        }
    }

    func testClientURLForAnSSHEntryUsesTablePlusTunnelForm() throws {
        var connection = DatabaseConnection(driver: "postgresql", host: "127.0.0.1", port: 5432, database: "app",
                                            username: "web", password: "secret", tls: "disabled")
        connection.sshHost = "prod-db"
        XCTAssertEqual(connection.clientURL(name: "Prod")?.absoluteString,
                       "postgresql+ssh://prod-db:22/web@127.0.0.1:5432/app?name=Prod&sslmode=disable&usePrivateKey=true")
        connection = DatabaseConnection(driver: "postgresql", host: "::1", port: 5432, database: "app",
                                        username: "web", password: "secret", tls: "disabled",
                                        sshHost: "prod-db", sshPort: 2222, sshUser: "deploy")
        XCTAssertEqual(connection.clientURL(name: "Prod")?.absoluteString,
                       "postgresql+ssh://deploy@prod-db:2222/web@%5B::1%5D:5432/app?name=Prod&sslmode=disable&usePrivateKey=true")
    }
}
