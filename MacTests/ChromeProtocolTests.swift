import XCTest
import AppKit
import BitwardenSdk
@testable import Vault

final class ChromeProtocolTests: XCTestCase {
    let itemID = "00000000-0000-0000-0000-000000000001"
    func request(url: String = "https://id.example.com/login", mode: String = "login", recent: String? = nil, choose: Bool = false) -> ChromeFillRequest {
        ChromeFillRequest(version: 1, id: UUID().uuidString, url: url, mode: mode, recentItemID: recent, choose: choose)
    }
    func item(host: String = "id.example.com", reprompt: Bool = false, id: String? = nil) -> VaultItem {
        VaultItem(id: id ?? itemID, name: "Public fixture", username: "public", password: "public",
                  notes: nil, uris: [LoginUriView(uri: "https://" + host, match: nil, uriChecksum: nil)],
                  requiresMasterPassword: reprompt, totp: "JBSWY3DPEHPK3PXP", isLogin: true)
    }
    func testRejectsUnsafeRequests() {
        for url in ["http://id.example.com", "file:///etc/passwd", "https://user:pass@id.example.com", "https://"] {
            XCTAssertFalse(request(url: url).isValid)
        }
        XCTAssertTrue(request().isValid)
        XCTAssertFalse(request(mode: "export").isValid)
        XCTAssertFalse(request(recent: "not-an-id").isValid)
    }
    @MainActor func testNativeCardConsentNamesTheReceivingOrigin() async throws {
        for mode in ["card", "list-card"] {
            for (url, recipient) in [("https://PAY.example:8443/checkout", "pay.example:8443"),
                                     ("https://pay.example:443/", "pay.example"), ("https://pay.example", "pay.example")] {
                let value = request(url: url, mode: mode)
                XCTAssertEqual(value.recipient, recipient)
                XCTAssertEqual(value.cardTitle, "Fill card on " + recipient)
            }
            XCTAssertFalse(request(url: "https://pay.example:70000", mode: mode).isValid)
        }
        let vault = isolatedVaultSession()
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: Data(), syncedAt: .now)
        var card = item()
        card.type = .card
        card.card = CardView(cardholderName: nil, expMonth: "3", expYear: "29", code: nil, brand: "Visa", number: "4111111111111111")
        vault.items = [card]
        let input = Pipe(), output = Pipe()
        let controller = ChromeFillController(connection: .chromeFixture, input: input.fileHandleForReading,
            output: output.fileHandleForWriting, vault: vault) {}
        defer { controller.finish() }
        controller.request = request(url: "https://pay.example:8443", mode: "card")
        for state in ["locked", "chooser"] {
            vault.isUnlocked = state == "chooser"
            for (scheme, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                _ = try await renderConnFixture(ChromeFillView(controller: controller), width: 420,
                    label: "card-\(state)-\(scheme)", appearance: appearance)
            }
        }
    }

    func testHintNeverOverridesMatchingOrReprompt() {
        XCTAssertNil(request(recent: itemID).automaticItem(in: [item(host: "unrelated.example")]))
        XCTAssertNil(request(recent: itemID).automaticItem(in: [item(reprompt: true)]))
        XCTAssertNotNil(request().automaticItem(in: [item()]))
        XCTAssertNil(request(choose: true).automaticItem(in: [item()]))
        XCTAssertNil(request().automaticItem(in: [item(host: "app.example.com")]))
        XCTAssertNotNil(request(mode: "code", recent: itemID).automaticItem(in: [item(host: "app.example.com")]))
        var noCode = item(); noCode.totp = nil
        XCTAssertNil(request(mode: "code", recent: itemID).automaticItem(in: [noCode]))
    }
    func testInlineSelectionBindsOriginalRequestAndOfferedItems() {
        let list = request(mode: "list-login")
        XCTAssertTrue(list.isValid)
        XCTAssertNil(list.automaticItem(in: [item()]))
        var selection = ChromeFillRequest(version: 1, id: list.id, url: list.url, mode: "select", recentItemID: nil, choose: true, selectedItemID: itemID)
        XCTAssertTrue(list.acceptsSelection(selection, offeredIDs: [itemID]))
        XCTAssertFalse(list.acceptsSelection(selection, offeredIDs: []))
        selection = ChromeFillRequest(version: 1, id: UUID().uuidString, url: list.url, mode: "select", recentItemID: nil, choose: true, selectedItemID: itemID)
        XCTAssertFalse(list.acceptsSelection(selection, offeredIDs: [itemID]))
        selection = ChromeFillRequest(version: 1, id: list.id, url: "https://other.example.com", mode: "select", recentItemID: nil, choose: true, selectedItemID: itemID)
        XCTAssertFalse(list.acceptsSelection(selection, offeredIDs: [itemID]))
    }
    func testAutomaticPasswordRequiresTheSelectedMatchingAccount() {
        XCTAssertFalse(request(mode: "automatic-login").isValid)
        let automatic = request(mode: "automatic-login", recent: itemID)
        XCTAssertTrue(automatic.isValid)
        let noPassword = VaultItem(id: itemID, name: "Public fixture", username: "public", password: nil,
            notes: nil, uris: [LoginUriView(uri: "https://id.example.com", match: nil, uriChecksum: nil)],
            requiresMasterPassword: false, isLogin: true)
        XCTAssertNil(automatic.automaticItem(in: [noPassword]))
        XCTAssertEqual(automatic.fillMode, "login")
        XCTAssertNotNil(automatic.automaticItem(in: [item()]))
        XCTAssertNil(automatic.automaticItem(in: [item(id: "00000000-0000-0000-0000-000000000002")]))
        XCTAssertNil(automatic.automaticItem(in: [item(host: "unrelated.example")]))
        XCTAssertNil(automatic.automaticItem(in: [item(reprompt: true)]))
    }

    func testAutomaticCodeNeverFallsBackToAnotherAccount() {
        XCTAssertFalse(request(mode: "automatic-code").isValid)
        let automatic = request(mode: "automatic-code", recent: itemID)
        XCTAssertTrue(automatic.isValid)
        XCTAssertNotNil(automatic.automaticItem(in: [item()]))
        let other = item(id: "00000000-0000-0000-0000-000000000002")
        XCTAssertNil(automatic.automaticItem(in: [other]))
        var missing = item(); missing.totp = nil
        XCTAssertNil(automatic.automaticItem(in: [missing, other]))
    }
    func testCardRequestsOfferEveryEligibleCardButNeverChooseOne() {
        func card(_ id: String, number: String?, reprompt: Bool = false, viewable: Bool = true, deleted: Bool = false) -> VaultItem {
            var item = VaultItem(id: id, name: "Card " + id.suffix(1), username: nil, password: nil, notes: nil, uris: [], requiresMasterPassword: reprompt)
            item.type = .card; item.canViewSecrets = viewable; item.deletedAt = deleted ? .now : nil
            item.card = CardView(cardholderName: nil, expMonth: "3", expYear: "29", code: nil, brand: "Amex", number: number)
            return item
        }
        let usable = card("00000000-0000-0000-0000-000000000004", number: "3782 822463 10005")
        let items = [usable, card("00000000-0000-0000-0000-000000000005", number: nil),
                     card("00000000-0000-0000-0000-000000000006", number: "4111111111111111", reprompt: true),
                     card("00000000-0000-0000-0000-000000000007", number: "4111111111111111", viewable: false),
                     card("00000000-0000-0000-0000-000000000008", number: "4111111111111111", deleted: true), item()]
        for mode in ["card", "list-card"] {
            let cards = request(url: "https://unrelated.example.org/pay", mode: mode, recent: itemID)
            XCTAssertTrue(cards.isValid); XCTAssertEqual(cards.fillMode, "card")
            XCTAssertEqual(cards.groups(in: items).exact.map(\.id), [usable.id])
            XCTAssertTrue(cards.groups(in: items).related.isEmpty)
            XCTAssertNil(cards.automaticItem(in: [usable]))
        }
        XCTAssertTrue(request(mode: "list-card").isList)
        XCTAssertEqual(CardFill.summary(usable.card), "Amex · •••• 0005 · 03/29")
        XCTAssertFalse(request(mode: "list-login").groups(in: items).exact.contains { $0.id == usable.id })
    }
    func testDecodedBuffersAreWipedOnSuccessAndFailure() throws {
        var valid = Data(#"{"secret":"public fixture"}"#.utf8)
        XCTAssertEqual(try ChromeFraming.decode([String: String].self, from: &valid)["secret"], "public fixture")
        XCTAssertTrue(valid.allSatisfy { $0 == 0 })
        var invalid = Data("invalid public fixture".utf8)
        XCTAssertThrowsError(try ChromeFraming.decode([String: String].self, from: &invalid))
        XCTAssertTrue(invalid.allSatisfy { $0 == 0 })
        let pipe = Pipe()
        try VaultLocalSocket.write(["key": "public"], to: pipe.fileHandleForWriting)
        XCTAssertEqual(try VaultLocalSocket.read([String: String].self, from: pipe.fileHandleForReading), ["key": "public"])
    }

    func testFramingHandlesTruncationAndBounds() throws {
        let payload = Data("{\"public\":true}".utf8)
        let framed = try ChromeFraming.frame(payload)
        let pipe = Pipe()
        try pipe.fileHandleForWriting.write(contentsOf: framed)
        try pipe.fileHandleForWriting.close()
        XCTAssertEqual(try ChromeFraming.read(from: pipe.fileHandleForReading), payload)
        for bytes in [Data([2, 0, 0, 0, 1]), Data([255, 255, 255, 127]), Data([0, 0, 0, 0])] {
            let pipe = Pipe()
            try pipe.fileHandleForWriting.write(contentsOf: bytes)
            try pipe.fileHandleForWriting.close()
            XCTAssertThrowsError(try ChromeFraming.read(from: pipe.fileHandleForReading))
        }
        XCTAssertThrowsError(try ChromeFraming.frame(Data(repeating: 1, count: ChromeFraming.limit + 1)))
    }
    @MainActor func testNonChromeParentIsRejected() {
        XCTAssertFalse(ChromeNativeHost.trustedParent(getpid(), client: .chrome))
        XCTAssertFalse(ChromeNativeHost.trustedParent(getpid(), client: .conn))
    }
    @MainActor func testInstalledConnSignatureIsAccepted() throws {
        guard let conn = NSRunningApplication.runningApplications(withBundleIdentifier: "dev.hardimpact.conn").first else {
            throw XCTSkip("Conn is not running")
        }
        XCTAssertTrue(ChromeNativeHost.trustedParent(try XCTUnwrap(ChromeNativeHost.processAudit(conn.processIdentifier)), client: .conn))
        XCTAssertFalse(ChromeNativeHost.trustedParent(try XCTUnwrap(ChromeNativeHost.processAudit(conn.processIdentifier)), client: .chrome))
    }
    @MainActor func testConnRequirementPinsTeamAndLimitsDevelopmentIdentityToDebug() {
        XCTAssertEqual(ConnectedApp.conn.id, "dev.hardimpact.conn")
        XCTAssertEqual(ConnectedApp.conn.signingIdentifier, "dev.hardimpact.conn")
        XCTAssertEqual(AccessRequester.conn.bundleIdentifier, "dev.hardimpact.conn")
        XCTAssertEqual(ConnectedApp.conn.teamIdentifier, "9SVJ4SYB9B")
        XCTAssertEqual(ConnectedApp.conn.executionPolicy, .regularGUIApp)
        #if DEBUG
        XCTAssertEqual(ConnectedApp.conn.signingIDs, ["dev.hardimpact.conn", "dev.hardimpact.conn.dev"])
        #else
        XCTAssertEqual(ConnectedApp.conn.signingIDs, ["dev.hardimpact.conn"])
        #endif
        XCTAssertFalse(ConnectedApp.conn.signingIDs.contains(ConnectedApp.retiredConnID))
    }
    func testPairingRejectsConnIdentities() throws {
        func request(_ identifier: String) throws -> ConnectedPairRequest {
            try JSONDecoder().decode(ConnectedPairRequest.self, from: Data(#"""
            {"version":1,"id":"\#(UUID())","kind":"pair","mode":"pair","signingIdentifier":"\#(identifier)",
             "teamIdentifier":"9SVJ4SYB9B","displayName":"Conn","clientKind":"app"}
            """#.utf8))
        }
        XCTAssertTrue(try request("org.example.app").valid)
        XCTAssertFalse(try request("dev.hardimpact.conn").valid)
        #if DEBUG
        XCTAssertFalse(try request("dev.hardimpact.conn.dev").valid)
        #endif
    }

    #if DEBUG
    @MainActor func testSignedConnDevelopmentRuntimeIsAccepted() throws {
        guard let conn = NSRunningApplication.runningApplications(withBundleIdentifier: "dev.hardimpact.conn.dev")
            .first(where: { $0.isFinishedLaunching && $0.activationPolicy == .regular }) else {
            throw XCTSkip("No running Conn development app")
        }
        let token = try XCTUnwrap(ChromeNativeHost.processAudit(conn.processIdentifier))
        XCTAssertTrue(ChromeNativeHost.trustedParent(token, client: .conn))
        XCTAssertFalse(ChromeNativeHost.trustedParent(token, client: .chrome))
    }
    #endif
    func databaseRequest(mode: String, itemID: String? = nil) -> VaultDatabaseRequest {
        VaultDatabaseRequest(version: 1, id: UUID().uuidString, kind: "database", mode: mode, itemID: itemID)
    }
    func testDatabaseRequestValidation() {
        XCTAssertTrue(databaseRequest(mode: "list-database").isValid)
        XCTAssertTrue(databaseRequest(mode: "database-credential", itemID: itemID).isValid)
        XCTAssertFalse(databaseRequest(mode: "database-credential").isValid)
        XCTAssertFalse(databaseRequest(mode: "list-database", itemID: itemID).isValid)
        XCTAssertFalse(databaseRequest(mode: "login").isValid)
        XCTAssertFalse(VaultDatabaseRequest(version: 1, id: UUID().uuidString, kind: "other", mode: "list-database").isValid)
    }
    func connLogin(mode: String = "list-login", url: String = "https://id.example.com/login", field: String? = nil) -> VaultLoginRequest {
        VaultLoginRequest(version: 1, id: UUID().uuidString, kind: "login", mode: mode,
            url: url, itemID: field == nil ? nil : itemID, field: field, allowUnlock: false)
    }
    @MainActor func testConnLoginProtocolIsScopedToTheSignedConnRelay() throws {
        let list = connLogin()
        XCTAssertTrue(list.isValid)
        XCTAssertTrue(connLogin(mode: "login-credential", field: "password").isValid)
        XCTAssertFalse(connLogin(mode: "login-credential").isValid)
        XCTAssertFalse(connLogin(mode: "login-credential", field: "export").isValid)
        XCTAssertFalse(connLogin(field: "password").isValid)
        for url in ["http://id.example.com", "https://user:pass@id.example.com", "file:///etc/passwd"] {
            XCTAssertFalse(connLogin(url: url).isValid)
        }
        let payload = try JSONEncoder().encode(list)
        XCTAssertTrue(ChromeNativeHost.accepts(payload, from: .conn))
        XCTAssertFalse(ChromeNativeHost.accepts(payload, from: .chrome))
    }
    func testConnLoginMatchingRejectsOtherOriginsAndRestrictedItems() {
        var hidden = item(id: UUID().uuidString); hidden.canViewSecrets = false
        let matches = connLogin().matches(in: [item(), hidden, item(reprompt: true),
            item(host: "app.example.com"), item(host: "id.example.com:8443"), item(host: "unrelated.example")])
        XCTAssertEqual(matches.map(\.id), [itemID])
        var noCode = item(); noCode.totp = nil
        XCTAssertTrue(connLogin(mode: "login-credential", field: "otp").matches(in: [noCode]).isEmpty)
    }
    @MainActor func testEachRelayAcceptsOnlyItsOwnRequests() throws {
        let database = try JSONEncoder().encode(databaseRequest(mode: "database-credential", itemID: itemID))
        let login = try JSONEncoder().encode(request())
        var forged = try XCTUnwrap(JSONSerialization.jsonObject(with: login) as? [String: Any])
        forged["kind"] = "database"
        let forgedLogin = try JSONSerialization.data(withJSONObject: forged)
        XCTAssertTrue(ChromeNativeHost.accepts(database, from: .conn))
        XCTAssertFalse(ChromeNativeHost.accepts(database, from: .chrome))
        XCTAssertTrue(ChromeNativeHost.accepts(login, from: .chrome))
        XCTAssertFalse(ChromeNativeHost.accepts(login, from: .conn))
        XCTAssertFalse(ChromeNativeHost.accepts(forgedLogin, from: .chrome))
        XCTAssertFalse(ChromeNativeHost.accepts(forgedLogin, from: .conn))
    }
    func testDatabaseSSHFieldsParseAndRejectOptionLikeValues() throws {
        func parse(_ extra: [(String, String)]) -> DatabaseConnection? {
            DatabaseConnection.parse(type: .secureNote, fields: ([
                ("vault.schema", "1"), ("type", "database"), ("driver", "mysql"), ("host", "127.0.0.1"), ("port", "3306"),
                ("database", "app"), ("username", "app"), ("password", "secret"), ("tls", "disabled"),
            ] + extra).map { FieldView(name: $0.0, value: $0.1, type: $0.0 == "password" ? .hidden : .text, linkedId: nil) })
        }
        let tunnel = try XCTUnwrap(parse([("ssh.host", "app-server-1"), ("ssh.port", "2222"), ("ssh.user", "forge")]))
        XCTAssertEqual(tunnel.sshHost, "app-server-1"); XCTAssertEqual(tunnel.sshPort, 2222); XCTAssertEqual(tunnel.sshUser, "forge")
        XCTAssertEqual(DatabaseConnection.parse(type: .secureNote, fields: tunnel.fields), tunnel)
        XCTAssertNil(try XCTUnwrap(parse([])).sshHost)
        XCTAssertNil(parse([("ssh.host", "-oProxyCommand=evil")]))
        XCTAssertNil(parse([("ssh.host", "host name")]))
        XCTAssertNil(parse([("ssh.host", "app-server-1"), ("ssh.user", "-l")]))
        XCTAssertNil(parse([("ssh.host", "app-server-1"), ("ssh.port", "0")]))
        let encoded = String(decoding: try JSONEncoder().encode(ChromeFillResponse.Database(
            VaultItem(id: itemID, name: "app", username: nil, password: nil, notes: nil, uris: [], requiresMasterPassword: false),
            connection: tunnel, includePassword: false, organization: nil)), as: UTF8.self)
        XCTAssertTrue(encoded.contains("\"sshHost\":\"app-server-1\""))
        XCTAssertFalse(encoded.contains("secret"))
    }
    func testDatabaseListOmitsPasswordsAndRestrictedItems() throws {
        let connection = try XCTUnwrap(DatabaseConnection.parse(type: .secureNote, fields: [
            ("vault.schema", "1"), ("type", "database"), ("driver", "mysql"), ("host", "192.0.2.7"), ("port", "3306"),
            ("database", "ohdear"), ("username", "ohdear_main"), ("password", "secret"), ("tls", "disabled"),
        ].map { FieldView(name: $0.0, value: $0.1, type: $0.0 == "password" ? .hidden : .text, linkedId: nil) }))
        var open = VaultItem(id: itemID, name: "ohdear", username: nil, password: nil, notes: nil, uris: [], requiresMasterPassword: false)
        open.database = connection
        var reprompt = VaultItem(id: UUID().uuidString, name: "reprompt", username: nil, password: nil, notes: nil, uris: [], requiresMasterPassword: true)
        reprompt.database = connection
        var hidden = VaultItem(id: UUID().uuidString, name: "hidden", username: nil, password: nil, notes: nil, uris: [], requiresMasterPassword: false)
        hidden.database = connection; hidden.canViewSecrets = false
        XCTAssertEqual(VaultDatabaseRequest.eligible([open, reprompt, hidden]).map(\.id), [itemID])
        let listed = ChromeFillResponse.Database(open, connection: connection, includePassword: false)
        let released = ChromeFillResponse.Database(open, connection: connection, includePassword: true)
        XCTAssertNil(listed.password)
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(listed), as: UTF8.self).contains("secret"))
        XCTAssertEqual(released.password, "secret")
        XCTAssertEqual(released.port, 3306)
    }
    @MainActor func testInstalledChromeSignatureIsAccepted() throws {
        guard let chrome = NSRunningApplication.runningApplications(withBundleIdentifier: "com.google.Chrome").first else {
            throw XCTSkip("Chrome is not running")
        }
        XCTAssertTrue(ChromeNativeHost.trustedParent(try XCTUnwrap(ChromeNativeHost.processAudit(chrome.processIdentifier)), client: .chrome))
    }
}
