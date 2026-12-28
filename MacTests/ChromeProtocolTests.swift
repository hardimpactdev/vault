import XCTest
import AppKit
import BitwardenSdk
@testable import Vault

final class ChromeProtocolTests: XCTestCase {
    let itemID = "00000000-0000-0000-0000-000000000001"
    func request(url: String = "https://id.example.com/login", mode: String = "login", recent: String? = nil, choose: Bool = false) -> ChromeFillRequest {
        ChromeFillRequest(version: 1, id: UUID().uuidString, url: url, mode: mode, recentItemID: recent, choose: choose)
    }
    func item(host: String = "id.example.com", reprompt: Bool = false, id: String? = nil, name: String = "Public fixture") -> VaultItem {
        VaultItem(id: id ?? itemID, name: name, username: "public", password: "public",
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
    func filter(_ list: ChromeFillRequest, _ query: String?, id: String? = nil, url: String? = nil) -> ChromeFillRequest {
        ChromeFillRequest(version: 1, id: id ?? list.id, url: url ?? list.url, mode: "filter", recentItemID: nil, choose: true, query: query)
    }
    func testQueryIsBoundedAndOnlyForLoginLists() {
        func valid(_ mode: String, _ query: String?) -> Bool {
            var value = request(mode: mode, recent: mode.hasPrefix("automatic-") ? itemID : nil)
            if mode == "select" { value.selectedItemID = itemID }
            XCTAssertTrue(value.isValid, mode)
            value.query = query
            return value.isValid
        }
        for mode in ["list-login", "filter"] {
            for query in [nil, "", "  ", "public", String(repeating: "a", count: 256), String(repeating: "é", count: 128)] {
                XCTAssertTrue(valid(mode, query), mode)
            }
            XCTAssertFalse(valid(mode, String(repeating: "a", count: 257)))
            XCTAssertFalse(valid(mode, String(repeating: "é", count: 129)), "The limit counts UTF-8 bytes")
        }
        for mode in ["login", "code", "card", "list-code", "list-card", "select", "automatic-login", "automatic-code", "ping", "status"] {
            XCTAssertFalse(valid(mode, "public"), mode)
            XCTAssertFalse(valid(mode, ""), mode)
        }
    }
    @MainActor func testFilterBindsTheOpenLoginListAndIsNeverAFirstFrame() throws {
        let list = request(mode: "list-login")
        XCTAssertTrue(list.acceptsFilter(filter(list, "public")))
        XCTAssertTrue(list.acceptsFilter(filter(list, nil)))
        XCTAssertFalse(list.acceptsFilter(filter(list, "public", id: UUID().uuidString)))
        XCTAssertFalse(list.acceptsFilter(filter(list, "public", url: "https://other.example.com")))
        XCTAssertFalse(list.acceptsFilter(list))
        for mode in ["list-code", "list-card", "login"] {
            let other = request(mode: mode)
            XCTAssertFalse(other.acceptsFilter(filter(other, "public")), mode)
        }
        let frame = try JSONEncoder().encode(filter(list, "public"))
        XCTAssertFalse(ChromeNativeHost.accepts(frame, from: .chrome))
        XCTAssertTrue(ChromeNativeHost.accepts(frame, from: .chrome, first: false))
        XCTAssertFalse(ChromeNativeHost.accepts(frame, from: .conn, first: false))
        // The extension that predates the query sends no such key.
        let old = Data("{\"version\":1,\"id\":\"\(UUID().uuidString)\",\"url\":\"https://id.example.com\",\"mode\":\"list-login\",\"recentItemID\":null,\"choose\":true}".utf8)
        XCTAssertTrue(ChromeNativeHost.accepts(old, from: .chrome))
        XCTAssertNil(try JSONDecoder().decode(ChromeFillRequest.self, from: old).query)
    }

    /// 60 logins for the exact host. Number 55 alone has the searched name and email.
    func manyLogins() -> [VaultItem] {
        (1...60).map { index in
            VaultItem(id: loginID(index), name: index == 55 ? "Public Needle" : String(format: "Public account %03d", index),
                username: index == 55 ? "Person55@Example.com" : "public\(index)", password: "public-password-\(index)", notes: nil,
                uris: [LoginUriView(uri: "https://id.example.com", match: nil, uriChecksum: nil)],
                requiresMasterPassword: false, isLogin: true)
        }
    }
    func loginID(_ index: Int) -> String { String(format: "00000000-0000-0000-0000-%012d", index) }
    /// One Chrome connection to a real controller, with an unlocked public vault.
    @MainActor final class ChromeSession {
        let input = Pipe(), output = Pipe(), vault: VaultSession, controller: ChromeFillController
        var finished = false
        init(vault: VaultSession, items: [VaultItem]) {
            self.vault = vault
            vault.items = items; vault.isUnlocked = true
            var ended: () -> Void = {}
            controller = ChromeFillController(connection: .chromeFixture, input: input.fileHandleForReading,
                output: output.fileHandleForWriting, vault: vault, noteActivity: {}) { ended() }
            ended = { [weak self] in self?.finished = true }
            controller.start()
        }
        func send(_ request: ChromeFillRequest) async throws -> ChromeFillResponse {
            try input.fileHandleForWriting.write(contentsOf: ChromeFraming.frame(JSONEncoder().encode(request)))
            return try await read()
        }
        func read() async throws -> ChromeFillResponse {
            let reader = output.fileHandleForReading
            return try await Task.detached { try VaultLocalSocket.read(ChromeFillResponse.self, from: reader) }.value
        }
        func close() { controller.finish(); try? input.fileHandleForWriting.close() }
    }
    @MainActor func session(_ items: [VaultItem]) -> ChromeSession {
        let vault = isolatedVaultSession()
        vault.cache = nil
        return ChromeSession(vault: vault, items: items)
    }
    func selection(_ list: ChromeFillRequest, _ id: String) -> ChromeFillRequest {
        ChromeFillRequest(version: 1, id: list.id, url: list.url, mode: "select", recentItemID: nil, choose: true, selectedItemID: id)
    }

    @MainActor func testListLoginSearchesEveryExactHostLogin() async throws {
        let related = item(host: "app.example.com", id: loginID(99), name: "Related needle")
        for query in ["NEEDLE", "person55@example", " needle\n"] {
            let chrome = session(manyLogins() + [related]); defer { chrome.close() }
            var list = request(mode: "list-login"); list.query = query
            let reply = try await chrome.send(list)
            XCTAssertEqual(reply.status, "suggestions")
            XCTAssertEqual(reply.suggestions?.map(\.id), [loginID(55)], query)
            XCTAssertEqual(reply.totalCount, 1)
        }
        let chrome = session(manyLogins() + [related]); defer { chrome.close() }
        let all = try await chrome.send(request(mode: "list-login"))
        XCTAssertEqual(all.suggestions?.count, 60, "No query lists every exact-host login")
        XCTAssertEqual(all.totalCount, 60)
        XCTAssertEqual(all.suggestions?.contains { $0.id == related.id }, false)
    }
    @MainActor func testFilterNarrowsClearsAndRecoversOnOneConnection() async throws {
        let related = item(host: "app.example.com", id: loginID(99), name: "Related needle")
        let chrome = session(manyLogins() + [related]); defer { chrome.close() }
        let list = request(mode: "list-login")
        let first = try await chrome.send(list)
        for (query, ids) in [("needle", [loginID(55)]), ("PERSON55@", [loginID(55)]), ("related", []), ("account 01", (10...19).map(loginID))] {
            let reply = try await chrome.send(filter(list, query))
            XCTAssertEqual(reply.id, list.id); XCTAssertEqual(reply.status, "suggestions")
            XCTAssertEqual(reply.suggestions?.map(\.id), ids, query)
            XCTAssertEqual(reply.totalCount, ids.count, query)
        }
        for cleared in ["", " \t ", nil] {
            let none = try await chrome.send(filter(list, "no such login"))
            XCTAssertEqual(none.suggestions?.count, 0); XCTAssertEqual(none.totalCount, 0)
            let all = try await chrome.send(filter(list, cleared))
            XCTAssertEqual(all.suggestions?.map(\.id), first.suggestions?.map(\.id))
            XCTAssertEqual(all.totalCount, 60)
        }
        _ = try await chrome.send(filter(list, "no such login"))
        _ = try await chrome.send(filter(list, "needle"))
        XCTAssertFalse(chrome.finished)
        let filled = try await chrome.send(selection(list, loginID(55)))
        XCTAssertEqual(filled.status, "ok"); XCTAssertEqual(filled.itemID, loginID(55))
        XCTAssertEqual(filled.credential?.password, "public-password-55")
    }
    @MainActor func testSelectionOutsideTheCurrentFilterIsRefused() async throws {
        for (query, picked) in [("needle", 1), ("no such login", 55), ("no such login", 1)] {
            let chrome = session(manyLogins()); defer { chrome.close() }
            let list = request(mode: "list-login")
            let all = try await chrome.send(list)
            XCTAssertEqual(all.suggestions?.contains { $0.id == loginID(picked) }, true)
            _ = try await chrome.send(filter(list, query))
            let refused = try await chrome.send(selection(list, loginID(picked)))
            XCTAssertEqual(refused.status, "cancelled"); XCTAssertNil(refused.credential)
            XCTAssertTrue(chrome.finished)
        }
    }
    /// Three exact-host accounts, one of them saved twice, and a related login with the same name.
    func stepLogins() -> [VaultItem] {
        [(1, "Ann@Example.com", "id.example.com"), (2, " ann@example.COM ", "id.example.com"), (3, "ben@example.com", "id.example.com"),
         (4, "ann@example.com.au", "id.example.com"), (9, "ann@example.com", "app.example.com")].map { index, username, host in
            VaultItem(id: loginID(index), name: "Public \(index)", username: username, password: "public-password-\(index)", notes: nil,
                uris: [LoginUriView(uri: "https://" + host, match: nil, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
        }
    }
    func passwordList(hint: String? = nil, recent: String? = nil, showAll: Bool? = nil) -> ChromeFillRequest {
        var list = request(mode: "list-login", recent: recent)
        list.field = "password"; list.usernameHint = hint; list.showAll = showAll
        return list
    }
    @MainActor func testPasswordListNarrowsToTheStep1UsernameAndShowsAllInSession() async throws {
        for list in [passwordList(hint: "  ANN@example.com\n"), passwordList(recent: loginID(1)), passwordList(hint: "ben@example.com", recent: loginID(2))] {
            let chrome = session(stepLogins()); defer { chrome.close() }
            let narrowed = try await chrome.send(list)
            XCTAssertEqual(Set(narrowed.suggestions?.map(\.id) ?? []), [loginID(1), loginID(2)], "Exact username only, never a related login")
            XCTAssertEqual(narrowed.narrowed, true); XCTAssertEqual(narrowed.totalCount, 4)
            var all = filter(list, nil); all.field = "password"; all.showAll = true
            let shown = try await chrome.send(all)
            XCTAssertEqual(shown.id, list.id); XCTAssertEqual(shown.narrowed, false); XCTAssertEqual(shown.totalCount, 4)
            XCTAssertEqual(Set(shown.suggestions?.map(\.id) ?? []), Set((1...4).map(loginID)), "Never a related login")
            let filled = try await chrome.send(selection(list, loginID(3)))
            XCTAssertEqual(filled.credential?.password, "public-password-3")
        }
    }
    @MainActor func testStep1UsernameWithoutALoginOffersNothingUntilShowAll() async throws {
        let chrome = session(stepLogins()); defer { chrome.close() }
        let list = passwordList(hint: "ann@example")
        let none = try await chrome.send(list)
        XCTAssertEqual(none.status, "suggestions"); XCTAssertEqual(none.suggestions?.count, 0)
        XCTAssertEqual(none.narrowed, true); XCTAssertEqual(none.totalCount, 4)
        var all = filter(list, nil); all.field = "password"; all.showAll = true
        let shown = try await chrome.send(all)
        XCTAssertEqual(shown.suggestions?.count, 4)
        let other = session(stepLogins()); defer { other.close() }
        _ = try await other.send(list)
        let refused = try await other.send(selection(list, loginID(1)))
        XCTAssertEqual(refused.status, "cancelled"); XCTAssertNil(refused.credential)
    }
    @MainActor func testListsThatLeaveNothingOutAreNotNarrowed() async throws {
        let items = stepLogins()
        // No other exact-host login, no exact-host login at all, no step 1, an unmatched pick, a blank hint, all shown.
        for (list, items, count) in [(passwordList(hint: "ann@example.com"), [items[0], items[1], items[4]], 2), (passwordList(hint: "ann@example.com"), [items[4]], 0),
                                     (passwordList(), items, 4), (passwordList(recent: loginID(9)), items, 4), (passwordList(hint: "  "), items, 4),
                                     (passwordList(hint: "ann@example.com", showAll: true), items, 4), (passwordList(recent: loginID(1), showAll: true), items, 4)] {
            let chrome = session(items); defer { chrome.close() }
            let reply = try await chrome.send(list)
            XCTAssertEqual(reply.narrowed, false); XCTAssertEqual(reply.suggestions?.count, count); XCTAssertEqual(reply.totalCount, count)
        }
        // A username picker is never narrowed: the recent login only ranks first.
        var username = request(mode: "list-login", recent: loginID(3)); username.field = "username"
        let chrome = session(items); defer { chrome.close() }
        let reply = try await chrome.send(username)
        XCTAssertNil(reply.narrowed); XCTAssertEqual(reply.suggestions?.count, 4); XCTAssertEqual(reply.suggestions?.first?.id, loginID(3))
    }
    @MainActor func testStep1FieldsAreBoundedAndOnlyForPasswordLists() async throws {
        XCTAssertTrue(passwordList(hint: String(repeating: "é", count: 128), showAll: true).isValid)
        XCTAssertFalse(passwordList(hint: String(repeating: "é", count: 129)).isValid)
        for field in ["code", "", "Password"] { var bad = request(mode: "list-login"); bad.field = field; XCTAssertFalse(bad.isValid, field) }
        for field in ["username", nil] {
            var bad = request(mode: "list-login"); bad.field = field; bad.usernameHint = "ann"; XCTAssertFalse(bad.isValid)
            bad.usernameHint = nil; bad.showAll = true; XCTAssertFalse(bad.isValid)
        }
        var searching = passwordList(); searching.query = "ann"; XCTAssertFalse(searching.isValid)
        for mode in ["login", "list-code", "list-card", "status", "ping"] {
            var other = request(mode: mode); XCTAssertTrue(other.isValid, mode)
            other.field = "password"; XCTAssertFalse(other.isValid, mode)
        }
        // Show all belongs to the password list it was opened from.
        var username = request(mode: "list-login"); username.field = "username"
        for list in [request(mode: "list-login"), username] {
            var all = filter(list, nil); all.field = "password"; all.showAll = true
            XCTAssertTrue(all.isValid); XCTAssertFalse(list.acceptsFilter(all))
        }
        XCTAssertFalse(passwordList().acceptsFilter(filter(passwordList(), "ann")))
        let chrome = session(stepLogins()); defer { chrome.close() }
        let refused = try await chrome.send(passwordList(hint: String(repeating: "a", count: 257)))
        XCTAssertNotEqual(refused.status, "suggestions"); XCTAssertNil(refused.suggestions)
    }
    @MainActor func testMisplacedFiltersEndTheRequest() async throws {
        let first = session(manyLogins()); defer { first.close() }
        let opening = try await first.send(filter(request(mode: "list-login"), "needle"))
        XCTAssertEqual(opening.status, "cancelled"); XCTAssertNil(opening.suggestions)
        XCTAssertTrue(first.finished)
        let list = request(mode: "list-login"), code = request(mode: "list-code")
        for (open, bad) in [(list, filter(list, "needle", id: UUID().uuidString)), (list, filter(list, "needle", url: "https://app.example.com")),
                            (list, filter(list, String(repeating: "a", count: 257))), (code, filter(code, "needle"))] {
            let chrome = session(manyLogins()); defer { chrome.close() }
            let offered = try await chrome.send(open)
            XCTAssertEqual(offered.status, "suggestions")
            XCTAssertEqual(offered.totalCount, open.mode == "list-login" ? 60 : nil)
            let reply = try await chrome.send(bad)
            XCTAssertEqual(reply.status, "cancelled"); XCTAssertNil(reply.suggestions)
            XCTAssertTrue(chrome.finished)
        }
    }
    @MainActor func testLargeListsStayInsideOneFrameAndRemainSearchable() async throws {
        // Quotes and control characters grow when they are encoded.
        let label = String(repeating: "\"\u{01}", count: 100)
        let items = (1...2_000).map { index in
            VaultItem(id: loginID(index), name: String(format: "%04d ", index) + label, username: index == 2_000 ? "last@example.com" : label, password: "public", notes: nil,
                uris: [LoginUriView(uri: "https://id.example.com", match: nil, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
        }
        let chrome = session(items); defer { chrome.close() }
        let list = request(mode: "list-login")
        let all = try await chrome.send(list)
        XCTAssertEqual(all.totalCount, 2_000)
        let rows = try XCTUnwrap(all.suggestions)
        XCTAssertGreaterThan(rows.count, 40); XCTAssertLessThan(rows.count, 2_000)
        XCTAssertLessThan(try JSONEncoder().encode(all).count, ChromeFraming.limit - 2_048)
        XCTAssertFalse(rows.contains { $0.id == loginID(2_000) })
        let found = try await chrome.send(filter(list, "LAST@"))
        XCTAssertEqual(found.suggestions?.map(\.id), [loginID(2_000)]); XCTAssertEqual(found.totalCount, 1)
        // A login that did not fit was never offered, so it cannot be selected.
        _ = try await chrome.send(filter(list, ""))
        let refused = try await chrome.send(selection(list, loginID(2_000)))
        XCTAssertEqual(refused.status, "cancelled"); XCTAssertNil(refused.credential)
    }
    @MainActor func testFilterCancelsIconsOfTheEarlierRows() async throws {
        let vault = isolatedVaultSession()
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: Data(), syncedAt: .now)
        let chrome = ChromeSession(vault: vault, items: manyLogins()); defer { chrome.close() }
        let bitmap = try XCTUnwrap(NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 16, pixelsHigh: 16, bitsPerSample: 8, samplesPerPixel: 4,
            hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0))
        let png = try XCTUnwrap(bitmap.representation(using: .png, properties: [:]))
        var loads: [CheckedContinuation<Data?, Never>] = []
        let started = [expectation(description: "list icons"), expectation(description: "filter icons")]
        chrome.controller.loginIconData = { _, _ in
            await withCheckedContinuation { loads.append($0); started[loads.count - 1].fulfill() }
        }
        let list = request(mode: "list-login")
        _ = try await chrome.send(list)
        await fulfillment(of: [started[0]], timeout: 5)
        let narrowed = try await chrome.send(filter(list, "needle"))
        XCTAssertEqual(narrowed.suggestions?.count, 1)
        await fulfillment(of: [started[1]], timeout: 5)
        loads[0].resume(returning: png)
        // The cancelled load gets every chance to write before the current one does.
        for _ in 0..<20 { await Task.yield() }
        loads[1].resume(returning: png)
        let icon = try await chrome.read()
        XCTAssertEqual(icon.status, "icon"); XCTAssertEqual(icon.iconItemID, loginID(55))
        XCTAssertNotNil(icon.iconData)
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
