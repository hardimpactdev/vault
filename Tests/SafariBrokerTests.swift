import XCTest
import BitwardenSdk
@testable import Vault

final class SafariBrokerTests: XCTestCase {
    @MainActor private func fixture(directory: URL = FileManager.default.temporaryDirectory
        .appendingPathComponent("safari-fixture-" + UUID().uuidString)) async throws -> VaultSession {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        let raw = try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": []])
        let cache = EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: raw, syncedAt: .now)
        let session = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {},
            recovery: VaultWriteRecovery(directory: directory), loadCache: { cache }, refreshToken: { nil }, localPreferences: nil)
        await session.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(session.isUnlocked, session.error ?? "Fixture unlock failed")
        guard session.isUnlocked else { throw VaultError.message(session.error ?? "Fixture unlock failed") }
        session.items = (1...2).map { index in
            VaultItem(id: String(format: "00000000-0000-0000-0000-%012d", index), name: "Public account \(index)",
                username: "public\(index)", password: "public-password-\(index)", notes: nil,
                uris: [LoginUriView(uri: "https://id.laravel.com", match: .host, uriChecksum: nil)],
                requiresMasterPassword: false, totp: "JBSWY3DPEHPK3PXP", isLogin: true, cipherRevision: "2026-10-12T00:00:00Z")
        }
        return session
    }
    private func request(_ action: String = "list") -> SafariFillRequest {
        SafariFillRequest(id: UUID().uuidString, action: action, url: "https://id.laravel.com/login", tab: 7, document: UUID().uuidString)
    }
    @MainActor private func select(_ broker: SafariCredentialBroker, _ source: SafariFillRequest, now: Date = .now) async throws -> SafariFillResponse {
        var r = source; r.action = "list"
        let list = await broker.handle(r, now: now)
        XCTAssertEqual(list.status, "suggestions")
        XCTAssertNil(list.credential)
        r.action = "select"; r.token = list.token; r.itemID = list.suggestions?.last?.id
        return await broker.handle(r, now: now)
    }
    @MainActor func testSelectedAccountContinuesUsernamePasswordAndSDKOTP() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let broker = SafariCredentialBroker(vault: vault)
        var r = request()
        let selected = try await select(broker, r)
        XCTAssertEqual(selected.credential?.username, "public2")
        r.action = "commit"; r.token = selected.token; r.stage = "username"
        let committed = await broker.handle(r); XCTAssertEqual(committed.status, "committed")
        r = request("continue"); r.mode = "code"
        let beforePassword = await broker.handle(r)
        XCTAssertEqual(beforePassword.status, "none")
        r = request("continue"); r.url = "https://id.laravel.com/password"
        let password = await broker.handle(r)
        XCTAssertEqual(password.itemID, selected.itemID)
        XCTAssertEqual(password.credential?.password, "public-password-2")
        let retried = await broker.handle(r)
        XCTAssertEqual(retried.itemID, password.itemID)
        XCTAssertEqual(retried.credential?.password, password.credential?.password)
        r.action = "commit"; r.token = retried.token; r.stage = "password"
        let committedPassword = await broker.handle(r); XCTAssertEqual(committedPassword.status, "committed")
        r = request("continue"); r.mode = "code"; r.url = "https://id.laravel.com/mfa"
        let now = Date()
        let code = await broker.handle(r, now: now)
        XCTAssertEqual(code.itemID, selected.itemID)
        XCTAssertEqual(code.credential?.code, try vault.verificationCode(itemID: selected.itemID!, at: now)?.code)
        XCTAssertNil(code.credential?.password); XCTAssertNil(code.credential?.username)
        r.action = "commit"; r.token = code.token; r.stage = "code"
        let committedCode = await broker.handle(r); XCTAssertEqual(committedCode.status, "committed")
        r.action = "continue"; r.token = nil
        let consumed = await broker.handle(r); XCTAssertEqual(consumed.status, "none")
    }
    @MainActor func testUnrelatedChangePreservesSafariOfferAndContinuation() async throws {
        let vault = try await fixture()
        defer { vault.lock() }
        let broker = SafariCredentialBroker(vault: vault)
        var r = request()
        let list = await broker.handle(r)
        r.action = "select"; r.itemID = vault.items[1].id; r.token = list.token
        vault.items[0].totp = "CHANGED"
        let selected = await broker.handle(r)
        XCTAssertEqual(selected.credential?.password, "public-password-2")
        vault.items[1].favorite.toggle()
        r.action = "commit"; r.token = selected.token; r.itemID = nil; r.stage = "password"
        let committed = await broker.handle(r)
        XCTAssertEqual(committed.status, "committed")
        var continuation = request("continue"); continuation.mode = "code"
        let code = await broker.handle(continuation)
        XCTAssertNotNil(code.credential?.code)
    }

    @MainActor func testDesktopSnapshotChangeRetiresOffersAndContinuationsForReusedIDs() async throws {
        let vault = try await fixture()
        defer { vault.lock() }
        let broker = SafariCredentialBroker(vault: vault)
        var r = request()
        let selected = try await select(broker, r)
        r.action = "commit"; r.token = selected.token; r.stage = "password"
        let committed = await broker.handle(r)
        XCTAssertEqual(committed.status, "committed")
        r = request()
        let list = await broker.handle(r)
        r.action = "select"; r.itemID = selected.itemID; r.token = list.token
        // A shared desktop session refreshes in place, keeping the IDs.
        vault.items[1].totp = "GEZDGNBVGY3TQOJQ"
        let rejected = await broker.handle(r)
        XCTAssertNil(rejected.credential)
        var continuation = request("continue"); continuation.mode = "code"
        let code = await broker.handle(continuation)
        XCTAssertNil(code.credential)
    }

    @MainActor func testRevocationBlocksAnOutstandingOfferInAnotherProcess() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let vault = try await fixture(directory: directory)
        let broker = SafariCredentialBroker(vault: vault)
        var r = request()
        let list = await broker.handle(r)
        XCTAssertEqual(list.status, "suggestions")
        try VaultRevocations(directory: directory).revoke(XCTUnwrap(vault.cache))
        r.action = "select"; r.token = list.token; r.itemID = list.suggestions?.first?.id
        let result = await broker.handle(r)
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertNil(result.credential)
        XCTAssertEqual(result.status, "locked")
    }

    @MainActor func testSafariRejectsCardsEvenWithAnUnlockedDesktopAndValidLoginToken() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        var card = VaultItem(id: "00000000-0000-0000-0000-000000000009", name: "Public card", username: nil, password: nil,
                             notes: nil, uris: [], requiresMasterPassword: false)
        card.type = .card
        card.card = CardView(cardholderName: "Public Fixture", expMonth: "09", expYear: "2028", code: "123", brand: "Visa", number: "4111 1111 1111 1111")
        vault.items.append(card)
        let broker = SafariCredentialBroker(vault: vault)
        let logins = await broker.handle(request())
        XCTAssertFalse(logins.suggestions?.contains { $0.id == card.id } ?? true)
        for action in ["list", "select", "continue", "commit"] {
            var r = request(action)
            r.mode = "card"; r.allowUnlock = action == "list"
            r.token = logins.token; r.itemID = card.id
            XCTAssertFalse(r.isValid)
            let denied = await broker.handle(r)
            XCTAssertEqual(denied.status, "error")
            XCTAssertNil(denied.suggestions); XCTAssertNil(denied.credential); XCTAssertNil(denied.token)
        }
        var disguised = request("select")
        disguised.token = logins.token; disguised.itemID = card.id
        let denied = await broker.handle(disguised)
        XCTAssertNil(denied.credential)
        disguised.stage = "card"
        XCTAssertFalse(disguised.isValid)
    }

    @MainActor func testBrowserScopeOmitsCardsFromTheEncryptedCache() async throws {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY), method: .masterPasswordUnlock(
                password: TEST_PASSWORD, masterPasswordUnlock: MasterPasswordUnlockData(kdf: kdf,
                    masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        func object(_ payload: Data, id: Int, changes: [String: Any] = [:]) throws -> [String: Any] {
            var value = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
            value["id"] = String(format: "00000000-0000-0000-0000-%012d", id)
            value["revisionDate"] = Date().ISO8601Format()
            for (key, change) in changes { value[key] = change }
            return value
        }
        var card = RecordDraft(kind: .card); card.name = "Public card"
        card.values = ["cardholderName": "Public Fixture", "number": "4111 1111 1111 1111", "brand": "Visa",
                       "expMonth": "9", "expYear": "2028", "code": "123"]
        let cardPayload = try await RecordDraft.payload(raw: nil, draft: card, client: client)
        var note = RecordDraft(kind: .secureNote); note.name = "Public note"; note.notes = "Public fixture"
        var login = LoginDraft(); login.name = "Public login"; login.username = "public"; login.password = "public-password"
        login.websites = "https://id.laravel.com"
        let ciphers: [[String: Any]] = [
            try object(cardPayload, id: 11),
            try object(cardPayload, id: 12, changes: ["reprompt": 1]),
            try object(cardPayload, id: 13, changes: ["deletedDate": Date().ISO8601Format()]),
            try object(cardPayload, id: 14, changes: ["archivedDate": Date().ISO8601Format()]),
            try object(try await RecordDraft.payload(raw: nil, draft: note, client: client), id: 15),
            try object(try await LoginDraft.payload(raw: nil, draft: login, client: client), id: 16)]
        let sync = try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": ciphers])
        XCTAssertFalse(String(decoding: sync, as: UTF8.self).contains("4111"))
        func session(_ scope: VaultReadScope) async throws -> VaultSession {
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent("safari-scope-" + UUID().uuidString)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
            let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, readScope: scope,
                recovery: VaultWriteRecovery(directory: directory), loadCache: { nil }, persistCache: { _ in }, refreshToken: { nil }, localPreferences: nil)
            vault.cache = EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
                kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
                encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: sync, syncedAt: .now)
            await vault.unlock(password: TEST_PASSWORD)
            XCTAssertTrue(vault.isUnlocked, vault.error ?? "Fixture unlock failed")
            return vault
        }
        if case .browser = SafariCredentialBroker.sessionScope {} else { XCTFail("The broker's own session must use the browser scope") }
        let browser = try await session(SafariCredentialBroker.sessionScope); defer { browser.lock() }
        XCTAssertEqual(browser.items.map(\.id), ["00000000-0000-0000-0000-000000000016"])
        let broker = SafariCredentialBroker(vault: browser)
        let logins = await broker.handle(request())
        XCTAssertEqual(logins.suggestions?.map(\.id), ["00000000-0000-0000-0000-000000000016"])
        let autoFill = try await session(.autoFill(recordID: nil)); defer { autoFill.lock() }
        XCTAssertEqual(autoFill.items.map(\.id), ["00000000-0000-0000-0000-000000000016"])
    }
    /// V3 / note 12: a login saved with the default (base-domain) match for another host
    /// of the same site is never listed inline, and cannot be selected by guessing its id.
    @MainActor func testInlineListOffersExactHostOnlyForDefaultMatches() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let related = VaultItem(id: "00000000-0000-0000-0000-000000000009", name: "Public parent site",
            username: "related", password: "public-related-password", notes: nil,
            uris: [LoginUriView(uri: "https://laravel.com", match: nil, uriChecksum: nil)],
            requiresMasterPassword: false, isLogin: true)
        let exact = VaultItem(id: "00000000-0000-0000-0000-000000000010", name: "Public same host",
            username: "exact", password: "public-exact-password", notes: nil,
            uris: [LoginUriView(uri: "https://id.laravel.com/start", match: .domain, uriChecksum: nil)],
            requiresMasterPassword: false, isLogin: true)
        vault.items = [related, exact]
        XCTAssertTrue(DomainMatcher.matches(related, services: ["https://id.laravel.com/login"]), "fixture is a base-domain match")
        let broker = SafariCredentialBroker(vault: vault)
        var r = request()
        let list = await broker.handle(r)
        XCTAssertEqual(list.status, "suggestions")
        XCTAssertEqual(list.suggestions?.map(\.id), [exact.id])
        XCTAssertEqual(list.suggestions?.contains { $0.related } , false)
        r.action = "select"; r.token = list.token; r.itemID = related.id
        let guessed = await broker.handle(r)
        XCTAssertEqual(guessed.status, "error"); XCTAssertNil(guessed.credential)
    }
    /// 60 logins for the exact host. Number 55 alone has the searched name and email.
    private func manyLogins() -> [VaultItem] {
        (1...60).map { index in
            VaultItem(id: loginID(index), name: index == 55 ? "Public Needle" : String(format: "Public account %03d", index),
                username: index == 55 ? "Person55@Example.com" : "public\(index)", password: "public-password-\(index)", notes: nil,
                uris: [LoginUriView(uri: "https://id.laravel.com", match: nil, uriChecksum: nil)],
                requiresMasterPassword: false, totp: "JBSWY3DPEHPK3PXP", isLogin: true)
        }
    }
    private func loginID(_ index: Int) -> String { String(format: "00000000-0000-0000-0000-%012d", index) }

    @MainActor func testListSearchesEveryExactHostLoginAndNeverRelatedOnes() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let related = VaultItem(id: loginID(99), name: "Related needle", username: "related", password: "public", notes: nil,
            uris: [LoginUriView(uri: "https://laravel.com", match: nil, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
        vault.items = manyLogins() + [related]
        let broker = SafariCredentialBroker(vault: vault)
        var r = request()
        let all = await broker.handle(r)
        XCTAssertEqual(all.suggestions?.count, 60, "No query lists every exact-host login"); XCTAssertEqual(all.totalCount, 60)
        for (query, ids) in [("NEEDLE", [loginID(55)]), (" person55@example\n", [loginID(55)]), ("related", []), ("account 01", (10...19).map(loginID))] {
            r.query = query
            let reply = await broker.handle(r)
            XCTAssertEqual(reply.status, "suggestions")
            XCTAssertEqual(reply.suggestions?.map(\.id), ids, query); XCTAssertEqual(reply.totalCount, ids.count, query)
        }
        for cleared in ["", " \t ", nil] {
            r.query = cleared
            let reply = await broker.handle(r)
            XCTAssertEqual(reply.suggestions?.map(\.id), all.suggestions?.map(\.id)); XCTAssertEqual(reply.totalCount, 60)
        }
        // Other lists keep their earlier shape.
        r.query = nil; r.mode = "code"
        let codes = await broker.handle(r)
        XCTAssertEqual(codes.suggestions?.count, 40); XCTAssertNil(codes.totalCount)
    }
    @MainActor func testFilteredOfferReleasesOnlyItsOwnRows() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        vault.items = manyLogins()
        let broker = SafariCredentialBroker(vault: vault)
        func select(_ query: String?, _ index: Int) async -> SafariFillResponse {
            var r = request(); r.query = query
            let list = await broker.handle(r)
            XCTAssertEqual(list.status, "suggestions"); XCTAssertNotNil(list.token)
            r.action = "select"; r.query = nil; r.token = list.token; r.itemID = loginID(index)
            return await broker.handle(r)
        }
        for (query, index) in [("needle", 1), ("no such login", 1), ("no such login", 55)] {
            let refused = await select(query, index)
            XCTAssertEqual(refused.status, "error"); XCTAssertNil(refused.credential)
        }
        for (query, index) in [("needle", 55), (nil, 55), ("", 1)] {
            let filled = await select(query, index)
            XCTAssertEqual(filled.status, "ok"); XCTAssertEqual(filled.credential?.password, "public-password-\(index)")
        }
    }
    @MainActor func testQueryIsBoundedAndOnlyForLoginLists() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let broker = SafariCredentialBroker(vault: vault)
        var r = request()
        for query in [String(repeating: "a", count: 256), String(repeating: "é", count: 128)] { r.query = query; XCTAssertTrue(r.isValid) }
        for query in [String(repeating: "a", count: 257), String(repeating: "é", count: 129)] {
            r.query = query
            let reply = await broker.handle(r)
            XCTAssertEqual(reply.status, "error"); XCTAssertNil(reply.suggestions); XCTAssertNil(reply.token)
        }
        for action in ["ping", "status", "select", "continue", "commit", "cancel", "icon", "generate", "review-save", "save", "discard-save"] {
            var other = request(action)
            XCTAssertTrue(other.isValid, action)
            other.query = "public"
            let reply = await broker.handle(other)
            XCTAssertFalse(other.isValid, action); XCTAssertEqual(reply.status, "error", action)
        }
        for mode in ["code", "new-password", "save"] {
            var other = request(); other.mode = mode
            XCTAssertTrue(other.isValid, mode)
            other.query = "public"
            let reply = await broker.handle(other)
            XCTAssertFalse(other.isValid, mode); XCTAssertEqual(reply.status, "error", mode); XCTAssertNil(reply.suggestions)
        }
    }
    @MainActor func testLargeListsStayInsideOneReplyAndRemainSearchable() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        // Quotes and control characters grow when they are encoded. The first name is one
        // character with more combining marks than a whole reply holds.
        let label = String(repeating: "\"\u{01}", count: 100)
        let marks = "0000 a" + String(repeating: "\u{0301}", count: 40_000)
        vault.items = (1...2_000).map { index in
            VaultItem(id: loginID(index), name: index == 1 ? marks : String(format: "%04d ", index) + label, username: index == 2_000 ? "last@example.com" : label,
                password: "public", notes: nil, uris: [LoginUriView(uri: "https://id.laravel.com", match: nil, uriChecksum: nil)],
                requiresMasterPassword: false, isLogin: true)
        }
        let broker = SafariCredentialBroker(vault: vault)
        var r = request()
        let all = await broker.handle(r)
        let rows = try XCTUnwrap(all.suggestions)
        XCTAssertEqual(all.totalCount, 2_000)
        XCTAssertGreaterThan(rows.count, 40); XCTAssertLessThan(rows.count, 2_000)
        XCTAssertLessThan(try JSONEncoder().encode(all).count, ChromeFraming.limit - 2_048)
        XCTAssertFalse(rows.contains { $0.id == loginID(2_000) })
        r.action = "select"; r.token = all.token; r.itemID = loginID(2_000)
        let refused = await broker.handle(r)
        XCTAssertEqual(refused.status, "error"); XCTAssertNil(refused.credential)
        r = request(); r.query = "LAST@"
        let found = await broker.handle(r)
        XCTAssertEqual(found.suggestions?.map(\.id), [loginID(2_000)]); XCTAssertEqual(found.totalCount, 1)
    }
    /// Four exact-host logins, two of them for one account, and a related login with its name.
    private func stepLogins() -> [VaultItem] {
        [(1, "Ann@Example.com", "id.laravel.com"), (2, " ann@example.COM ", "id.laravel.com"), (3, "ben@example.com", "id.laravel.com"),
         (4, "ann@example.com.au", "id.laravel.com"), (9, "ann@example.com", "laravel.com")].map { index, username, host in
            VaultItem(id: loginID(index), name: "Public \(index)", username: username, password: "public-password-\(index)", notes: nil,
                uris: [LoginUriView(uri: "https://" + host, match: nil, uriChecksum: nil)], requiresMasterPassword: false,
                totp: "JBSWY3DPEHPK3PXP", isLogin: true)
        }
    }
    @MainActor private func remember(_ broker: SafariCredentialBroker, _ username: String?, now: Date = .now) async -> String {
        var r = request("remember-username"); r.username = username
        return await broker.handle(r, now: now).status
    }
    private func passwordList(showAll: Bool? = nil) -> SafariFillRequest {
        var r = request(); r.field = "password"; r.showAll = showAll
        return r
    }
    @MainActor func testTypedStep1UsernameNarrowsThePasswordListUntilShowAll() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        vault.items = stepLogins()
        let broker = SafariCredentialBroker(vault: vault)
        let before = await broker.handle(passwordList())
        XCTAssertEqual(before.narrowed, false); XCTAssertEqual(before.suggestions?.count, 4)
        let remembered = await remember(broker, "  ANN@example.com\n"); XCTAssertEqual(remembered, "remembered")
        let narrowed = await broker.handle(passwordList())
        XCTAssertEqual(Set(narrowed.suggestions?.map(\.id) ?? []), [loginID(1), loginID(2)], "Exact username only, never a related login")
        XCTAssertEqual(narrowed.narrowed, true); XCTAssertEqual(narrowed.totalCount, 4)
        let all = await broker.handle(passwordList(showAll: true))
        XCTAssertEqual(Set(all.suggestions?.map(\.id) ?? []), Set((1...4).map(loginID)))
        XCTAssertEqual(all.narrowed, false); XCTAssertEqual(all.totalCount, 4)
        // Username pickers and lists without a field are as before.
        var username = request(); username.field = "username"
        for r in [username, request()] {
            let reply = await broker.handle(r)
            XCTAssertNil(reply.narrowed); XCTAssertEqual(reply.suggestions?.count, 4)
        }
        // No login for the typed name: nothing is offered, and no id can be guessed.
        _ = await remember(broker, "ann@example")
        var r = passwordList()
        let none = await broker.handle(r)
        XCTAssertEqual(none.status, "suggestions"); XCTAssertEqual(none.suggestions?.count, 0)
        XCTAssertEqual(none.narrowed, true); XCTAssertEqual(none.totalCount, 4)
        r.action = "select"; r.field = nil; r.token = none.token; r.itemID = loginID(1)
        let guessed = await broker.handle(r); XCTAssertNil(guessed.credential)
        // Nothing else to show.
        _ = await remember(broker, "ann@example.com")
        vault.items = [stepLogins()[0], stepLogins()[4]]
        let only = await broker.handle(passwordList())
        XCTAssertEqual(only.narrowed, false); XCTAssertEqual(only.suggestions?.map(\.id), [loginID(1)]); XCTAssertEqual(only.totalCount, 1)
    }
    @MainActor func testTypedStep1UsernameStaysInItsTabProfileOriginAndFiveMinutes() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        vault.items = stepLogins()
        let now = Date()
        for mutation in 0..<6 {
            let broker = SafariCredentialBroker(vault: vault)
            _ = await remember(broker, "ann@example.com", now: now)
            var r = passwordList()
            switch mutation {
            case 0: r.url = "https://id.laravel.com:8443/login"
            case 1: r.tab += 1
            case 2: r.profile = UUID().uuidString
            case 3: break // Expiry.
            case 4: let closed = await remember(broker, nil, now: now); XCTAssertEqual(closed, "forgotten")
            default: broker.invalidate()
            }
            let other = await broker.handle(r, now: now.addingTimeInterval(mutation == 3 ? 301 : 1))
            XCTAssertEqual(other.status, "suggestions"); XCTAssertEqual(other.narrowed, false, "\(mutation)")
            // Another origin in the tab ends step 1; another tab or profile does not touch it.
            let back = await broker.handle(passwordList(), now: now.addingTimeInterval(mutation == 3 ? 301 : 2))
            XCTAssertEqual(back.narrowed, [1, 2].contains(mutation), "\(mutation)")
        }
        let broker = SafariCredentialBroker(vault: vault)
        _ = await remember(broker, "ann@example.com", now: now)
        let late = await broker.handle(passwordList(), now: now.addingTimeInterval(299))
        XCTAssertEqual(late.narrowed, true)
    }
    @MainActor func testVaultPickAndTypedStep1UsernameReplaceEachOther() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        vault.items = stepLogins()
        let broker = SafariCredentialBroker(vault: vault)
        func pick(_ index: Int) async throws {
            var r = request()
            let list = await broker.handle(r)
            r.action = "select"; r.token = list.token; r.itemID = loginID(index)
            let selected = await broker.handle(r)
            r.action = "commit"; r.itemID = nil; r.token = try XCTUnwrap(selected.token); r.stage = "username"
            let committed = await broker.handle(r); XCTAssertEqual(committed.status, "committed")
        }
        _ = await remember(broker, "ann@example.com")
        try await pick(3)
        let picked = await broker.handle(passwordList())
        XCTAssertEqual(picked.suggestions?.map(\.id), [loginID(3)]); XCTAssertEqual(picked.narrowed, true)
        _ = await remember(broker, "ann@example.com")
        let typed = await broker.handle(passwordList())
        XCTAssertEqual(Set(typed.suggestions?.map(\.id) ?? []), [loginID(1), loginID(2)])
        // Neither the password nor the code of the earlier pick follows the typed account.
        for mode in ["login", "code"] {
            var r = request("continue"); r.mode = mode
            let continued = await broker.handle(r)
            XCTAssertEqual(continued.status, "none", mode); XCTAssertNil(continued.credential)
        }
    }
    @MainActor func testLeavingTheOriginEndsATypedOrPickedStep1() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        vault.items = stepLogins()
        for picked in [false, true] { for told in [false, true] {
            let broker = SafariCredentialBroker(vault: vault)
            if picked {
                var r = request()
                let list = await broker.handle(r)
                r.action = "select"; r.token = list.token; r.itemID = loginID(3)
                let selected = await broker.handle(r)
                r.action = "commit"; r.itemID = nil; r.token = try XCTUnwrap(selected.token); r.stage = "username"
                _ = await broker.handle(r)
            } else { _ = await remember(broker, "ben@example.com") }
            var other = passwordList(); other.tab += 1; other.url = "https://forge.laravel.com"
            _ = await broker.handle(other)
            let kept = await broker.handle(passwordList())
            XCTAssertEqual(kept.suggestions?.map(\.id), [loginID(3)], "Another tab changes nothing")
            // The extension tells Vault, or the other site asks for a list itself.
            if told { _ = await remember(broker, nil) }
            else { var there = passwordList(); there.url = "https://forge.laravel.com"; _ = await broker.handle(there) }
            let back = await broker.handle(passwordList())
            XCTAssertEqual(back.narrowed, false); XCTAssertEqual(back.suggestions?.count, 4)
            for mode in ["login", "code"] {
                var r = request("continue"); r.mode = mode
                let continued = await broker.handle(r); XCTAssertEqual(continued.status, "none", mode)
            }
        } }
    }
    /// The extension could not deliver the name of a new login. The empty name it sends then ends
    /// everything before it, also a login that was already complete and only waits for its code.
    @MainActor func testALoginWithoutItsNameEndsEveryEarlierOne() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        vault.items = stepLogins()
        for stage in ["typed", "username", "password"] { for empty in [false, true] {
            let broker = SafariCredentialBroker(vault: vault)
            if stage == "typed" { _ = await remember(broker, "ben@example.com") } else {
                var r = request()
                let list = await broker.handle(r)
                r.action = "select"; r.token = list.token; r.itemID = loginID(3)
                let selected = await broker.handle(r)
                r.action = "commit"; r.itemID = nil; r.token = try XCTUnwrap(selected.token); r.stage = stage
                let committed = await broker.handle(r); XCTAssertEqual(committed.status, "committed")
            }
            let forgotten = await remember(broker, empty ? "" : nil); XCTAssertEqual(forgotten, "forgotten")
            let list = await broker.handle(passwordList())
            XCTAssertEqual(list.narrowed, false, stage); XCTAssertEqual(list.suggestions?.count, 4)
            for mode in ["login", "code"] {
                var r = request("continue"); r.mode = mode
                let continued = await broker.handle(r)
                // Leaving the site does not take the code of a login that is complete.
                XCTAssertEqual(continued.status, stage == "password" && mode == "code" && !empty ? "ok" : "none", "\(stage), \(mode), \(empty)")
            }
        } }
    }
    #if os(macOS)
    /// Vault is not running when the user submits step 1. The transport starts it, and the name
    /// is in the new broker's memory when the user unlocks from the password picker.
    @MainActor func testTypedStep1UsernameStartsVaultWithoutUnlockingAndNarrowsTheFirstUnlock() async throws {
        for (typed, rows) in [(" ANN@example.com", 2), ("nobody@example.com", 0)] {
            let vault = try await fixture(); defer { vault.lock() }
            vault.biometricEnabled = true
            vault.lock()
            let items = stepLogins()
            var app: SafariCredentialBroker?, launches = 0, unlocks = 0
            let transport = SafariMacTransport(isRunning: { app != nil }, launch: {
                launches += 1
                app = SafariCredentialBroker(vault: vault)
                app?.unlockSession = { session, _, owner in
                    unlocks += 1
                    let unlocked = await session.unlock(password: TEST_PASSWORD, request: owner)
                    session.items = items
                    return unlocked
                }
            }, exchange: { try await XCTUnwrap(app).handle($0) })
            // Nothing else starts Vault: not a passive list, and not the end of a step 1.
            for passive in [passwordList(), request("status"), request("remember-username"), request("continue")] {
                let reply = await transport.send(passive); XCTAssertEqual(reply.status, "locked", passive.action)
            }
            XCTAssertEqual(launches, 0)
            var r = request("remember-username"); r.username = typed
            let remembered = await transport.send(r)
            XCTAssertEqual(remembered.status, "remembered")
            XCTAssertEqual(launches, 1); XCTAssertEqual(unlocks, 0); XCTAssertFalse(vault.isUnlocked)
            r = passwordList()
            let locked = await transport.send(r)
            XCTAssertEqual(locked.status, "locked"); XCTAssertEqual(unlocks, 0)
            r.allowUnlock = true
            let first = await transport.send(r)
            XCTAssertEqual(first.status, "suggestions"); XCTAssertEqual(unlocks, 1); XCTAssertEqual(launches, 1)
            XCTAssertEqual(first.narrowed, true); XCTAssertEqual(first.suggestions?.count, rows); XCTAssertEqual(first.totalCount, 4)
            let all = await transport.send(passwordList(showAll: true))
            XCTAssertEqual(all.narrowed, false); XCTAssertEqual(all.suggestions?.count, 4)
        }
    }
    @MainActor func testTransportReportsAnAppThatDoesNotStartOrAnswersAnotherRequest() async {
        struct Failed: Error {}
        var r = request("remember-username"); r.username = "ann"
        let failed = await SafariMacTransport(isRunning: { false }, launch: { throw Failed() }, exchange: { .init(id: $0.id, status: "remembered") }).send(r)
        XCTAssertEqual(failed.status, "error")
        let other = await SafariMacTransport(isRunning: { true }, launch: {}, exchange: { _ in .init(id: "other", status: "remembered") }).send(r)
        XCTAssertEqual(other.status, "error"); XCTAssertEqual(other.id, r.id)
    }
    #endif
    @MainActor func testTypedStep1UsernameSurvivesTheFirstUnlockButNotALock() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        vault.biometricEnabled = true
        vault.lock()
        let broker = SafariCredentialBroker(vault: vault), items = stepLogins()
        broker.unlockSession = { session, _, owner in
            let unlocked = await session.unlock(password: TEST_PASSWORD, request: owner)
            session.items = items
            return unlocked
        }
        let locked = await remember(broker, "ann@example.com"); XCTAssertEqual(locked, "remembered")
        XCTAssertFalse(vault.isUnlocked)
        var r = passwordList(); r.allowUnlock = true
        let narrowed = await broker.handle(r)
        XCTAssertEqual(narrowed.narrowed, true); XCTAssertEqual(narrowed.suggestions?.count, 2)
        // Show all takes its offer first, so cancelling the narrowed one keeps the unused unlock.
        let all = await broker.handle(passwordList(showAll: true))
        XCTAssertEqual(all.suggestions?.count, 4)
        r.action = "cancel"; r.field = nil; r.allowUnlock = false; r.token = narrowed.token
        _ = await broker.handle(r)
        XCTAssertTrue(vault.isUnlocked)
        vault.lock()
        r = passwordList(); r.allowUnlock = true
        let after = await broker.handle(r)
        XCTAssertEqual(after.status, "suggestions"); XCTAssertEqual(after.narrowed, false)
    }
    @MainActor func testStep1FieldsAreBoundedAndOnlyForTheirActions() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        vault.items = stepLogins()
        let broker = SafariCredentialBroker(vault: vault)
        let long = await remember(broker, String(repeating: "é", count: 129)); XCTAssertEqual(long, "error")
        let blank = await remember(broker, " \n"); XCTAssertEqual(blank, "forgotten")
        let unnamed = await broker.handle(passwordList()); XCTAssertEqual(unnamed.narrowed, false)
        var r = request("remember-username"); r.username = "ann"; XCTAssertTrue(r.isValid)
        r.allowUnlock = true; XCTAssertFalse(r.isValid)
        r.allowUnlock = false; r.mode = "save"; XCTAssertFalse(r.isValid)
        for field in ["code", "", "Password"] { r = request(); r.field = field; XCTAssertFalse(r.isValid, field) }
        r = request(); r.showAll = true; XCTAssertFalse(r.isValid)
        r.field = "username"; XCTAssertFalse(r.isValid)
        r = passwordList(); r.query = "ann"; XCTAssertFalse(r.isValid)
        for mode in ["code", "new-password", "save"] { r = passwordList(); r.mode = mode; XCTAssertFalse(r.isValid, mode) }
        for action in ["select", "continue", "commit", "cancel", "remember-username"] { r = passwordList(); r.action = action; XCTAssertFalse(r.isValid, action) }
    }
    @MainActor func testSelectionIsSingleUseAndBoundToOfferedDocument() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let broker = SafariCredentialBroker(vault: vault)
        for mutation in 0..<5 {
            var r = request(); let list = await broker.handle(r)
            r.action = "select"; r.token = list.token; r.itemID = list.suggestions?.first?.id
            switch mutation {
            case 0: r.document = UUID().uuidString
            case 1: r.tab += 1
            case 2: r.url = "https://forge.laravel.com"
            case 3: r.itemID = UUID().uuidString
            default: r.profile = UUID().uuidString
            }
            let result = await broker.handle(r)
            XCTAssertNil(result.credential); XCTAssertEqual(result.status, "error")
        }
        var r = request(); let list = await broker.handle(r)
        r.action = "select"; r.token = list.token; r.itemID = list.suggestions?.first?.id
        let first = await broker.handle(r); XCTAssertEqual(first.status, "ok")
        let replay = await broker.handle(r); XCTAssertNil(replay.credential)
    }
    @MainActor func testHintsCannotCrossOriginPortTabProfileOrExpiry() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        for mutation in 0..<6 {
            let broker = SafariCredentialBroker(vault: vault)
            var r = request(); let now = Date()
            let selected = try await select(broker, r, now: now)
            r.action = "commit"; r.token = selected.token; r.stage = "username"
            _ = await broker.handle(r, now: now)
            r = request("continue")
            switch mutation {
            case 0: r.url = "https://forge.laravel.com"
            case 1: r.url = "http://id.laravel.com"
            case 2: r.url = "https://id.laravel.com:8443"
            case 3: r.tab += 1
            case 4: r.profile = UUID().uuidString
            default: break
            }
            let result = await broker.handle(r, now: now.addingTimeInterval(mutation == 5 ? 301 : 1))
            XCTAssertNil(result.credential)
        }
    }
    @MainActor func testLockRemovalAndPermissionChangeRevokeOffers() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let broker = SafariCredentialBroker(vault: vault)
        var r = request(); let list = await broker.handle(r)
        r.action = "select"; r.token = list.token; r.itemID = list.suggestions?.first?.id
        vault.items[0].canViewSecrets = false
        let denied = await broker.handle(r); XCTAssertNil(denied.credential)
        r = request(); let fresh = await broker.handle(r)
        r.action = "select"; r.token = fresh.token; r.itemID = fresh.suggestions?.first?.id
        vault.lock()
        let locked = await broker.handle(r); XCTAssertEqual(locked.status, "locked"); XCTAssertNil(locked.credential)
        var passive = request(); passive.action = "continue"
        let silent = await broker.handle(passive); XCTAssertEqual(silent.status, "locked")
    }
    @MainActor func testSDKGenerationRequiresOneTimeDocumentBoundOffer() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let broker = SafariCredentialBroker(vault: vault)
        var r = request(); r.mode = "new-password"
        let list = await broker.handle(r)
        XCTAssertTrue(list.suggestions?.isEmpty == true)
        r.action = "generate"; r.token = list.token
        let generated = await broker.handle(r)
        XCTAssertEqual(generated.status, "generated")
        XCTAssertEqual(generated.credential?.password?.count, 24)
        XCTAssertNil(generated.credential?.username)
        let replay = await broker.handle(r); XCTAssertNil(replay.credential)
        r.action = "list"; r.token = nil
        let next = await broker.handle(r)
        r.action = "generate"; r.token = next.token; r.document = UUID().uuidString
        let stale = await broker.handle(r); XCTAssertNil(stale.credential)
    }
    @MainActor func testSaveReviewBindsAccountOriginProfileTabAndExpiryAndNeverReturnsPassword() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let broker = SafariCredentialBroker(vault: vault)
        var r = request("stage-save"); r.mode = "save"; r.username = "public2"; r.password = "new-public-password"
        let now = Date()
        let staged = await broker.handle(r, now: now)
        XCTAssertEqual(staged.status, "staged"); XCTAssertNil(staged.credential)
        r.action = "review-save"; r.token = staged.token; r.username = nil; r.password = nil
        for mutation in 0..<5 {
            var bad = r
            switch mutation {
            case 0: bad.url = "https://forge.laravel.com"
            case 1: bad.tab += 1
            case 2: bad.profile = "other"
            case 3: bad.url = "https://id.laravel.com:8443"
            default: break
            }
            let result = await broker.handle(bad, now: now.addingTimeInterval(mutation == 4 ? 121 : 0))
            XCTAssertEqual(result.status, "expired"); XCTAssertNil(result.suggestions)
        }
    }
    @MainActor func testSaveReviewUsesExactAccountAndOffersUpdateNotDuplicate() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let broker = SafariCredentialBroker(vault: vault)
        var r = request("stage-save"); r.mode = "save"; r.username = "public2"; r.password = "changed-public"
        let staged = await broker.handle(r)
        r.action = "review-save"; r.token = staged.token; r.username = nil; r.password = nil
        r.document = UUID().uuidString // Same-site navigation can show a new protected confirmation.
        let review = await broker.handle(r)
        XCTAssertEqual(review.status, "save-review"); XCTAssertEqual(review.suggestions?.count, 1)
        XCTAssertEqual(review.suggestions?.first?.username, "public2"); XCTAssertEqual(review.canCreate, false)
        XCTAssertNil(review.credential); XCTAssertEqual(review.website, "https://id.laravel.com")
        let bytes = try JSONEncoder().encode(review)
        XCTAssertFalse(String(decoding: bytes, as: UTF8.self).contains("changed-public"))
        r.action = "save"; r.itemID = vault.items[0].id
        let unoffered = await broker.handle(r); XCTAssertEqual(unoffered.status, "error")
        r.itemID = vault.items[1].id; r.document = UUID().uuidString
        let stale = await broker.handle(r); XCTAssertEqual(stale.status, "error")
        r.action = "discard-save"; r.itemID = nil
        _ = await broker.handle(r)
        r.action = "review-save"
        let discarded = await broker.handle(r); XCTAssertEqual(discarded.status, "expired")
    }
    @MainActor func testLockedStagingAllowsFirstReviewButChangedLoginExpires() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let items = vault.items
        vault.biometricEnabled = true
        vault.lock()
        let broker = SafariCredentialBroker(vault: vault)
        broker.unlockSession = { session, _, owner in
            let unlocked = await session.unlock(password: TEST_PASSWORD, request: owner)
            session.items = items
            return unlocked
        }
        var r = request("stage-save"); r.mode = "save"; r.username = "public2"; r.password = "changed-public"
        let staged = await broker.handle(r)
        r.action = "review-save"; r.token = staged.token; r.username = nil; r.password = nil; r.allowUnlock = true
        let review = await broker.handle(r)
        XCTAssertEqual(review.status, "save-review")
        vault.items[1].totp = "CHANGED"
        r.action = "save"; r.itemID = items[1].id; r.allowUnlock = false
        let expired = await broker.handle(r)
        XCTAssertEqual(expired.status, "expired")
        r.action = "review-save"; r.itemID = nil
        let retry = await broker.handle(r)
        XCTAssertEqual(retry.status, "expired")
    }

    @MainActor func testSaveReviewsCanonicallyEquivalentPasswordWithDifferentBytes() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        vault.items = [VaultItem(id: "fixture", name: "Public", username: "public", password: "caf\u{00E9}", notes: nil,
            uris: [.init(uri: "https://id.laravel.com", match: .host, uriChecksum: nil)],
            requiresMasterPassword: false, isLogin: true, cipherRevision: "2026-10-12T00:00:00Z")]
        let broker = SafariCredentialBroker(vault: vault)
        var r = request("stage-save"); r.mode = "save"; r.username = "public"; r.password = "cafe\u{0301}"
        let staged = await broker.handle(r)
        r.action = "review-save"; r.token = staged.token; r.username = nil; r.password = nil
        let review = await broker.handle(r)
        XCTAssertEqual(review.status, "save-review")
    }

    @MainActor func testSafariSharedLoginCannotSuppressPersonalSaveOrBeChosen() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        var shared = vault.items[1]
        shared.organizationID = UUID().uuidString
        shared.sharedEditable = true
        XCTAssertTrue(shared.canEdit)
        vault.items = [shared]
        let broker = SafariCredentialBroker(vault: vault)
        for username in ["public2", ""] {
            var r = request("stage-save"); r.mode = "save"; r.username = username; r.password = shared.password
            let staged = await broker.handle(r)
            r.action = "review-save"; r.token = staged.token; r.username = nil; r.password = nil
            let review = await broker.handle(r)
            XCTAssertEqual(review.status, "save-review")
            XCTAssertEqual(review.canCreate, true)
            XCTAssertEqual(review.suggestions?.isEmpty, true)
            r.action = "save"; r.itemID = shared.id
            let rejected = await broker.handle(r)
            XCTAssertEqual(rejected.status, "error")
        }
    }

    @MainActor func testSaveSuppressesUnchangedAndLockRevokesProposal() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let broker = SafariCredentialBroker(vault: vault)
        var r = request("stage-save"); r.mode = "save"; r.username = "public2"; r.password = "public-password-2"
        let staged = await broker.handle(r)
        r.action = "review-save"; r.token = staged.token; r.username = nil; r.password = nil
        let same = await broker.handle(r); XCTAssertEqual(same.status, "unchanged")
        r.action = "stage-save"; r.username = "public2"; r.password = "changed-public"
        let next = await broker.handle(r)
        r.action = "review-save"; r.token = next.token; r.username = nil; r.password = nil
        vault.lock()
        let locked = await broker.handle(r); XCTAssertEqual(locked.status, "locked")
        vault.isUnlocked = true // Only inspect proposal revocation; no SDK operations after this.
        let revoked = await broker.handle(r); XCTAssertEqual(revoked.status, "expired")
    }
    func testPasswordProtocolBoundsAndActionSeparation() {
        var r = request("stage-save"); r.mode = "save"; r.username = "public"; r.password = String(repeating: "a", count: 4096)
        XCTAssertTrue(r.isValid)
        r.password! += "a"; XCTAssertFalse(r.isValid)
        r.password = "public"; r.action = "list"; XCTAssertFalse(r.isValid)
        r.action = "stage-save"; r.allowUnlock = true; XCTAssertFalse(r.isValid)
    }

    @MainActor func testConfirmedSaveUsesSDKEncryptionAndReplayCannotWriteAgain() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory); SafariSaveProtocol.handler = nil }
        let raw = Data(#"{"profile":{"id":"00000000-0000-0000-0000-000000000001"},"ciphers":[]}"#.utf8)
        var persisted: EncryptedVault?
        let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: VaultWriteRecovery(directory: directory),
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [SafariSaveProtocol.self]) }, loadCache: { nil },
            persistCache: { persisted = $0 }, refreshToken: { "public-refresh" }, localPreferences: nil)
        vault.cache = EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: raw, syncedAt: .now)
        await vault.unlock(password: TEST_PASSWORD); defer { vault.lock() }
        XCTAssertTrue(vault.isUnlocked, vault.error ?? "")
        var writes = 0
        SafariSaveProtocol.handler = { request in
            if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            if request.url?.path == "/api/sync" { return (200, raw) }
            writes += 1
            let data: Data
            if let body = request.httpBody { data = body }
            else if let stream = request.httpBodyStream {
                stream.open(); defer { stream.close() }
                var bytes = Data(); var buffer = [UInt8](repeating: 0, count: 4096)
                while stream.hasBytesAvailable { let n = stream.read(&buffer, maxLength: buffer.count); if n <= 0 { break }; bytes.append(buffer, count: n) }
                data = bytes
            } else { return (400, Data()) }
            XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("new-public-password"))
            var object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
            object["id"] = "00000000-0000-0000-0000-000000000099"
            object["revisionDate"] = "2026-10-11T00:00:00Z"
            object["creationDate"] = "2026-10-11T00:00:00Z"
            return (200, try! JSONSerialization.data(withJSONObject: object))
        }
        let broker = SafariCredentialBroker(vault: vault)
        var r = request("stage-save"); r.mode = "save"; r.username = "public"; r.password = "new-public-password"
        let staged = await broker.handle(r)
        r.action = "review-save"; r.token = staged.token; r.username = nil; r.password = nil
        let review = await broker.handle(r); XCTAssertEqual(review.canCreate, true)
        r.action = "save"
        let saved = await broker.handle(r)
        XCTAssertEqual(saved.status, "saved", saved.message ?? ""); XCTAssertEqual(writes, 1)
        XCTAssertEqual(vault.items.first?.password, "new-public-password")
        XCTAssertNotNil(persisted)
        XCTAssertFalse(String(decoding: persisted?.sync ?? Data(), as: UTF8.self).contains("new-public-password"))
        let replay = await broker.handle(r); XCTAssertEqual(replay.status, "expired"); XCTAssertEqual(writes, 1)
    }

    /// A Mac broker shares the desktop session (V8). It owns only the unlock it starts:
    /// cancel and expiry revoke it, a fill keeps it, and another flow's session is never locked.
    @MainActor func testDesktopSessionUnlockIsOwnedByTheSafariRequest() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let items = vault.items
        vault.biometricEnabled = true
        let broker = SafariCredentialBroker(vault: vault)
        var unlocks = 0
        broker.unlockSession = { session, _, request in
            unlocks += 1
            XCTAssertNotNil(request, "The desktop unlock is request-owned")
            let unlocked = await session.unlock(password: TEST_PASSWORD, request: request)
            session.items = items
            return unlocked
        }
        /// One picker: list with unlock, then optionally select and commit, then cancel.
        func picker(_ broker: SafariCredentialBroker, use: Bool) async -> SafariFillResponse {
            var r = request(); r.allowUnlock = true
            let list = await broker.handle(r)
            r.allowUnlock = false
            if use, let id = list.suggestions?.first?.id {
                r.action = "select"; r.token = list.token; r.itemID = id
                let selected = await broker.handle(r)
                XCTAssertEqual(selected.status, "ok")
                r.action = "commit"; r.token = selected.token; r.itemID = nil; r.stage = "password"
                let committed = await broker.handle(r)
                XCTAssertEqual(committed.status, "committed")
            }
            r.action = "cancel"; r.token = use ? nil : list.token; r.itemID = nil; r.stage = nil
            _ = await broker.handle(r)
            return list
        }

        // Cancel revokes the unlock this request started.
        vault.lock()
        let offered = await picker(broker, use: false)
        XCTAssertEqual(offered.status, "suggestions"); XCTAssertEqual(unlocks, 1)
        XCTAssertFalse(vault.isUnlocked, "Cancel locks the unlock Safari's picker started")

        // Expiry revokes it too (the 60-second timer calls invalidate).
        var expiring = request(); expiring.allowUnlock = true
        let listed = await broker.handle(expiring)
        XCTAssertEqual(listed.status, "suggestions"); XCTAssertEqual(unlocks, 2)
        broker.invalidate()
        XCTAssertFalse(vault.isUnlocked, "Expiry locks the unused unlock")

        // A fill keeps it: cancel and expiry no longer lock.
        let used = await picker(broker, use: true)
        XCTAssertEqual(used.status, "suggestions"); XCTAssertEqual(unlocks, 3)
        broker.invalidate()
        XCTAssertTrue(vault.isUnlocked, "A used unlock stays unlocked")

        // An existing unlocked session is never locked by Safari's cancel or expiry.
        let other = SafariCredentialBroker(vault: vault)
        other.unlockSession = { _, _, _ in XCTFail("An unlocked session needs no unlock"); return false }
        let reused = await picker(other, use: false)
        XCTAssertEqual(reused.status, "suggestions")
        other.invalidate()
        XCTAssertTrue(vault.isUnlocked, "Another flow's session stays unlocked")
    }

    @MainActor func testMacWithoutTouchIDIsToldThatUnlockingVaultWorks() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        vault.lock()
        vault.biometricEnabled = false
        let broker = SafariCredentialBroker(vault: vault)
        var r = request(); r.allowUnlock = true
        let reply = await broker.handle(r)
        XCTAssertEqual(reply.status, "locked")
        XCTAssertTrue(reply.message?.contains("Unlock Vault in its window") == true, reply.message ?? "")
        XCTAssertFalse(vault.isUnlocked)
    }

}

private final class SafariSaveProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var handler: ((URLRequest) -> (Int, Data))?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let result = Self.handler?(request) ?? (500, Data())
        let response = HTTPURLResponse(url: request.url!, statusCode: result.0, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: result.1); client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
