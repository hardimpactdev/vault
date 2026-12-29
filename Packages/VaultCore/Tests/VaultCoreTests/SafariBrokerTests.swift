import XCTest
import BitwardenSdk
@testable import VaultCore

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
        await session.unlockFixture()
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
        let client = try await fixtureClient()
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
            await vault.unlockFixture()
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
            let unlocked = await session.unlockFixture(request: owner)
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
        await vault.unlockFixture(); defer { vault.lock() }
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
            let unlocked = await session.unlockFixture(request: request)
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

    // MARK: Step 1 of a multi-step login (security-review/70)

    private func remember(_ username: String?, submitted: Date = .now) -> SafariFillRequest {
        var r = request("remember-username"); r.username = username
        r.time = username == nil ? nil : submitted.timeIntervalSince1970 * 1000
        return r
    }
    private func passwordList(showAll: Bool? = nil) -> SafariFillRequest {
        var r = request(); r.url = "https://id.laravel.com/password"; r.field = "password"; r.showAll = showAll
        return r
    }
    @MainActor func testTypedStepOneUsernameNarrowsThePasswordListToExactMatches() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let related = VaultItem(id: loginID(99), name: "Related", username: "person55@example.com", password: "public", notes: nil,
            uris: [LoginUriView(uri: "https://laravel.com", match: nil, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
        vault.items = manyLogins() + [related]
        let broker = SafariCredentialBroker(vault: vault)
        let before = await broker.handle(passwordList())
        XCTAssertEqual(before.suggestions?.count, 60); XCTAssertEqual(before.narrowed, false); XCTAssertEqual(before.totalCount, 60)
        for (username, ids) in [("  PERSON55@example.COM\n", [loginID(55)]), ("public1", [loginID(1)]), ("person55", []), ("related", [])] {
            let remembered = await broker.handle(remember(username))
            XCTAssertEqual(remembered.status, "remembered"); XCTAssertNil(remembered.username); XCTAssertNil(remembered.suggestions)
            let list = await broker.handle(passwordList())
            XCTAssertEqual(list.suggestions?.map(\.id), ids, username)
            XCTAssertEqual(list.narrowed, true); XCTAssertEqual(list.totalCount, 60)
            // Only the rows shown are offered.
            var pick = passwordList(); pick.document = UUID().uuidString
            let own = await broker.handle(pick)
            pick.action = "select"; pick.field = nil; pick.token = own.token; pick.itemID = loginID(2)
            let refused = await broker.handle(pick)
            XCTAssertEqual(refused.status, "error"); XCTAssertNil(refused.credential)
            let all = await broker.handle(passwordList(showAll: true))
            XCTAssertEqual(all.suggestions?.count, 60); XCTAssertEqual(all.narrowed, false); XCTAssertEqual(all.totalCount, 60)
            XCTAssertEqual(all.suggestions?.contains { $0.id == related.id }, false)
            // Username lists and lists of the earlier extension are not affected.
            var username = request(); username.field = "username"
            let usernames = await broker.handle(username), old = await broker.handle(request())
            for reply in [usernames, old] { XCTAssertEqual(reply.suggestions?.count, 60); XCTAssertNil(reply.narrowed) }
        }
        // Nothing is hidden: no Show all.
        vault.items = [vault.items[54]]
        _ = await broker.handle(remember("person55@example.com"))
        let only = await broker.handle(passwordList())
        XCTAssertEqual(only.suggestions?.count, 1); XCTAssertEqual(only.narrowed, false); XCTAssertEqual(only.totalCount, 1)
    }
    @MainActor func testStepOnePickAndTypedUsernameReplaceEachOther() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let broker = SafariCredentialBroker(vault: vault)
        func pick(stage: String) async throws {
            var r = request()
            let selected = try await select(broker, r)
            r.action = "commit"; r.token = selected.token; r.stage = stage
            let committed = await broker.handle(r); XCTAssertEqual(committed.status, "committed")
        }
        _ = await broker.handle(remember("public1"))
        try await pick(stage: "username")
        let picked = await broker.handle(passwordList())
        XCTAssertEqual(picked.suggestions?.map(\.username), ["public2"]); XCTAssertEqual(picked.narrowed, true); XCTAssertEqual(picked.totalCount, 2)
        _ = await broker.handle(remember("public1"))
        let typed = await broker.handle(passwordList())
        XCTAssertEqual(typed.suggestions?.map(\.username), ["public1"])
        let continued = await broker.handle(request("continue"))
        XCTAssertEqual(continued.credential?.username, "public1", "The earlier pick's password does not follow")
        // A finished login is no step 1.
        try await pick(stage: "password")
        let after = await broker.handle(passwordList())
        XCTAssertEqual(after.suggestions?.count, 2); XCTAssertEqual(after.narrowed, false)
    }
    @MainActor func testStepOneUsernameIsBoundToTabProfileOriginAndFiveMinutes() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let now = Date()
        let changes: [(String, Bool, (inout SafariFillRequest) -> Double)] = [
            ("same tab", true, { _ in 299 }), ("expiry", false, { _ in 300 }),
            ("tab", false, { $0.tab += 1; return 1 }), ("profile", false, { $0.profile = "other"; return 1 }),
            ("port", false, { $0.url = "https://id.laravel.com:8443/password"; return 1 }),
        ]
        for (name, narrowed, change) in changes {
            let broker = SafariCredentialBroker(vault: vault)
            _ = await broker.handle(remember("public1", submitted: now), now: now)
            // Reading never extends it.
            let first = await broker.handle(passwordList(), now: now.addingTimeInterval(200)); XCTAssertEqual(first.narrowed, true)
            var r = passwordList(); let seconds = change(&r)
            let list = await broker.handle(r, now: now.addingTimeInterval(max(seconds, 200)))
            XCTAssertEqual(list.narrowed ?? false, narrowed, name)
        }
        let broker = SafariCredentialBroker(vault: vault)
        _ = await broker.handle(remember("public1"))
        var other = request("status"); other.url = "https://forge.laravel.com/login"
        _ = await broker.handle(other)
        let back = await broker.handle(passwordList()); XCTAssertEqual(back.narrowed, false, "Another origin in the tab ends it")
        for blank in [nil, "", " \n"] {
            _ = await broker.handle(remember("public1"))
            let forgotten = await broker.handle(remember(blank)); XCTAssertEqual(forgotten.status, "forgotten")
            let list = await broker.handle(passwordList()); XCTAssertEqual(list.narrowed, false)
        }
        _ = await broker.handle(remember("public1")); broker.invalidate()
        let invalidated = await broker.handle(passwordList()); XCTAssertEqual(invalidated.narrowed, false)
    }
    @MainActor func testStepOneUsernameSurvivesTheFirstUnlockButNotALock() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let items = vault.items
        vault.biometricEnabled = true; vault.lock()
        let broker = SafariCredentialBroker(vault: vault)
        broker.unlockSession = { session, _, owner in
            let unlocked = await session.unlockFixture(request: owner)
            session.items = items
            return unlocked
        }
        let remembered = await broker.handle(remember("public1"))
        XCTAssertEqual(remembered.status, "remembered"); XCTAssertFalse(vault.isUnlocked, "It never unlocks")
        var r = passwordList(); r.allowUnlock = true
        let list = await broker.handle(r)
        XCTAssertEqual(list.suggestions?.map(\.username), ["public1"]); XCTAssertEqual(list.narrowed, true)
        // Show all: the new offer first, then cancel the old one. The unused unlock survives.
        let all = await broker.handle(passwordList(showAll: true)); XCTAssertEqual(all.suggestions?.count, 2)
        r.action = "cancel"; r.field = nil; r.allowUnlock = false; r.token = list.token
        _ = await broker.handle(r)
        XCTAssertTrue(vault.isUnlocked)
        // A lock that this broker sees, and one that is over before its next request.
        for seen in [true, false] {
            _ = await broker.handle(remember("public1"))
            vault.lock()
            if seen { _ = await broker.handle(request("status")) }
            await vault.unlockFixture(); vault.items = items
            let relisted = await broker.handle(passwordList())
            XCTAssertEqual(relisted.suggestions?.count, 2); XCTAssertEqual(relisted.narrowed, false)
        }
    }
    @MainActor func testStepOneExpiryCountsFromTheSubmissionHoweverLateItArrives() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let submitted = Date()
        func at(_ seconds: Double) -> Date { submitted.addingTimeInterval(seconds) }
        for delay in [0.0, 60, 299] {
            let broker = SafariCredentialBroker(vault: vault)
            let remembered = await broker.handle(remember("public1", submitted: submitted), now: at(delay))
            XCTAssertEqual(remembered.status, "remembered")
            // Neither a read nor Show all renews it.
            for showAll in [nil, true] { _ = await broker.handle(passwordList(showAll: showAll), now: at(299)) }
            let last = await broker.handle(passwordList(), now: at(299.5)); XCTAssertEqual(last.narrowed, true, "\(delay)")
            let over = await broker.handle(passwordList(), now: at(300.01)); XCTAssertEqual(over.narrowed, false, "\(delay)")
        }
        for delay in [300.01, 900] {
            let broker = SafariCredentialBroker(vault: vault)
            let late = await broker.handle(remember("public1", submitted: submitted), now: at(delay))
            XCTAssertEqual(late.status, "expired")
            let list = await broker.handle(passwordList(), now: at(delay)); XCTAssertEqual(list.narrowed, false)
        }
        // A clock ahead of this one never extends it.
        let broker = SafariCredentialBroker(vault: vault)
        _ = await broker.handle(remember("public1", submitted: at(900)), now: submitted)
        let ahead = await broker.handle(passwordList(), now: at(300)); XCTAssertEqual(ahead.narrowed, false)
    }
    @MainActor func testUnlockDoesNotRenewAStepOneUsername() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let items = vault.items, submitted = Date()
        vault.biometricEnabled = true; vault.lock()
        let broker = SafariCredentialBroker(vault: vault)
        broker.unlockSession = { session, _, owner in
            let unlocked = await session.unlockFixture(request: owner); session.items = items; return unlocked
        }
        _ = await broker.handle(remember("public1", submitted: submitted), now: submitted.addingTimeInterval(100))
        var r = passwordList(); r.allowUnlock = true
        let unlocked = await broker.handle(r, now: submitted.addingTimeInterval(299)); XCTAssertEqual(unlocked.narrowed, true)
        let over = await broker.handle(passwordList(), now: submitted.addingTimeInterval(300.01))
        XCTAssertEqual(over.suggestions?.count, 2); XCTAssertEqual(over.narrowed, false)
    }
    /// The background script restarted: it knows only the origin, and tells the broker to forget.
    @MainActor func testForgettingByOriginAloneClearsOnlyThatTab() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let broker = SafariCredentialBroker(vault: vault)
        _ = await broker.handle(remember("public1"))
        var other = remember("public2"); other.tab = 8
        _ = await broker.handle(other)
        var forget = remember(nil); forget.url = "https://id.laravel.com"
        let forgotten = await broker.handle(forget); XCTAssertEqual(forgotten.status, "forgotten")
        let back = await broker.handle(passwordList()); XCTAssertEqual(back.suggestions?.count, 2); XCTAssertEqual(back.narrowed, false)
        var kept = passwordList(); kept.tab = 8
        let list = await broker.handle(kept); XCTAssertEqual(list.suggestions?.map(\.username), ["public2"])
    }
    // MARK: The automatic password step (security-review/71)

    /// A broker whose tab finished step 1 as "public2": typed and submitted, or picked in Vault.
    @MainActor private func afterStepOne(_ vault: VaultSession, typed: Bool, now: Date = .now) async throws -> SafariCredentialBroker {
        let broker = SafariCredentialBroker(vault: vault)
        if typed { _ = await broker.handle(remember(" PUBLIC2 ", submitted: now), now: now); return broker }
        var r = request()
        let selected = try await select(broker, r, now: now)
        r.action = "commit"; r.token = selected.token; r.stage = "username"
        let committed = await broker.handle(r, now: now); XCTAssertEqual(committed.status, "committed")
        return broker
    }
    @MainActor func testAUniqueStepTwoPasswordContinuesOnceAndLeadsToTheCode() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        for typed in [true, false] {
            let broker = try await afterStepOne(vault, typed: typed)
            var r = request("continue"); r.url = "https://id.laravel.com/password"
            var code = r; code.mode = "code"
            let early = await broker.handle(code); XCTAssertEqual(early.status, "none", "A code never follows step 1")
            let password = await broker.handle(r)
            XCTAssertEqual(password.status, "ok"); XCTAssertEqual(password.itemID, vault.items[1].id)
            XCTAssertEqual(password.credential?.username, "public2"); XCTAssertEqual(password.credential?.password, "public-password-2")
            r.action = "commit"; r.token = password.token; r.stage = "password"
            let committed = await broker.handle(r); XCTAssertEqual(committed.status, "committed")
            // The wrong password: nothing is left to send again.
            let again = await broker.handle(request("continue")); XCTAssertEqual(again.status, "none"); XCTAssertNil(again.credential)
            let list = await broker.handle(passwordList()); XCTAssertEqual(list.narrowed, false)
            let next = await broker.handle(code); XCTAssertEqual(next.itemID, vault.items[1].id); XCTAssertNotNil(next.credential?.code)
        }
    }
    @MainActor func testStepTwoNeedsTheOnlyExactHostLoginWithTheUsername() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let items = vault.items
        func other(_ username: String?, password: String? = "public", host: String = "id.laravel.com", reprompt: Bool = false) -> VaultItem {
            VaultItem(id: loginID(99), name: "Other", username: username, password: password, notes: nil,
                uris: [LoginUriView(uri: "https://" + host, match: nil, uriChecksum: nil)], requiresMasterPassword: reprompt, isLogin: true)
        }
        var deleted = other("public2"); deleted.deletedAt = .now
        var hidden = other("public2"); hidden.canViewSecrets = false
        let cases: [(String, VaultItem, Bool)] = [
            ("a duplicate", other("public2"), false), ("without a password", other("public2", password: nil), false), ("with an empty password", other("public2", password: ""), false),
            ("in another letter case", other(" Public2 "), false), ("another username", other("public22"), true), ("a related host", other("public2", host: "laravel.com"), true),
            ("with a master password prompt", other("public2", reprompt: true), true), ("deleted", deleted, true), ("not viewable", hidden, true),
        ]
        for typed in [true, false] {
            for (name, extra, fills) in cases {
                vault.items = items
                let broker = try await afterStepOne(vault, typed: typed)
                for order in [items + [extra], [extra] + items] {
                    vault.items = order
                    let reply = await broker.handle(request("continue"))
                    XCTAssertEqual(reply.status, fills ? "ok" : "none", "\(name), typed: \(typed)"); XCTAssertEqual(reply.credential == nil, !fills, name)
                    // The picker still offers what matches.
                    if !fills { let list = await broker.handle(passwordList()); XCTAssertEqual(list.status, "suggestions"); XCTAssertEqual(list.narrowed, true) }
                }
            }
            vault.items = items
        }
        // Only a related host, no login, or no password.
        for lone in [[other("public2", host: "laravel.com")], [], [other("public2", password: nil)], [other("public2", password: "")]] {
            vault.items = lone
            let broker = SafariCredentialBroker(vault: vault); _ = await broker.handle(remember("public2"))
            let reply = await broker.handle(request("continue")); XCTAssertEqual(reply.status, "none"); XCTAssertNil(reply.credential)
        }
    }
    @MainActor func testStepTwoIsBoundToTabProfileOriginTimeAndLock() async throws {
        let vault = try await fixture(); defer { vault.lock() }
        let now = Date()
        let changes: [(String, Bool, (inout SafariFillRequest) -> Double)] = [
            ("in time", true, { _ in 299 }), ("expired", false, { _ in 300 }), ("tab", false, { $0.tab += 1; return 1 }), ("profile", false, { $0.profile = "other"; return 1 }),
            ("port", false, { $0.url = "https://id.laravel.com:8443/password"; return 1 }), ("host", false, { $0.url = "https://forge.laravel.com/password"; return 1 }),
            ("another mode", false, { $0.mode = "new-password"; return 1 }),
        ]
        for typed in [true, false] {
            for (name, fills, change) in changes {
                let broker = try await afterStepOne(vault, typed: typed, now: now)
                var r = request("continue"); let seconds = change(&r)
                let reply = await broker.handle(r, now: now.addingTimeInterval(seconds))
                XCTAssertEqual(reply.status, fills ? "ok" : "none", "\(name), typed: \(typed)"); XCTAssertEqual(reply.credential == nil, !fills, name)
            }
        }
        let broker = try await afterStepOne(vault, typed: true)
        vault.lock()
        let locked = await broker.handle(request("continue")); XCTAssertEqual(locked.status, "locked"); XCTAssertNil(locked.credential); XCTAssertFalse(vault.isUnlocked)
    }
    func testStepOneFieldsAreBoundedAndOnlyForTheirActions() {
        var timed = remember("public"); timed.time = nil; XCTAssertFalse(timed.isValid, "A submission has a time")
        timed = remember(nil); timed.time = 1; XCTAssertFalse(timed.isValid)
        timed = request(); timed.time = 1; XCTAssertFalse(timed.isValid)
        for username in [nil, "public", String(repeating: "é", count: 128)] { XCTAssertTrue(remember(username).isValid) }
        XCTAssertFalse(remember(String(repeating: "é", count: 129)).isValid)
        XCTAssertTrue(remember("public").startsApp); XCTAssertFalse(remember(nil).startsApp); XCTAssertFalse(request("status").startsApp)
        var r = remember("public"); r.allowUnlock = true; XCTAssertFalse(r.isValid)
        r = remember("public"); r.mode = "code"; XCTAssertFalse(r.isValid)
        r = request(); r.username = "public"; XCTAssertFalse(r.isValid)
        for field in ["username", "password"] { r = request(); r.field = field; XCTAssertTrue(r.isValid) }
        r = request(); r.field = "code"; XCTAssertFalse(r.isValid)
        for mode in ["code", "new-password", "save"] {
            r = request(); r.mode = mode; r.field = "password"; XCTAssertFalse(r.isValid, mode)
            r.field = nil; r.showAll = true; XCTAssertFalse(r.isValid, mode)
        }
        for action in ["status", "select", "continue", "commit", "remember-username"] {
            r = request(action); r.field = "password"; XCTAssertFalse(r.isValid, action)
            r.field = nil; r.showAll = true; XCTAssertFalse(r.isValid, action)
        }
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
