import BitwardenSdk
import XCTest
@testable import Vault
@testable import VaultCore

/// Both sessions use the same encrypted file, with independent decrypted items.
/// The writer uses the real sync commit path and a public fixture HTTP response.
@MainActor final class CredentialDeliveryFixture {
    let desktop: VaultSession
    let writer: VaultSession
    let probe = RecoveryProbe()
    let recovery: VaultWriteRecovery
    let cardID = UUID().uuidString
    let keyID = UUID().uuidString
    private let file: URL
    private let changed: Data

    init(_ test: XCTestCase, loginID: String, databaseID: String, keepLogin: Bool = false) async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        test.addTeardownBlock { @MainActor in
            SyncProtocol.handler = nil
            try FileManager.default.removeItem(at: directory)
        }
        let file = directory.appendingPathComponent("vault-v1.json")
        self.file = file
        let recovery = probe.observing(.init(directory: directory))
        self.recovery = recovery
        let user = "00000000-0000-0000-0000-000000000001"
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(userId: user, kdfParams: kdf,
            email: TEST_EMAIL, accountCryptographicState: .v1(privateKey: PRIVATE_KEY),
            method: .masterPasswordUnlock(password: TEST_PASSWORD, masterPasswordUnlock: MasterPasswordUnlockData(
                kdf: kdf, masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        let login = LoginDraft(name: "Public login", username: "public", password: "public-password",
            websites: "https://example.com", totp: "JBSWY3DPEHPK3PXP")
        var database = RecordDraft(kind: .secureNote)
        database.name = "Public database"
        database.database = DatabaseConnection(driver: "mysql", host: "db.invalid", port: 3306,
            database: "public", username: "reader", password: "public-db-password", tls: "required")
        var card = RecordDraft(kind: .card)
        card.name = "Public card"
        card.values = ["number": "4111111111111111", "expMonth": "12", "expYear": "30", "code": "123"]
        let key = SSHKeyDraft(name: "Public SSH", replacement: try client.ssh().generateSshKey(keyAlgorithm: .ed25519))
        func row(_ id: String, _ payload: Data) throws -> [String: Any] {
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
            object["id"] = id
            object["revisionDate"] = "2026-10-12T00:00:00Z"
            return object
        }
        func snapshot(_ rows: [[String: Any]]) throws -> Data {
            try JSONSerialization.data(withJSONObject: ["profile": ["id": user], "ciphers": rows])
        }
        var original = try await row(loginID, LoginDraft.payload(raw: nil, draft: login, client: client))
        let rows = try await [
            original,
            row(databaseID, RecordDraft.payload(raw: nil, draft: database, client: client)),
            row(cardID, RecordDraft.payload(raw: nil, draft: card, client: client)),
            row(keyID, SSHKeyDraft.payload(raw: nil, draft: key, client: client))
        ]
        let cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: try snapshot(rows), syncedAt: .now)
        try VaultStorage.save(cache, to: file)
        if !keepLogin { original["reprompt"] = 1 }
        changed = try snapshot([original])
        var token: String?
        let credentials = VaultCredentials(read: { token }, save: { token = $0 }, delete: { _ in token = nil }, deleteCache: {})
        try credentials.store("public-refresh", for: cache)
        func session() -> VaultSession {
            VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
                apiFactory: { try VaultAPI(server: $0, protocolClasses: [SyncProtocol.self]) },
                loadCache: { try VaultStorage.loadSharedWithoutMigration(from: file) },
                persistCache: { try VaultStorage.save($0, to: file) }, credentials: credentials, localPreferences: nil)
        }
        desktop = session()
        writer = session()
        await desktop.unlock(password: TEST_PASSWORD)
        await writer.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(desktop.canReleaseCredentials())
        XCTAssertTrue(writer.canReleaseCredentials())
        XCTAssertEqual(desktop.items.count, 4)
    }

    func refreshEquivalent() async {
        let before = desktop.accessRevision
        let payload = desktop.cache!.sync
        SyncProtocol.handler = { request in
            if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            if request.url?.path == "/api/accounts/revision-date" { return (200, Data("1".utf8)) }
            let root = try JSONSerialization.jsonObject(with: payload)
            return (200, try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys, .prettyPrinted]))
        }
        let outcome = await desktop.sync(automatic: true, force: true)
        XCTAssertEqual(outcome, .adopted)
        XCTAssertEqual(desktop.accessRevision, before)
        XCTAssertTrue(desktop.canReleaseCredentials())
    }

    func commit() async {
        SyncProtocol.handler = { [changed] request in
            if request.url?.path == "/identity/connect/token" { return (200, Data(#"{"access_token":"public-token"}"#.utf8)) }
            XCTAssertEqual(request.url?.path, "/api/sync")
            return (200, changed)
        }
        await writer.sync()
        XCTAssertNil(writer.syncIssue)
        XCTAssertEqual(try VaultStorage.loadSharedWithoutMigration(from: file)?.sync, changed)
        XCTAssertTrue(writer.canReleaseCredentials())
        XCTAssertTrue(desktop.isUnlocked)
        XCTAssertEqual(desktop.items.count, 4)
        XCTAssertFalse(desktop.canReleaseCredentials())
    }
}

@MainActor final class CredentialDeliveryTests: XCTestCase {
    let loginID = UUID().uuidString

    private func chrome(_ vault: VaultSession, mode: String) -> (ChromeFillController, Pipe) {
        let input = Pipe(), output = Pipe()
        let controller = ChromeFillController(connection: .chromeFixture, history: AccessHistory(defaults: nil),
            input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault,
            noteActivity: {}, presentWindow: { _ in }) {}
        controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com",
            mode: mode, recentItemID: nil, choose: true)
        return (controller, output)
    }

    func testEquivalentSyncPreservesChromeSafariAndSSHApproval() async throws {
        let fixture = try await CredentialDeliveryFixture(self, loginID: loginID, databaseID: UUID().uuidString)
        let vault = fixture.desktop
        let (controller, output) = chrome(vault, mode: "login")
        await controller.unlock()
        let login = try XCTUnwrap(vault.items.first { $0.id == loginID })
        let broker = SafariCredentialBroker(vault: vault)
        var request = SafariFillRequest(id: UUID().uuidString, action: "list", url: "https://example.com",
                                        tab: 7, document: UUID().uuidString)
        let list = await broker.handle(request)
        XCTAssertEqual(list.status, "suggestions")
        request.action = "select"
        request.token = list.token
        request.itemID = try XCTUnwrap(list.suggestions?.first?.id)

        let agent = MacSSHAgent(), panel = AccessRequestPanel()
        agent.session = vault
        agent.history = AccessHistory(defaults: nil)
        agent.panel = panel
        panel.present = { [weak panel] _ in panel?.approval?.attached() }
        agent.requester = { _ in AccessRequester(name: "Terminal") }
        agent.canAuthenticate = { _ in true }
        vault.biometricEnabled = true
        agent.confirm = { _, _ in await fixture.refreshEquivalent(); return true }
        let signing = NativeSSHAgent.Request(id: 1, kind: "sign", cipher_id: fixture.keyID, process: "ssh", forwarding: false)
        let approved = await agent.handle(signing)
        XCTAssertTrue(approved)
        let selected = await broker.handle(request)
        XCTAssertEqual(selected.credential?.password, login.password)
        XCTAssertEqual(controller.offerRevision, vault.authorizationGeneration)
        controller.fill(login)
        XCTAssertTrue(controller.finished)
        guard controller.finished else { controller.finish(); return }
        let reply = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
        XCTAssertEqual(reply.credential?.password, login.password)
    }

    func testChromeLoginCodeCardAndEncodedSocketResponseRejectNewSnapshot() async throws {
        let fixture = try await CredentialDeliveryFixture(self, loginID: loginID, databaseID: UUID().uuidString)
        let vault = fixture.desktop
        let login = try XCTUnwrap(vault.items.first { $0.id == loginID })
        let card = try XCTUnwrap(vault.items.first { $0.id == fixture.cardID })
        var offers: [(ChromeFillController, Pipe, VaultItem)] = []
        for mode in ["login", "code", "card"] {
            let (controller, output) = chrome(vault, mode: mode)
            await controller.unlock()
            XCTAssertEqual(controller.offerRevision, vault.authorizationGeneration)
            offers.append((controller, output, mode == "card" ? card : login))
        }
        let (queued, socket) = chrome(vault, mode: "login")
        let response = ChromeFillResponse(id: loginID, status: "ok", credential: .init(mode: "login", password: login.password))
        await fixture.commit()
        for (controller, output, item) in offers {
            controller.fill(item)
            XCTAssertTrue(controller.finished)
            let reply = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
            XCTAssertEqual(reply.status, "cancelled")
            XCTAssertNil(reply.credential)
        }
        XCTAssertFalse(queued.write(response))
        queued.finish()
        let reply = try VaultLocalSocket.read(ChromeFillResponse.self, from: socket.fileHandleForReading)
        XCTAssertEqual(reply.status, "cancelled")
        XCTAssertNil(reply.credential)
    }

    func testChromePreservesReviewedLoginAfterRemovingUnrelatedItems() async throws {
        let fixture = try await CredentialDeliveryFixture(self, loginID: loginID, databaseID: UUID().uuidString, keepLogin: true)
        let vault = fixture.desktop
        let (controller, output) = chrome(vault, mode: "login")
        await controller.unlock()
        let original = try XCTUnwrap(vault.items.first { $0.id == loginID })
        await fixture.commit()
        try await vault.refreshProviderCache()
        XCTAssertTrue(vault.canReleaseCredentials())
        let current = try XCTUnwrap(vault.items.first)
        XCTAssertEqual(current.id, original.id)
        XCTAssertFalse(current.requiresMasterPassword)
        controller.fill(original)
        XCTAssertTrue(controller.finished)
        XCTAssertEqual(try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading).credential?.password, current.password)
        let (fresh, stream) = chrome(vault, mode: "login")
        await fresh.unlock()
        fresh.fill(current)
        XCTAssertEqual(try VaultLocalSocket.read(ChromeFillResponse.self, from: stream.fileHandleForReading).credential?.password,
                       current.password)
    }

    func testChromeSharedMatchDoesNotSuppressPersonalPasswordSave() async throws {
        let fixture = try await CredentialDeliveryFixture(self, loginID: loginID, databaseID: UUID().uuidString)
        let vault = fixture.desktop
        let personal = try XCTUnwrap(vault.items.first { $0.id == loginID })
        var shared = personal
        shared.organizationID = UUID().uuidString
        shared.sharedEditable = true
        XCTAssertTrue(shared.canEdit)
        vault.items = [shared]
        let (controller, output) = chrome(vault, mode: "save-password")
        controller.request?.save = .init(username: "public", password: "public-password")
        await controller.unlock()
        XCTAssertFalse(controller.finished, "An identical shared password must still offer Save")
        XCTAssertTrue(controller.passwordSaveMatches.isEmpty)
        vault.items = [shared, personal]
        XCTAssertEqual(controller.passwordSaveMatches.map(\.organizationID), [nil])
        controller.finish()
        _ = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
    }

    func testChromePasswordUpdateRejectsStaleFileAndEarlierReviewAfterAdoption() async throws {
        let fixture = try await CredentialDeliveryFixture(self, loginID: loginID, databaseID: UUID().uuidString, keepLogin: true)
        let vault = fixture.desktop
        let login = try XCTUnwrap(vault.items.first { $0.id == loginID })
        let choice = PasswordSaveChoice(accessRevision: vault.accessRevision, item: login)
        let (offered, output) = chrome(vault, mode: "save-password")
        offered.request?.save = .init(username: "public", password: "changed-public")
        await offered.unlock()
        XCTAssertFalse(offered.finished)
        await fixture.commit()

        let (stale, stream) = chrome(vault, mode: "save-password")
        stale.request?.save = .init(username: "public", password: "public-password")
        await stale.unlock()
        guard stale.finished else { stale.finish(); return XCTFail("Stale save prompt remained open") }
        XCTAssertEqual(try VaultLocalSocket.read(ChromeFillResponse.self, from: stream.fileHandleForReading).status, "cancelled")

        try await vault.refreshProviderCache()
        XCTAssertTrue(vault.canReleaseCredentials())
        XCTAssertEqual(vault.items.first?.cipherRevision, choice.reviewed?.revisionDate)
        SyncProtocol.handler = { _ in XCTFail("An old review must not start a save"); return (400, Data()) }
        offered.savePassword(choice)
        await offered.operationTask?.value
        XCTAssertNotNil(offered.message)
        XCTAssertEqual(vault.items.first?.password, "public-password")
        offered.finish()
        XCTAssertEqual(try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading).status, "cancelled")
    }

    func testProviderSocketRefusesPreparedReplyWhenSnapshotChanges() async throws {
        let fixture = try await CredentialDeliveryFixture(self, loginID: loginID, databaseID: UUID().uuidString, keepLogin: true)
        let vault = fixture.desktop
        let value = SafariFillResponse(id: loginID, status: "ok", credential: .init(mode: "login", password: "public"))
        let queued = LocalSocketListener.Reply(value: value, requiring: vault) { _ in }
        let pipe = Pipe()
        await fixture.commit()
        for adopted in [false, true] {
            if adopted { try await vault.refreshProviderCache() }
            do {
                try await queued.write(to: pipe.fileHandleForWriting)
                XCTFail("Stale provider response reached the socket")
            } catch is CancellationError {}
        }
        try pipe.fileHandleForWriting.close()
        XCTAssertTrue(pipe.fileHandleForReading.readDataToEndOfFile().isEmpty)
    }

    func testMacReleasesRefusePendingAndIndeterminateRecovery() async throws {
        let fixture = try await CredentialDeliveryFixture(self, loginID: loginID, databaseID: UUID().uuidString)
        let vault = fixture.desktop
        let item = try XCTUnwrap(vault.items.first { $0.id == loginID })
        let signing = NativeSSHAgent.Request(id: 1, kind: "sign", cipher_id: fixture.keyID, process: "ssh", forwarding: false)
        for denied in [true, false] {
            let (controller, output) = chrome(vault, mode: "login")
            await controller.unlock()
            if denied { fixture.probe.denied.withLock { $0 = true } }
            else { try fixture.recovery.mark() }
            controller.fill(item)
            XCTAssertTrue(controller.finished)
            XCTAssertNil(try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading).credential)
            XCTAssertFalse(MacSSHAgent.permitsSigning(signing, vault: vault))
            fixture.probe.denied.withLock { $0 = false }
            try fixture.recovery.clear()
            XCTAssertTrue(MacSSHAgent.permitsSigning(signing, vault: vault))
            let (fresh, stream) = chrome(vault, mode: "login")
            await fresh.unlock()
            fresh.fill(item)
            XCTAssertEqual(try VaultLocalSocket.read(ChromeFillResponse.self, from: stream.fileHandleForReading).credential?.password, item.password)
        }
    }

    func testSSHKeyRemovalDuringApprovalRejectsSignature() async throws {
        let fixture = try await CredentialDeliveryFixture(self, loginID: loginID, databaseID: UUID().uuidString)
        let agent = MacSSHAgent(), panel = AccessRequestPanel()
        agent.session = fixture.desktop
        agent.history = AccessHistory(defaults: nil)
        agent.panel = panel
        panel.present = { _ in panel.approval?.attached() }
        agent.requester = { _ in AccessRequester(name: "Terminal") }
        agent.canAuthenticate = { _ in true }
        fixture.desktop.biometricEnabled = true
        agent.confirm = { _, _ in await fixture.commit(); return true }
        let signing = NativeSSHAgent.Request(id: 1, kind: "sign", cipher_id: fixture.keyID, process: "ssh", forwarding: false)
        XCTAssertTrue(MacSSHAgent.permitsSigning(signing, vault: fixture.desktop))
        let approved = await agent.handle(signing)
        XCTAssertFalse(approved)
        XCTAssertNil(panel.request)
        XCTAssertTrue(fixture.writer.sshKeys.isEmpty)
        XCTAssertFalse(MacSSHAgent.permitsSigning(signing, vault: fixture.desktop))
    }
}
