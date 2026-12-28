import XCTest
import BitwardenSdk
@testable import Vault
@testable import VaultCore

@MainActor final class MacAutomaticSyncTests: XCTestCase {
    private static let itemID = "00000000-0000-0000-0000-000000000081"
    private var sdk: Client!
    private var revisionAtFirstRead: UUID?
    private var directory: URL!
    private var recovery: VaultWriteRecovery!
    private var disk: EncryptedVault?
    private var vault: VaultSession!
    private var persisted = 0
    private var cacheReads = 0
    private var server: Data!
    private var revision: Int64 = 1
    private var reads = 0
    private var refreshes = 0
    private var notifications: NotificationFixture!
    private var coordinator: MacVaultCoordinator?

    override func setUp() async throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        recovery = VaultWriteRecovery(directory: directory)
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        client.kmStateBridge().registerBridgeImpl(bridgeImpl: InMemoryStateBridge())
        let kdf = Kdf.pbkdf2(iterations: 100_000)
        try await client.crypto().initializeUserCrypto(req: InitUserCryptoRequest(
            userId: "00000000-0000-0000-0000-000000000001", kdfParams: kdf, email: TEST_EMAIL,
            accountCryptographicState: .v1(privateKey: PRIVATE_KEY), method: .masterPasswordUnlock(password: TEST_PASSWORD,
                masterPasswordUnlock: MasterPasswordUnlockData(kdf: kdf, masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY, salt: TEST_EMAIL)), upgradeToken: nil))
        sdk = client
        let draft = LoginDraft(name: "Public sync fixture", username: "public", password: "public-password",
            websites: "https://example.com", totp: "JBSWY3DPEHPK3PXP")
        let bytes = try await LoginDraft.payload(raw: nil, draft: draft, client: client)
        var cipher = try JSONSerialization.jsonObject(with: bytes) as! [String: Any]
        cipher["id"] = Self.itemID; cipher["revisionDate"] = "2026-10-12T00:00:00Z"
        server = try JSONSerialization.data(withJSONObject: ["profile": ["id": "00000000-0000-0000-0000-000000000001"], "ciphers": [cipher]])
        disk = cache(server)
        notifications = NotificationFixture()
        vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: recovery,
            apiFactory: { try VaultAPI(server: $0, protocolClasses: [BackgroundSyncProtocol.self]) }, loadCache: { self.cacheReads += 1; return self.disk },
            persistCache: { self.disk = $0; self.persisted += 1 }, refreshToken: { "public-refresh" }, notificationFactory: { self.notifications }, localPreferences: nil)
        let key = try await client.crypto().getUserEncryptionKey()
        vault.biometricEnabled = true
        vault.readUnlockKey = { _, _, evaluation in
            evaluation(true)
            defer { evaluation(false) }
            return key
        }
        BackgroundSyncProtocol.handler = { [self] request in
            if request.url?.path == "/identity/connect/token" {
                refreshes += 1; return (200, Data(#"{"access_token":"public-token"}"#.utf8))
            }
            if request.url?.path == "/api/accounts/revision-date" { return (200, Data(String(revision).utf8)) }
            if reads == 0 { revisionAtFirstRead = vault.authorizationGeneration }
            reads += 1; return (200, server)
        }
    }
    override func tearDown() async throws {
        coordinator = nil; vault.lock(); vault = nil; BackgroundSyncProtocol.handler = nil
        BackgroundSyncProtocol.pending = nil
        try FileManager.default.removeItem(at: directory)
    }
    private func cache(_ raw: Data) -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://offline.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: raw, syncedAt: .now)
    }
    private func changedServer() throws -> Data {
        var root = try JSONSerialization.jsonObject(with: server!) as! [String: Any]
        var ciphers = root["ciphers"] as! [[String: Any]]
        ciphers[0]["favorite"] = true; ciphers[0]["revisionDate"] = "2026-10-12T01:00:00Z"
        root["ciphers"] = ciphers
        return try JSONSerialization.data(withJSONObject: root)
    }
    private func ownSync(interval: Duration = .milliseconds(40)) {
        coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: true,
            automaticSyncEnabled: true, automaticSyncInterval: interval)
    }

    private func eventually(_ condition: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async throws {
        let deadline = ContinuousClock.now + .seconds(5)
        while !condition() && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertTrue(condition(), file: file, line: line)
    }

    private func browser(_ mode: String, input: Pipe = Pipe(), noteActivity: @escaping @MainActor () -> Void = {}) throws -> (ChromeFillController, Pipe) {
        let output = Pipe()
        addTeardownBlock { try? output.fileHandleForReading.close() }
        let controller = ChromeFillController(connection: .chromeFixture, history: AccessHistory(defaults: nil),
            input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault,
            noteActivity: noteActivity, presentWindow: { _ in }) {}
        controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com",
            mode: mode, recentItemID: nil, choose: true, allowUnlock: true)
        controller.canAuthenticate = { _ in true }
        let panel = AccessRequestPanel()
        panel.present = { [weak panel] _ in panel?.approval?.attached() }
        controller.authenticationPanel = panel
        if mode == "passkey-get" {
            let options = #"{"publicKey":{"userVerification":"required","rpId":"example.com","challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}}"#
            let state = ChromePanelState(windowID: 1, tabID: 2, revision: 1, left: 80, top: 50,
                width: 1000, height: 800, contentInset: 88, visible: true)
            controller.request?.passkeyOptions = options
            controller.request?.panel = state
            controller.browserRequest = try BrowserPasskeyRequest(url: "https://example.com", json: options, creating: false)
            controller.passkeyPanel.browserIsFrontmost = { _ in true }
            controller.passkeyPanel.update(state)
            controller.showWindow()
        }
        return (controller, output)
    }

    func testBrowserDisconnectDuringDecryptionPreservesApprovedUnlockUnlessLocked() async throws {
        for cause in ["biometric", "password", "panel", "lock", "revocation"] {
            let input = Pipe(), count = ActivityCounter()
            var notes = 0
            let (controller, output) = try browser("list-login", input: input) { notes += 1 }
            controller.beginActivity = count.begin
            vault.beginActivity = count.begin
            var resume: CheckedContinuation<Void, Never>?
            vault.unlockDecryptionStarted = { await withCheckedContinuation { resume = $0 } }
            if cause == "password" {
                vault.biometricEnabled = false
                controller.authenticationPanel.present = { [weak controller] _ in
                    controller?.activeApproval?.password = TEST_PASSWORD
                    controller?.activeApproval?.submitPassword()
                }
            } else { vault.biometricEnabled = true }
            try VaultLocalSocket.write(XCTUnwrap(controller.request), to: input.fileHandleForWriting)
            controller.start()
            try await eventually { resume != nil }
            XCTAssertEqual(count.active, 2)
            XCTAssertFalse(vault.isUnlocked)
            if cause == "panel" { controller.authenticationPanel.cancel() }
            else { try input.fileHandleForWriting.close() }
            try await eventually { controller.finished && count.active == 1 }
            if cause == "panel" { try input.fileHandleForWriting.close() }
            let reply = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
            XCTAssertEqual(reply.status, "cancelled")
            XCTAssertNil(reply.credential)
            XCTAssertNil(reply.suggestions)
            if cause == "lock" { vault.lock() }
            if cause == "revocation" { try VaultRevocations(directory: directory).revoke(XCTUnwrap(disk)) }
            resume?.resume()
            try await eventually { !self.vault.busy }
            let approved = ["biometric", "password", "panel"].contains(cause)
            XCTAssertEqual(vault.isUnlocked, approved, cause)
            XCTAssertEqual(notes, approved ? 1 : 0, cause)
            XCTAssertEqual(count.active, 0)
            if approved { XCTAssertTrue(vault.checkExternalStatus()) }
            vault.lock()
        }
    }

    func testAccountChangeStillStopsAnApprovedUnlockAfterDisconnect() async throws {
        let (controller, _) = try browser("login")
        var resume: CheckedContinuation<Void, Never>?
        vault.unlockDecryptionStarted = { await withCheckedContinuation { resume = $0 } }
        let browser = Task { await controller.unlock() }
        try await eventually { resume != nil }
        controller.finish()
        try VaultRevocations(directory: directory).save(.init())
        resume?.resume()
        await browser.value
        try await eventually { !self.vault.busy }
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertEqual(vault.syncIssue, .signInRequired)
    }

    func testBrowserDisconnectBeforeBiometricApprovalCancelsEvenALateRead() async throws {
        let input = Pipe(), count = ActivityCounter()
        let (controller, _) = try browser("list-login", input: input)
        let entered = expectation(description: "Biometric prompt pending")
        let release = DispatchSemaphore(value: 0)
        let key = try await sdk.crypto().getUserEncryptionKey()
        vault.readUnlockKey = { _, _, evaluation in
            evaluation(true)
            entered.fulfill()
            _ = release.wait(timeout: .now() + 5)
            evaluation(false)
            return key
        }
        controller.beginActivity = count.begin
        vault.beginActivity = count.begin
        try VaultLocalSocket.write(XCTUnwrap(controller.request), to: input.fileHandleForWriting)
        controller.start()
        await fulfillment(of: [entered], timeout: 2)
        let owner = try XCTUnwrap(controller.unlockRequest)
        try input.fileHandleForWriting.close()
        try await eventually { controller.finished }
        XCTAssertFalse(owner.isValid)
        release.signal()
        try await eventually { !self.vault.busy && count.active == 0 }
        XCTAssertFalse(vault.isUnlocked)
    }

    func testUnlockActivityEndsOnErrorAndTaskCancellation() async throws {
        let count = ActivityCounter()
        vault.beginActivity = count.begin
        let wrong = await vault.unlock(password: "wrong-public-password")
        XCTAssertFalse(wrong)
        XCTAssertEqual(count.active, 0)
        var resume: CheckedContinuation<Void, Never>?
        vault.unlockDecryptionStarted = { await withCheckedContinuation { resume = $0 } }
        let task = Task { await self.vault.unlock() }
        try await eventually { resume != nil }
        XCTAssertEqual(count.active, 1)
        task.cancel()
        resume?.resume()
        let unlocked = await task.value
        XCTAssertFalse(unlocked)
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertEqual(count.started, 2)
        XCTAssertEqual(count.active, 0)
    }

    func testBrowserRetriesUnreadableLaunchCacheBeforeChoosingCombinedUnlock() async throws {
        var readable = false
        let session = VaultSession(updatesAutoFillIndex: false, preferences: nil, recovery: recovery,
            loadCache: {
                guard readable else { throw CocoaError(.fileReadNoPermission) }
                return self.disk
            }, refreshToken: { nil }, localPreferences: nil)
        XCTAssertNil(session.cache)
        XCTAssertTrue(session.hasSavedVault)
        session.biometricEnabled = true
        session.readUnlockKey = vault.readUnlockKey
        readable = true
        let (controller, _) = try browser("login")
        controller.vault = session
        var sawPanel = false
        controller.canAuthenticate = { _ in sawPanel = true; return true }
        await controller.unlockIfAllowed(true)
        XCTAssertTrue(sawPanel)
        XCTAssertTrue(session.isUnlocked)
        controller.finish()
        session.lock()
        XCTAssertNotNil(session.cache)
        try VaultRevocations(directory: directory).revoke(XCTUnwrap(disk))
        session.checkRevocation()
        XCTAssertFalse(session.prepareUnlockCache())
        XCTAssertNil(session.cache)
        XCTAssertEqual(session.syncIssue, .signInRequired)
    }

    func testChromeServesCachedListWhileSyncIsPendingAndRejectsChangedSelection() async throws {
        let handler = BackgroundSyncProtocol.handler
        BackgroundSyncProtocol.handler = { request in
            if request.url?.path == "/api/sync" { return nil }
            return try handler?(request)
        }
        ownSync(interval: .seconds(60))
        let input = Pipe(), count = ActivityCounter()
        var unlockedAt: ContinuousClock.Instant?
        let (controller, output) = try browser("list-login", input: input) { unlockedAt = .now }
        defer { controller.finish() }
        controller.beginActivity = count.begin
        vault.beginActivity = count.begin
        let request = try XCTUnwrap(controller.request)
        try VaultLocalSocket.write(request, to: input.fileHandleForWriting)
        controller.start()
        try await eventually { controller.offerRevision != nil && count.active == 0 }
        XCTAssertLessThan(try XCTUnwrap(unlockedAt).duration(to: .now), .seconds(1))
        let list = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
        XCTAssertEqual(list.status, "suggestions")
        XCTAssertEqual(list.suggestions?.first?.id, Self.itemID)
        try await eventually { BackgroundSyncProtocol.pending != nil }
        XCTAssertTrue(vault.isSyncing)
        XCTAssertEqual(count.started, 2)
        XCTAssertEqual(count.active, 0, "Waiting for selection must allow App Nap")
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: server) as? [String: Any])
        var rows = try XCTUnwrap(root["ciphers"] as? [[String: Any]])
        var login = try XCTUnwrap(rows[0]["login"] as? [String: Any])
        login["password"] = rows[0]["name"]
        rows[0]["login"] = login
        root["ciphers"] = rows
        server = try JSONSerialization.data(withJSONObject: root)
        BackgroundSyncProtocol.handler = handler
        try XCTUnwrap(BackgroundSyncProtocol.pending).respond()
        try await eventually { self.persisted == 1 && !self.vault.isSyncing }
        XCTAssertFalse(controller.finished)
        let selection = ChromeFillRequest(version: 1, id: request.id, url: request.url, mode: "select",
            recentItemID: nil, choose: true, selectedItemID: Self.itemID)
        try VaultLocalSocket.write(selection, to: input.fileHandleForWriting)
        try await eventually { controller.finished }
        let result = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
        XCTAssertNil(result.credential)
        XCTAssertEqual(result.status, "cancelled")
        XCTAssertEqual(count.started, 3)
        XCTAssertEqual(count.active, 0)
        XCTAssertTrue(vault.isUnlocked)
    }

    func testSafariUnlockUsesTheFirstRefreshBeforeListing() async throws {
        ownSync(interval: .seconds(60))
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: server) as? [String: Any])
        root["ciphers"] = []
        server = try JSONSerialization.data(withJSONObject: root)
        let broker = SafariCredentialBroker(vault: vault)
        var request = SafariFillRequest(id: UUID().uuidString, action: "list", url: "https://example.com",
                                        tab: 7, document: UUID().uuidString)
        request.allowUnlock = true
        let list = await broker.handle(request)
        XCTAssertEqual(persisted, 1)
        XCTAssertEqual(list.status, "suggestions")
        XCTAssertEqual(list.suggestions?.count, 0)
        broker.invalidate()
        XCTAssertFalse(vault.isUnlocked)
    }

    private func reserialize() throws {
        server = try JSONSerialization.data(withJSONObject: JSONSerialization.jsonObject(with: server),
                                            options: [.sortedKeys, .prettyPrinted])
    }

    func testLockedCodeOfferSurvivesFirstPollAndEquivalentRefresh() async throws {
        ownSync(interval: .seconds(60))
        let (controller, output) = try browser("code")
        defer { controller.finish() }
        await controller.unlock()
        try await eventually { self.persisted == 1 && !self.vault.isSyncing }
        XCTAssertEqual(persisted, 1)
        XCTAssertEqual(controller.offerRevision, revisionAtFirstRead)
        try reserialize()
        revision += 1
        await vault.sync(automatic: true)
        XCTAssertEqual(persisted, 2)
        XCTAssertEqual(vault.authorizationGeneration, revisionAtFirstRead)
        XCTAssertFalse(controller.finished)
        controller.fill(try XCTUnwrap(vault.items.first))
        try await eventually { controller.finished }
        guard controller.finished else { return }
        let result = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
        XCTAssertEqual(result.status, "ok")
        XCTAssertEqual(result.credential?.code?.count, 6)
        XCTAssertTrue(vault.isUnlocked)
    }

    func testSameRevisionMutationsCancelActiveOffers() async throws {
        typealias Object = [String: Any]
        let prepared = try await preparedPasskey()
        let login = try XCTUnwrap(JSONSerialization.jsonObject(with: prepared.payload) as? Object)
        let key = SSHKeyDraft(name: "Public key", replacement: try sdk.ssh().generateSshKey(keyAlgorithm: .ed25519))
        let payload = try await SSHKeyDraft.payload(raw: nil, draft: key, client: sdk)
        var ssh = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? Object)
        ssh["id"] = UUID().uuidString
        ssh["revisionDate"] = login["revisionDate"]
        var original = try XCTUnwrap(JSONSerialization.jsonObject(with: server) as? Object)
        original["ciphers"] = [login, ssh]
        original["collections"] = [["id": "public", "organizationId": "org", "name": "public", "hidePasswords": false]]
        let baseline = try JSONSerialization.data(withJSONObject: original)
        server = baseline
        disk = cache(baseline)
        ownSync(interval: .seconds(60))
        await vault.unlock(password: TEST_PASSWORD)
        try await eventually { self.persisted == 1 && !self.vault.isSyncing }
        for field in ["username", "password", "totp", "uri", "passkey", "ssh", "reprompt", "viewPassword",
                      "permissions", "hidePasswords", "deletedDate", "remove", "attachments", "revisionDate"] {
            var root = original, row = login, keyRow = ssh
            var fields = try XCTUnwrap(row["login"] as? Object)
            let replacement = try XCTUnwrap(row["name"] as? String)
            switch field {
            case "username", "password", "totp": fields[field] = replacement
            case "uri":
                var uris = try XCTUnwrap(fields["uris"] as? [Object])
                uris[0]["uri"] = replacement
                fields["uris"] = uris
            case "passkey":
                var keys = try XCTUnwrap(fields["fido2Credentials"] as? [Object])
                keys[0]["keyValue"] = replacement
                fields["fido2Credentials"] = keys
            case "ssh":
                var value = try XCTUnwrap(ssh["sshKey"] as? Object)
                value["privateKey"] = ssh["name"]
                keyRow["sshKey"] = value
            case "reprompt": row[field] = 1
            case "viewPassword": row[field] = false
            case "permissions": row[field] = ["delete": false, "restore": false]
            case "hidePasswords":
                var collections = try XCTUnwrap(root["collections"] as? [Object])
                collections[0][field] = true
                root["collections"] = collections
            case "deletedDate", "revisionDate": row[field] = "2026-10-13T00:00:00Z"
            case "attachments": row[field] = [["id": "file", "fileName": replacement]]
            default: break
            }
            row["login"] = fields
            root["ciphers"] = field == "remove" ? [ssh] : [row, keyRow]
            let (controller, output) = try browser("login")
            await controller.unlock()
            let reviewed = try XCTUnwrap(vault.items.first { $0.isLogin })
            let offered = vault.authorizationGeneration
            XCTAssertEqual(controller.offerRevision, offered, field)
            server = try JSONSerialization.data(withJSONObject: root)
            let outcome = await vault.sync(automatic: true, force: true)
            XCTAssertEqual(outcome, .adopted, field)
            XCTAssertEqual(vault.authorizationGeneration, offered, field)
            // Mutation of a different SSH key or unrelated collection cannot
            // revoke the login. Revision dates alone do not describe secrets.
            let unrelated = ["ssh", "hidePasswords", "revisionDate"].contains(field)
            controller.fill(reviewed)
            try await eventually { controller.finished }
            guard controller.finished else { controller.finish(); return }
            let reply = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
            XCTAssertEqual(reply.status, unrelated ? "ok" : "cancelled", field)
            if !unrelated { XCTAssertNil(reply.credential, field) }
            XCTAssertTrue(vault.isUnlocked, field)
            server = baseline
            await vault.sync(automatic: true, force: true)
        }
    }

    private func checkInvalidation(_ change: () async throws -> Void) async throws {
        ownSync(interval: .seconds(60))
        let (controller, _) = try browser("login")
        await controller.unlock()
        try await eventually { self.persisted == 1 && !self.vault.isSyncing }
        let offered = vault.authorizationGeneration
        XCTAssertEqual(controller.offerRevision, offered)
        try await change()
        vault.checkForDurableChanges()
        try await eventually { controller.finished }
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertNotEqual(vault.authorizationGeneration, offered)
        XCTAssertFalse(vault.canReleaseCredentials())
    }

    func testRevocationCancelsBrowserOffer() async throws {
        try await checkInvalidation {
            try VaultRevocations(directory: directory).revoke(XCTUnwrap(disk))
        }
    }

    func testEpochChangeCancelsBrowserOffer() async throws {
        try await checkInvalidation { try VaultRevocations(directory: directory).save(.init()) }
    }

    func testRecoveryCancelsBrowserOffer() async throws {
        try await checkInvalidation { try recovery.mark() }
    }

    func testAccountChangeCancelsBrowserOffer() async throws {
        try await checkInvalidation {
            var root = try XCTUnwrap(JSONSerialization.jsonObject(with: server) as? [String: Any])
            root["profile"] = ["id": UUID().uuidString]
            server = try JSONSerialization.data(withJSONObject: root)
            await vault.sync()
        }
    }

    private func preparedPasskey() async throws -> PreparedPasskey {
        let request = PasskeyRegistrationRequest(rpID: "example.com", userName: "public", userHandle: Data([1, 2]),
            clientDataHash: Data(repeating: 7, count: 32), algorithms: [-7], excludedIDs: [])
        return try await PasskeyRegistration.prepare(client: sdk, request: request, existing: [],
            target: PasskeySaveTarget(raw: try XCTUnwrap(disk).cipherBytes(Self.itemID)), authorized: { true })
    }

    func testLockedPasskeySignsAcrossReserializedInitialAndIdenticalLaterPoll() async throws {
        let prepared = try await preparedPasskey()
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: server) as? [String: Any])
        root["ciphers"] = [try JSONSerialization.jsonObject(with: prepared.payload)]
        server = try JSONSerialization.data(withJSONObject: root)
        disk = cache(server)
        try reserialize()
        ownSync(interval: .seconds(60))
        let (controller, output) = try browser("passkey-get")
        defer { controller.finish() }
        controller.confirmDocument = { [weak self, weak controller] in
            guard let self else { return false }
            try? await self.eventually { self.persisted == 1 && !self.vault.isSyncing }
            XCTAssertEqual(self.persisted, 1)
            XCTAssertEqual(controller?.offerRevision, self.revisionAtFirstRead)
            self.server = self.disk?.sync
            self.revision += 1
            await self.vault.sync(automatic: true)
            XCTAssertEqual(self.persisted, 2)
            XCTAssertEqual(self.vault.authorizationGeneration, self.revisionAtFirstRead)
            return true
        }
        await controller.unlock()
        try await eventually { controller.finished }
        guard controller.finished else { return }
        let result = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
        XCTAssertEqual(result.status, "ok")
        let signed = try JSONSerialization.jsonObject(with: Data(XCTUnwrap(result.passkey).utf8)) as? [String: Any]
        XCTAssertEqual(signed?["rawId"] as? String, BrowserPasskeyRequest.encode(prepared.result.credentialId))
        XCTAssertTrue(vault.isUnlocked)
    }

    func testFavoriteAndUnrelatedItemSyncPreserveActiveLoginOffer() async throws {
        ownSync(interval: .seconds(60))
        let (controller, output) = try browser("login")
        await controller.unlock()
        try await eventually { self.persisted == 1 && !self.vault.isSyncing }
        let login = try XCTUnwrap(vault.items.first)
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: changedServer()) as? [String: Any])
        var rows = try XCTUnwrap(root["ciphers"] as? [[String: Any]])
        var other = rows[0]
        other["id"] = UUID().uuidString
        rows.insert(other, at: 0)
        root["ciphers"] = rows
        server = try JSONSerialization.data(withJSONObject: root)
        revision += 1
        await vault.sync(automatic: true)
        XCTAssertEqual(vault.items.count, 2)
        XCTAssertFalse(controller.finished)
        controller.fill(login)
        let reply = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
        XCTAssertEqual(reply.credential?.password, login.password)
        XCTAssertTrue(vault.isUnlocked)
    }

    func testReviewedLoginDeletionFailsClosedWithoutLockingDesktop() async throws {
        ownSync(interval: .seconds(60))
        let (controller, output) = try browser("login")
        await controller.unlock()
        try await eventually { self.persisted == 1 && !self.vault.isSyncing }
        let login = try XCTUnwrap(vault.items.first)
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: server) as? [String: Any])
        root["ciphers"] = []
        server = try JSONSerialization.data(withJSONObject: root)
        revision += 1
        await vault.sync(automatic: true)
        controller.fill(login)
        let reply = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
        XCTAssertEqual(reply.status, "cancelled")
        XCTAssertNil(reply.credential)
        XCTAssertTrue(vault.isUnlocked)
    }

    func testHealthChecksAndOptionalThumbnailsNeverReloadTheCache() async throws {
        await vault.unlock(password: TEST_PASSWORD)
        let (controller, _) = try browser("login")
        await controller.unlock()
        let baseline = cacheReads
        let icon = ChromeFillResponse(id: UUID().uuidString, status: "icon", iconItemID: Self.itemID, iconData: "YQ==")
        for _ in 0..<20 {
            XCTAssertTrue(vault.checkExternalStatus())
            XCTAssertTrue(controller.mayDeliver(icon))
        }
        XCTAssertEqual(cacheReads, baseline)
        XCTAssertTrue(vault.canReleaseCredentials())
        XCTAssertGreaterThan(cacheReads, baseline)
        try VaultRevocations(directory: directory).revoke(XCTUnwrap(disk))
        XCTAssertFalse(controller.mayDeliver(icon))
        XCTAssertFalse(vault.isUnlocked)
        controller.finish()
    }

    func testStalledSuggestionPublicationDoesNotHoldUnlockOrRecoveryLease() async throws {
        let suite = UUID().uuidString
        let preferences = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { preferences.removePersistentDomain(forName: suite) }
        let session = VaultSession(preferences: preferences, revokeSafariSession: {}, recovery: recovery,
                                   loadCache: { self.disk }, localPreferences: nil)
        var resume: CheckedContinuation<Bool, Never>?
        session.codeSuggestionsEnabled = { await withCheckedContinuation { resume = $0 } }
        session.replaceCodeSuggestions = { _ in XCTFail("Published after lock"); return "" }
        let task = Task { await session.unlock(password: TEST_PASSWORD) }
        try await eventually { resume != nil }
        XCTAssertFalse(session.busy)
        XCTAssertTrue(session.canReleaseCredentials())
        let lease = try recovery.acquire()
        lease.release()
        session.lock()
        resume?.resume(returning: true)
        let unlocked = await task.value
        XCTAssertTrue(unlocked)
    }

    func testSlowFavoriteRefreshPreservesOffer() async throws {
        let handler = BackgroundSyncProtocol.handler
        BackgroundSyncProtocol.handler = { request in
            if request.url?.path == "/api/sync" { return nil }
            return try handler?(request)
        }
        ownSync(interval: .seconds(60))
        let (controller, _) = try browser("login")
        await controller.unlock()
        try await eventually { BackgroundSyncProtocol.pending != nil }
        XCTAssertTrue(vault.isSyncing)
        XCTAssertEqual(controller.offerRevision, vault.authorizationGeneration)
        XCTAssertTrue(vault.isUnlocked)
        server = try changedServer()
        BackgroundSyncProtocol.handler = handler
        let pending = try XCTUnwrap(BackgroundSyncProtocol.pending)
        pending.respond()
        try await eventually { self.vault.items.first?.favorite == true }
        XCTAssertFalse(controller.finished)
        controller.finish()
        XCTAssertTrue(vault.isUnlocked)
    }

    func testLockDuringInitialRefreshCancelsCachedOffer() async throws {
        let handler = BackgroundSyncProtocol.handler
        BackgroundSyncProtocol.handler = { request in
            if request.url?.path == "/api/sync" { return nil }
            return try handler?(request)
        }
        ownSync()
        let (controller, _) = try browser("login")
        await controller.unlock()
        try await eventually { self.vault.isSyncing && BackgroundSyncProtocol.pending != nil }
        XCTAssertNotNil(controller.offerRevision)
        vault.lock()
        try await eventually { controller.finished }
        XCTAssertTrue(controller.finished)
        XCTAssertNil(controller.offerRevision)
        XCTAssertFalse(vault.isUnlocked)
    }

    func testDismissingOfflinePickerKeepsCompletedBrowserUnlock() async throws {
        BackgroundSyncProtocol.handler = { _ in throw URLError(.notConnectedToInternet) }
        ownSync()
        let (controller, _) = try browser("login")
        await controller.unlock()
        try await eventually { self.vault.syncIssue == .offline }
        XCTAssertEqual(controller.offerRevision, vault.authorizationGeneration)
        XCTAssertTrue(vault.isUnlocked)
        controller.finish()
        XCTAssertTrue(vault.isUnlocked)
    }

    // No MacContentView, hosting controller or NSWindow is ever constructed.
    func testPollingRunsWithoutAWindowAndStopsOnLock() async throws {
        ownSync()
        await vault.unlock(password: TEST_PASSWORD)
        try await eventually { self.reads == 1 && self.notifications.starts == 1 }
        server = try changedServer(); revision = 2
        try await eventually { self.vault.items.first?.favorite == true && self.persisted == 2 }
        vault.lock() // Includes locks originating inside VaultSession, not just the coordinator.
        XCTAssertTrue(notifications.closed)
        let stoppedReads = reads, stoppedStarts = notifications.starts
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertEqual(reads, stoppedReads); XCTAssertEqual(notifications.starts, stoppedStarts)
        XCTAssertFalse(vault.isUnlocked)
        await vault.unlock(password: TEST_PASSWORD)
        try await eventually { self.reads > stoppedReads && self.notifications.starts == stoppedStarts + 1 }
    }

    func testNotificationsRefreshWithoutAWindowAndLogoutStopsTheLoop() async throws {
        ownSync(interval: .seconds(60))
        await vault.unlock(password: TEST_PASSWORD)
        try await eventually { self.reads == 1 && self.notifications.starts == 1 }
        server = try changedServer() // Revision endpoint stays unchanged; only push can refresh now.
        await notifications.receive?(.refresh)
        try await eventually { self.vault.items.first?.favorite == true && self.persisted == 2 }
        await notifications.receive?(.logout)
        XCTAssertFalse(vault.isUnlocked); XCTAssertTrue(notifications.closed)
        XCTAssertEqual(vault.syncIssue, .signInRequired)
    }

    func testAlreadyUnlockedSessionStartsAndOwnerReleaseStopsSync() async throws {
        await vault.unlock(password: TEST_PASSWORD)
        ownSync()
        try await eventually { self.reads == 1 && self.notifications.starts == 1 }
        weak var owner = coordinator
        coordinator = nil
        XCTAssertNil(owner)
        try await eventually { self.notifications.closed }
        XCTAssertTrue(vault.isUnlocked)
        let stoppedReads = reads
        server = try changedServer(); revision = 2
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertEqual(reads, stoppedReads)
    }

    func testLockBeforeQueuedLoopStartsDoesNotStartAListener() async throws {
        await vault.unlock(password: TEST_PASSWORD)
        ownSync()
        vault.lock()
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(reads, 0); XCTAssertEqual(notifications.starts, 0)
        await vault.unlock(password: TEST_PASSWORD)
        try await eventually { self.reads == 1 && self.notifications.starts == 1 }
    }

    func testInjectedTestSessionDoesNotSyncByDefault() async throws {
        coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: true)
        await vault.unlock(password: TEST_PASSWORD)
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(reads, 0); XCTAssertEqual(notifications.starts, 0)
    }
}

private final class BackgroundSyncProtocol: URLProtocol, @unchecked Sendable {
    @MainActor static var handler: ((URLRequest) throws -> (Int, Data)?)?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let reference = FixtureProtocolReference(value: self)
        Task { @MainActor in reference.value.respond() }
    }
    @MainActor static weak var pending: BackgroundSyncProtocol?
    @MainActor func respond() {
        do {
            guard let (status, data) = try BackgroundSyncProtocol.handler?(request) else {
                BackgroundSyncProtocol.pending = self
                return
            }
            client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data); client?.urlProtocolDidFinishLoading(self)
        } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
}
