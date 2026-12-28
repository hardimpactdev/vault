import SwiftUI
import DesignKit
import BitwardenSdk
import XCTest
import XPC
@testable import Vault
@testable import VaultCore

@MainActor final class ConnectedAppsXPCTests: XCTestCase {
    typealias Frame = ConnectedAppsXPC.Frame
    private let itemID = UUID().uuidString
    private let databaseID = UUID().uuidString
    private let id = UUID().uuidString
    private let history = AccessHistory(defaults: nil)
    private lazy var coordinator = MacVaultCoordinator(vault: isolatedVaultSession(), defaults: nil)
    private var presentations = 0

    private func fixture(team: String = "9SVJ4SYB9B", signingID: String = "com.nckrtl.vault.mac",
                         enabled: Bool = true, populate: Bool = true, capabilities: Set<ConnectedAppCapability> = ConnectedApp.conn.permittedCapabilities)
        -> (ConnectedAppsXPC, ConnectedAppRegistry) {
        let app = ConnectedApp(id: "fixture", displayName: "Public fixture", signingIdentifier: signingID,
                               teamIdentifier: team, permittedCapabilities: capabilities, executionPolicy: .nativeTool)
        let registry = ConnectedAppRegistry(fixture: app)
        registry.setEnabled(enabled, for: app.id)
        if populate { populateItems(in: coordinator.vault) }
        let service = ConnectedAppsXPC(coordinator: coordinator, registry: registry, history: history,
                                       presentWindow: { [weak self] _ in self?.presentations += 1 })
        return (service, registry)
    }

    private func populateItems(in vault: VaultSession) {
        vault.isUnlocked = true
        let login = VaultItem(id: itemID, name: "Public login", username: "public", password: "public-password",
            notes: nil, uris: [LoginUriView(uri: "https://example.com", match: .host, uriChecksum: nil)],
            requiresMasterPassword: false, isLogin: true)
        var database = VaultItem(id: databaseID, name: "Public database", username: nil, password: nil,
                                 notes: nil, uris: [], requiresMasterPassword: false)
        database.database = DatabaseConnection(driver: "postgres", host: "127.0.0.1", port: 5432, database: "public",
            username: "public", password: "public-db-password", tls: "disabled")
        vault.items = [login, database]
    }

    private struct Empty: Codable {}
    @MainActor private final class Response {
        var complete = false
        var value: ChromeFillResponse?
    }

    private func open(_ endpoint: XPCEndpoint) throws -> XPCSession {
        let session = try XPCSession(endpoint: endpoint, options: .inactive)
        session.setPeerRequirement(try LightweightPeerAuth.xpcPeerRequirement(
            team: "9SVJ4SYB9B", signingID: "com.nckrtl.vault.mac", allowedCategories: .includingDevelopment))
        return session
    }

    private func send(_ json: String, on session: XPCSession) throws -> Response {
        let response = Response()
        session.setIncomingMessageHandler { (message: XPCReceivedMessage) -> (any Encodable)? in
            if message.expectsReply { return Empty() }
            let value = try? JSONDecoder().decode(ChromeFillResponse.self, from: message.decode(as: Frame.self).payload)
            Task { @MainActor in
                response.value = value
                response.complete = true
            }
            return nil
        }
        session.setCancellationHandler { _ in
            Task { @MainActor in response.complete = true }
        }
        try session.activate()
        try session.send(Frame(payload: Data(json.utf8)))
        return response
    }

    private func waitFor(_ condition: () -> Bool) async throws {
        // OTP release may wait through the three-second rollover margin.
        for _ in 0..<500 {
            if condition() { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        throw CocoaError(.coderValueNotFound)
    }

    private var credential: String {
        #"{"version":1,"id":"\#(id)","kind":"login","mode":"login-credential","url":"https://example.com","itemID":"\#(itemID)","field":"password"}"#
    }

    func testConsentAndPickerSurviveEquivalentSync() async throws {
        let storage = try await CredentialDeliveryFixture(self, loginID: itemID, databaseID: databaseID)
        coordinator = MacVaultCoordinator(vault: storage.desktop, defaults: nil)
        let (consent, _) = fixture(populate: false)
        defer { consent.stop() }
        let client = try open(consent.listen())
        defer { client.cancel(reason: "Done") }
        let result = try send(credential, on: client)
        try await waitFor { consent.requests.values.first?.confirmation != nil || result.complete }
        let controller = try XCTUnwrap(consent.requests.values.first)
        await storage.refreshEquivalent()
        XCTAssertNotNil(controller.confirmation)
        controller.confirmRelease()
        try await waitFor { result.complete }
        XCTAssertEqual(result.value?.credential?.password, "public-password")

        let registry = ConnectedAppRegistry()
        let service = ConnectedAppsXPC(coordinator: coordinator, registry: registry, history: history, presentWindow: { _ in })
        defer { service.stop() }
        try await pair(service, registry)
        let (session, response, pending) = try await picker(service, pickerJSON())
        defer { session.cancel(reason: "Done") }
        pending.choose(itemID)
        XCTAssertNotNil(pending.selection)
        await storage.refreshEquivalent()
        XCTAssertTrue(pending.mayDeliverInteractiveResult("ok"))
        pending.shareSelection(link: false)
        try await waitFor { response.complete }
        XCTAssertEqual(response.value?.credential?.password, "public-password")
    }

    func testShareOnceAndFinalXPCSendRejectAnotherSessionsCommit() async throws {
        let database = #"{"version":1,"id":"\#(id)","kind":"database","mode":"database-credential","itemID":"\#(databaseID)"}"#
        for field in ["username", "password", "otp", "database", "encoded"] {
            let storage = try await CredentialDeliveryFixture(self, loginID: itemID, databaseID: databaseID)
            coordinator = MacVaultCoordinator(vault: storage.desktop, defaults: nil)
            let (service, _) = fixture(populate: false)
            defer { service.stop() }
            let session = try open(service.listen())
            defer { session.cancel(reason: "Done") }
            let json = field == "database" ? database : credential.replacingOccurrences(of: "password",
                with: field == "encoded" ? "password" : field)
            let result = try send(json, on: session)
            try await waitFor { service.requests.values.first?.confirmation != nil || result.complete }
            let controller = try XCTUnwrap(service.requests.values.first)
            XCTAssertNotNil(controller.confirmation)
            await storage.commit()
            if field == "encoded" {
                // Bypass the approval check to isolate delivery of a prepared payload.
                controller.finish(response: .init(id: id, status: "ok", credential: .init(mode: "password", password: "public-password")))
            } else { controller.confirmRelease() }
            try await waitFor { result.complete }
            XCTAssertTrue(controller.finished, field)
            XCTAssertNil(controller.confirmation)
            XCTAssertNil(result.value?.credential, field)
            XCTAssertNil(result.value?.database, field)
            XCTAssertNotEqual(history.entries.first?.outcome, .allowed)
        }
    }

    func testSnapshotCheckCancelsConsentAndAdoptionRequiresFreshApproval() async throws {
        let storage = try await CredentialDeliveryFixture(self, loginID: itemID, databaseID: databaseID, keepLogin: true)
        coordinator = MacVaultCoordinator(vault: storage.desktop, defaults: nil)
        let (service, _) = fixture(populate: false)
        defer { service.stop() }
        let endpoint = try service.listen()
        let first = try open(endpoint)
        defer { first.cancel(reason: "Done") }
        let stale = try send(credential, on: first)
        try await waitFor { service.requests.values.first?.confirmation != nil || stale.complete }
        let pending = try XCTUnwrap(service.requests.values.first)
        await storage.commit()
        storage.desktop.checkRevocation()
        try await waitFor { stale.complete }
        XCTAssertTrue(pending.finished)
        XCTAssertNil(pending.confirmation)
        XCTAssertNil(stale.value?.credential)

        XCTAssertFalse(storage.desktop.isUnlocked)
        XCTAssertTrue(storage.desktop.items.isEmpty)
        let reopened = await storage.desktop.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(reopened)
        XCTAssertEqual(storage.desktop.items.map(\.id), [itemID])
        pending.confirmRelease()
        XCTAssertNotEqual(history.entries.first?.outcome, .allowed)
        let second = try open(endpoint)
        defer { second.cancel(reason: "Done") }
        let fresh = try send(credential, on: second)
        try await waitFor { service.requests.values.first?.confirmation != nil || fresh.complete }
        let current = try XCTUnwrap(service.requests.values.first)
        XCTAssertFalse(fresh.complete)
        current.confirmRelease()
        try await waitFor { fresh.complete }
        XCTAssertEqual(fresh.value?.credential?.password, "public-password")
    }

    func testUnconfirmedWriteOrUnreadableMarkerCancelsShareOnce() async throws {
        let storage = try await CredentialDeliveryFixture(self, loginID: itemID, databaseID: databaseID)
        coordinator = MacVaultCoordinator(vault: storage.desktop, defaults: nil)
        let (service, _) = fixture(populate: false)
        defer { service.stop() }
        for state in ["denied", "pending", "clear"] {
            let session = try open(service.listen())
            defer { session.cancel(reason: "Done") }
            let result = try send(credential, on: session)
            try await waitFor { service.requests.values.first?.confirmation != nil || result.complete }
            let controller = try XCTUnwrap(service.requests.values.first)
            if state == "denied" { storage.probe.denied.withLock { $0 = true } }
            if state == "pending" { try storage.recovery.mark() }
            controller.confirmRelease()
            try await waitFor { result.complete }
            XCTAssertNil(controller.confirmation)
            XCTAssertEqual(result.value?.credential?.password, state == "clear" ? "public-password" : nil)
            storage.probe.denied.withLock { $0 = false }
            try storage.recovery.clear()
        }
    }

    func testOneShareBindsSignerGrantRequestAndConnectionWithoutResettingIdleLock() async throws {
        let (service, registry) = fixture()
        defer { service.stop() }
        coordinator.policy = .fiveMinutes
        coordinator.activity(now: Date.now.addingTimeInterval(-299))
        let session = try open(service.listen())
        defer { session.cancel(reason: "Done") }
        let result = try send(credential, on: session)
        try await waitFor { service.requests.values.first?.confirmation != nil || result.complete }
        let controller = try XCTUnwrap(service.requests.values.first)
        let offer = try XCTUnwrap(controller.confirmation)
        XCTAssertEqual(presentations, 1)
        XCTAssertFalse(result.complete)
        XCTAssertEqual(offer.connectionID, controller.connection.id)
        XCTAssertEqual(offer.generation, registry.apps[0].authorizationGeneration)
        XCTAssertEqual(offer.requestID, id)
        XCTAssertEqual(offer.capability, .loginRelease)
        guard case .xpc(let app, let signer) = controller.connection.verifiedIdentity,
              case .connectedApp(app) = controller.connection.transportRole,
              case .externalApp = controller.connection.allowedProtocol else { return XCTFail() }
        XCTAssertEqual(signer.signingIdentifier, app.signingIdentifier)
        XCTAssertEqual(controller.connection.grantedCapabilities, app.permittedCapabilities)
        controller.confirmRelease()
        controller.confirmRelease()
        try await waitFor { result.complete }
        XCTAssertEqual(result.value?.credential?.password, "public-password")
        XCTAssertEqual(result.value?.id, id)
        XCTAssertEqual(history.entries.map(\.outcome), [.allowed])
        XCTAssertTrue(service.requests.isEmpty)
        coordinator.checkTimeout(now: Date.now.addingTimeInterval(2))
        XCTAssertFalse(coordinator.vault.isUnlocked)
    }

    func testDatabaseReleaseRechecksItemAndReturnsOnlyOneApprovedSecret() async throws {
        for changed in [true, false] {
            let (service, _) = fixture(capabilities: [.databaseRelease])
            defer { service.stop() }
            let session = try open(service.listen())
            defer { session.cancel(reason: "Done") }
            let json = #"{"version":1,"id":"\#(id)","kind":"database","mode":"database-credential","itemID":"\#(databaseID)"}"#
            let result = try send(json, on: session)
            try await waitFor { service.requests.values.first?.confirmation != nil || result.complete }
            let controller = try XCTUnwrap(service.requests.values.first)
            XCTAssertEqual(controller.confirmation?.destination, "127.0.0.1:5432/public")
            if changed { coordinator.vault.items = [] }
            controller.confirmRelease()
            try await waitFor { result.complete }
            XCTAssertEqual(result.value?.database?.password, changed ? nil : "public-db-password")
            XCTAssertEqual(history.entries.first?.outcome, changed ? .cancelled : .allowed)
        }
    }

    func testReleaseSessionGateRejectsDevelopmentHostBeforeMessageDispatch() async throws {
        let (service, _) = fixture()
        defer { service.stop() }
        let session = try open(service.listen(categories: .release))
        defer { session.cancel(reason: "Done") }
        let result = try send(credential, on: session)
        try await waitFor { result.complete }
        XCTAssertNil(result.value)
        XCTAssertTrue(service.requests.isEmpty)
        XCTAssertTrue(history.entries.isEmpty)
        XCTAssertEqual(presentations, 0)
    }

    func testLockDuringIdentityCheckRejectsLateChallengeReply() async throws {
        try await checkCancelledHandshake { coordinator.lock() }
    }

    func testAccountRevocationDuringIdentityCheckRejectsLateChallengeReply() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let cache = EncryptedVault(version: 1, server: "https://vault.invalid", email: "fixture@example.com",
            kdf: .init(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: "public", encryptedPrivateKey: "public", sync: Data(), syncedAt: .now)
        let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {},
            recovery: .init(directory: directory), loadCache: { cache }, persistCache: { _ in }, refreshToken: { nil }, localPreferences: nil)
        coordinator = MacVaultCoordinator(vault: vault, defaults: nil)
        try await checkCancelledHandshake {
            try VaultRevocations(directory: directory).revoke(cache)
            vault.checkRevocation()
            XCTAssertEqual(vault.syncIssue, .signInRequired)
        }
    }

    private func checkCancelledHandshake(_ revoke: () throws -> Void) async throws {
        let (service, _) = fixture()
        defer { service.stop() }
        let session = try open(service.listen())
        defer { session.cancel(reason: "Done") }
        let started = Response()
        let resume = DispatchSemaphore(value: 0)
        session.setIncomingMessageHandler { (message: XPCReceivedMessage) -> (any Encodable)? in
            guard message.expectsReply else { return nil }
            Task { @MainActor in started.complete = true }
            _ = resume.wait(timeout: .now() + 3)
            return Empty()
        }
        let cancelled = Response()
        session.setCancellationHandler { _ in Task { @MainActor in cancelled.complete = true } }
        try session.activate()
        try session.send(Frame(payload: Data(credential.utf8)))
        try await waitFor { started.complete }
        try revoke()
        resume.signal()
        try await waitFor { cancelled.complete }
        XCTAssertTrue(service.requests.isEmpty)
        XCTAssertTrue(history.entries.isEmpty)
        XCTAssertEqual(presentations, 0)
    }

    func testTypedMetadataAndPasskeyRequests() async throws {
        let (service, _) = fixture()
        defer { service.stop() }
        for (kind, mode, extra, status) in [
            ("database", "ping", "", "ready"), ("database", "status", "", "unlocked"),
            ("database", "list-database", "", "databases"),
            ("login", "list-login", #","url":"https://example.com""#, "suggestions"),
            ("passkey", "passkey-get", #","url":"https://example.com","options":"{}""#, "error"),
            ("passkey", "passkey-create", #","url":"https://example.com","options":"{}""#, "error")
        ] {
            let session = try open(service.listen())
            defer { session.cancel(reason: "Done") }
            let json = #"{"version":1,"id":"\#(id)","kind":"\#(kind)","mode":"\#(mode)"\#(extra)}"#
            let reply = try send(json, on: session)
            try await waitFor { reply.complete }
            XCTAssertEqual(reply.value?.status, status, mode)
            XCTAssertEqual(reply.value?.id, id)
            if status == "databases" {
                XCTAssertEqual(reply.value?.databases?.first?.id, databaseID)
                XCTAssertNil(reply.value?.databases?.first?.password)
            }
            if status == "suggestions" { XCTAssertEqual(reply.value?.suggestions?.first?.id, itemID) }
            if status == "error" { XCTAssertEqual(reply.value?.error, "NotSupportedError") }
        }
        XCTAssertEqual(presentations, 0)
    }

    func testWrongIdentityDisabledAndMissingCapabilityCannotAccessVault() async throws {
        for (service, _) in [fixture(team: "0000000000"), fixture(signingID: "dev.hardimpact.conn"),
                             fixture(enabled: false), fixture(capabilities: [.loginList])] {
            defer { service.stop() }
            let session = try open(service.listen())
            defer { session.cancel(reason: "Done") }
            let reply = try send(credential, on: session)
            try await waitFor { reply.complete }
            XCTAssertNil(reply.value?.credential)
            XCTAssertTrue(service.requests.isEmpty)
            XCTAssertEqual(presentations, 0)
        }
        XCTAssertFalse(history.entries.contains { $0.outcome == .allowed })
    }

    func testRejectsChromeProtocolOversizeAndReservedOperations() async throws {
        let (service, _) = fixture()
        defer { service.stop() }
        for json in [
            #"{"version":1,"id":"\#(id)","mode":"login","url":"https://example.com","choose":false,"allowUnlock":true}"#,
            #"{"version":1,"id":"\#(id)","kind":"login","mode":"pick-login"}"#,
            #"{"version":1,"id":"\#(id)","kind":"database","mode":"pick-database"}"#,
            #"{"version":1,"id":"\#(id)","kind":"pair","mode":"pair"}"#,
            credential + String(repeating: " ", count: ChromeFraming.limit)
        ] {
            let session = try open(service.listen())
            defer { session.cancel(reason: "Done") }
            let reply = try send(json, on: session)
            try await waitFor { reply.complete }
            XCTAssertNil(reply.value)
        }
        XCTAssertTrue(history.entries.isEmpty)
        XCTAssertEqual(presentations, 0)
    }

    func testDisconnectSecondMessageRevocationLockAndStopInvalidatePendingRelease() async throws {
        for action in ["disconnect", "second", "disable", "lock", "stop"] {
            let (service, registry) = fixture()
            defer { service.stop() }
            coordinator.policy = .fiveMinutes
            coordinator.activity(now: Date.now.addingTimeInterval(-299))
            let session = try open(service.listen())
            defer { if action != "disconnect" { session.cancel(reason: "Done") } }
            let reply = try send(credential, on: session)
            try await waitFor { service.requests.values.first?.confirmation != nil || reply.complete }
            let controller = try XCTUnwrap(service.requests.values.first)
            switch action {
            case "disconnect": session.cancel(reason: "Client quit")
            case "second": try session.send(Frame(payload: Data(credential.utf8)))
            case "disable":
                registry.setEnabled(false, for: "fixture")
                registry.setEnabled(true, for: "fixture")
            case "lock": coordinator.lock()
            default: service.stop()
            }
            try await waitFor { controller.finished && reply.complete }
            controller.confirmRelease()
            XCTAssertNil(controller.confirmation, action)
            XCTAssertNil(reply.value?.credential, action)
            XCTAssertTrue(service.requests.isEmpty, action)
            XCTAssertNotEqual(history.entries.first?.outcome, .allowed, action)
            coordinator.checkTimeout(now: Date.now.addingTimeInterval(2))
            XCTAssertFalse(coordinator.vault.isUnlocked, action)
        }
    }

    func testEachMessageRequiresTheExactTeamIdentifierPairAndCategory() async throws {
        let listener = XPCListener { request in
            request.accept { (message: XPCReceivedMessage) -> (any Encodable)? in
                func matches(_ team: String, _ id: String, _ categories: AllowedValidationCategories) -> Bool {
                    LightweightPeerAuth.verifyXPCMessageSender(message, team: team, signingID: id,
                                                                allowedCategories: categories)
                }
                return [matches("9SVJ4SYB9B", "com.nckrtl.vault.mac", .includingDevelopment),
                        matches("0000000000", "com.nckrtl.vault.mac", .includingDevelopment),
                        matches("9SVJ4SYB9B", "dev.hardimpact.conn", .includingDevelopment),
                        matches("9SVJ4SYB9B", "com.nckrtl.vault.mac", .release)]
            }
        }
        defer { listener.cancel() }
        let client = try open(listener.endpoint)
        try client.activate()
        defer { client.cancel(reason: "Done") }
        let matches: [Bool] = try await Task.detached { try client.sendSync(Empty()) }.value
        XCTAssertEqual(matches, [true, false, false, false])
    }

    func testDirectoryRequiresExactVaultPublisherAndForgetsItOnDisconnect() async throws {
        typealias Discovery = ConnectedAppsAgent.Discovery
        let directory = try await Task.detached { try ConnectedAppsAgent.Directory() }.value
        let listener = XPCListener { directory.accept($0) }
        defer { listener.cancel() }
        let (service, _) = fixture()
        defer { service.stop() }
        let endpoint = try service.listen()
        let publisher = try open(listener.endpoint)
        try publisher.activate()
        let accepted: Bool = try await Task.detached { try publisher.sendSync(Discovery(version: 1, endpoint: endpoint)) }.value
        XCTAssertTrue(accepted)
        let client = try open(listener.endpoint)
        defer { client.cancel(reason: "Done") }
        try client.activate()
        let result: Discovery = try await Task.detached { try client.sendSync(Discovery(version: 1, endpoint: nil)) }.value
        XCTAssertEqual(result.endpoint, endpoint)
        publisher.cancel(reason: "Quit")
        try await waitFor { !directory.online }
        let offline: Discovery = try await Task.detached { try client.sendSync(Discovery(version: 1, endpoint: nil)) }.value
        XCTAssertNil(offline.endpoint)
    }
}

extension ConnectedAppsXPCTests {
    private func cache(account: String = "00000000-0000-0000-0000-000000000001") -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: Data(#"{"profile":{"id":"\#(account)"},"ciphers":[]}"#.utf8), syncedAt: .now)
    }

    private func pairJSON(kind: String = "server", team: String = "9SVJ4SYB9B",
                          identifier: String = "com.nckrtl.vault.mac") -> String {
        """
        {"version":1,"id":"\(id)","kind":"pair","mode":"pair","displayName":"Example Tools",
         "signingIdentifier":"\(identifier)","teamIdentifier":"\(team)","clientKind":"\(kind)"}
        """
    }

    private func pickerJSON(database: Bool = false, extra: String = "") -> String {
        let kind = database ? "database" : "login"
        return """
        {"version":1,"id":"\(id)","kind":"\(kind)","mode":"pick-\(kind)",
         "context":"https://unverified.invalid/path --private-argument"\(extra)}
        """
    }

    private func pairingFixture(_ registry: ConnectedAppRegistry) async throws -> ConnectedAppsXPC {
        let vault = coordinator.vault
        vault.cache = cache()
        await vault.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked)
        let login = VaultItem(id: itemID, name: "Example login", username: "fixture-user", password: "fixture-secret",
            notes: "private-note", uris: [LoginUriView(uri: "https://example.com", match: .host, uriChecksum: nil)],
            requiresMasterPassword: false, totp: "JBSWY3DPEHPK3PXP", isLogin: true)
        let hidden = VaultItem(id: UUID().uuidString, name: "Reprompt", username: "fixture-user", password: "hidden",
            notes: nil, uris: [], requiresMasterPassword: true, isLogin: true)
        var database = VaultItem(id: databaseID, name: "Example database", username: nil, password: nil,
                                 notes: nil, uris: [], requiresMasterPassword: false)
        database.database = DatabaseConnection(driver: "postgres", host: "db.invalid", port: 5432, database: "public",
            username: "fixture-user", password: "db-secret", tls: "disabled", sshHost: "jump.invalid")
        var restricted = login
        restricted.canViewSecrets = false
        let request = ConnectedPickRequest(id: id, kind: "login", mode: "pick-login")
        XCTAssertFalse(request.eligible(restricted))
        vault.items = [login, database, hidden]
        XCTAssertFalse(ConnectedPickRequest(id: id, kind: "login", mode: "pick-login").eligible(hidden))
        return ConnectedAppsXPC(coordinator: coordinator, registry: registry, history: history,
                                presentWindow: { [weak self] _ in self?.presentations += 1 })
    }

    @discardableResult private func pair(_ service: ConnectedAppsXPC, _ registry: ConnectedAppRegistry,
                                         kind: String = "server", captures: Bool = false) async throws -> ConnectedApp {
        let vault = coordinator.vault
        registry.openPairing(in: vault)
        if captures { try await settingsCaptures(registry, state: "waiting") }
        let session = try open(service.listen())
        defer { session.cancel(reason: "Done") }
        let reply = try send(pairJSON(kind: kind), on: session)
        try await waitFor { registry.pairingController != nil || reply.complete }
        let controller = try XCTUnwrap(registry.pairingController)
        let app = try XCTUnwrap(controller.connection.app)
        XCTAssertEqual(app.allowedCategories, [.development])
        XCTAssertNil(registry.app(app.id))
        XCTAssertNil(controller.activeApproval)
        if captures { try await capture(ConnectedPairingSheet(controller: controller, app: app), 520, "pair") }
        controller.approvePairing()
        try await waitFor { controller.activeApproval != nil || reply.complete }
        let approval = try XCTUnwrap(controller.activeApproval)
        XCTAssertEqual(approval.mode, .password)
        if captures { try await capture(ConnectedPairingSheet(controller: controller, app: app), 520, "verify") }
        approval.password = "incorrect"
        approval.submitPassword()
        try await waitFor { approval.error != nil || reply.complete }
        XCTAssertFalse(reply.complete)
        XCTAssertNil(registry.app(app.id))
        approval.password = TEST_PASSWORD
        approval.submitPassword()
        try await waitFor { reply.complete }
        XCTAssertEqual(reply.value?.status, "paired")
        XCTAssertEqual(registry.app(app.id), app)
        XCTAssertNil(registry.pairingWindow)
        XCTAssertEqual(app.permittedCapabilities, [.pickLogin, .pickDatabase])
        XCTAssertEqual(app.tier, kind == "server" ? .server : .standardPicker)
        XCTAssertEqual(app.accountBinding, try VaultBinding(cache()))
        XCTAssertEqual(history.entries.first?.operation, .pair)
        XCTAssertEqual(history.entries.first?.outcome, .allowed)
        if captures { try await settingsCaptures(registry, state: "enabled") }
        return app
    }

    private func capture<V: View>(_ view: V, _ width: CGFloat, _ name: String) async throws {
        for (scheme, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            _ = try await renderConnFixture(view, width: width, label: "paired-\(name)-\(scheme)", appearance: appearance)
        }
    }

    private func settingsCaptures(_ registry: ConnectedAppRegistry, state: String) async throws {
        try await capture(ConnectedAppsSettingsGroup(registry: registry, vault: coordinator.vault)
            .kitAppearance().padding(24).frame(width: 580).background(Color.kitContent), 580, "settings-" + state)
    }

    private func picker(_ service: ConnectedAppsXPC, _ json: String) async throws -> (XPCSession, Response, ChromeFillController) {
        let session = try open(service.listen())
        let result = try send(json, on: session)
        try await waitFor { service.requests.values.first?.pickRequest != nil || result.complete }
        let controller = try XCTUnwrap(service.requests.values.first)
        XCTAssertFalse(result.complete)
        return (session, result, controller)
    }

    func testClosedExpiredForgedAndReleasePairingNeverPresents() async throws {
        var clock = ContinuousClock.now
        let registry = ConnectedAppRegistry(limits: .init(now: { clock }))
        let service = try await pairingFixture(registry)
        defer { service.stop() }
        func silent(_ json: String, categories: AllowedValidationCategories = .includingDevelopment) async throws {
            let session = try open(service.listen(categories: categories))
            defer { session.cancel(reason: "Done") }
            let response = try send(json, on: session)
            try await waitFor { response.complete || registry.pairingController != nil }
            XCTAssertNil(response.value)
            XCTAssertNil(registry.pairingController)
            XCTAssertEqual(presentations, 0)
            XCTAssertEqual(registry.apps.count, 1)
        }
        try await silent(pairJSON())
        let vault = coordinator.vault
        registry.openPairing(in: vault)
        try await silent(pairJSON(), categories: .release)
        registry.closePairing()
        registry.openPairing(in: vault)
        let window = try XCTUnwrap(registry.pairingWindow)
        for claim in [pairJSON(team: "0000000000"), pairJSON(identifier: "org.example.forged"),
                      pairJSON(identifier: "org.example.python3.13"), pairJSON(kind: "browser"),
                      pairJSON(identifier: "dev.hardimpact.conn"),
                      pairJSON(identifier: "dev.hardimpact.conn.dev"), pairJSON(team: "")] {
            try await silent(claim)
        }
        clock += .seconds(59)
        XCTAssertTrue(registry.accepts(window, in: vault))
        clock += .seconds(1)
        XCTAssertFalse(registry.accepts(window, in: vault))
        try await silent(pairJSON())
        XCTAssertTrue(history.entries.isEmpty)
    }

    func testPairDenialCancelAndDisconnectDuringVerificationDoNotPersist() async throws {
        let registry = ConnectedAppRegistry()
        let service = try await pairingFixture(registry)
        defer { service.stop() }
        for action in ["deny", "cancel", "disconnect"] {
            if registry.pairingWindow == nil { registry.openPairing(in: coordinator.vault) }
            let session = try open(service.listen())
            let reply = try send(pairJSON(), on: session)
            try await waitFor { registry.pairingController != nil || reply.complete }
            let controller = try XCTUnwrap(registry.pairingController)
            if action == "deny" { controller.finish(outcome: .denied) }
            else if action == "cancel" { registry.closePairing() }
            else {
                controller.approvePairing()
                try await waitFor { controller.activeApproval != nil }
                session.cancel(reason: "Abandon")
            }
            try await waitFor { controller.finished && reply.complete }
            if action != "disconnect" { session.cancel(reason: "Done") }
            XCTAssertNil(registry.pairingController)
            XCTAssertEqual(registry.apps.count, 1)
            XCTAssertNotEqual(reply.value?.status, "paired")
        }
        XCTAssertEqual(history.entries.map(\.outcome), [.cancelled, .cancelled, .denied])
    }

    func testStandardPickerRefusesLegacyModesAndReturnsOneApprovedFieldOnce() async throws {
        let registry = ConnectedAppRegistry()
        let service = try await pairingFixture(registry)
        defer { service.stop() }
        try await pair(service, registry, kind: "app")
        coordinator.policy = .fiveMinutes
        coordinator.activity(now: Date.now.addingTimeInterval(-299))
        for mode in ["list-login", "list-database", "database-credential", "login-credential",
                     "passkey-get", "passkey-create", "status", "ssh-export"] {
            let session = try open(service.listen())
            defer { session.cancel(reason: "Done") }
            let kind = mode.hasPrefix("passkey") ? "passkey" : mode.contains("database") ? "database" : "login"
            let json = #"{"version":1,"id":"\#(id)","mode":"\#(mode)","kind":"\#(kind)","itemID":"\#(itemID)"}"#
            let reply = try send(json, on: session)
            try await waitFor { reply.complete }
            XCTAssertEqual(reply.value?.status, "unauthorized")
            XCTAssertNil(reply.value?.suggestions)
            XCTAssertNil(reply.value?.credential)
            XCTAssertNil(reply.value?.databases)
        }
        for extra in [#","fields":["password","seed"]"#, #","fields":[]"#, #","itemID":"raw""#,
                      #","allowUnlock":true"#, #","url":"https://example.com""#] {
            let session = try open(service.listen())
            defer { session.cancel(reason: "Done") }
            let reply = try send(pickerJSON(extra: extra), on: session)
            try await waitFor { reply.complete }
            XCTAssertEqual(reply.value?.status, "unauthorized")
        }
        XCTAssertEqual(presentations, 0)
        let (session, result, controller) = try await picker(service, pickerJSON(extra: #","fields":["password"]"#))
        defer { session.cancel(reason: "Done") }
        try await capture(ChromeFillView(controller: controller), 420, "app-picker")
        XCTAssertEqual(controller.pickerItems(coordinator.vault, search: "Example").map(\.id), [itemID])
        controller.choose(itemID)
        XCTAssertFalse(result.complete)
        try await capture(ChromeFillView(controller: controller), 420, "app-share")
        controller.shareSelection(link: true)
        controller.shareSelection(link: true)
        try await waitFor { result.complete }
        let response = try XCTUnwrap(result.value)
        XCTAssertEqual(response.credential?.password, "fixture-secret")
        XCTAssertNil(response.credential?.username)
        XCTAssertNil(response.credential?.code)
        XCTAssertNil(response.clientItemRef)
        XCTAssertNil(response.itemID)
        XCTAssertEqual(history.entries.filter { $0.operation == .pickLogin }.map(\.outcome), [.allowed])
        coordinator.checkTimeout(now: Date.now.addingTimeInterval(2))
        XCTAssertFalse(coordinator.vault.isUnlocked)
    }

    func testServerLinksCodesDatabaseHistoryAndThrottle() async throws {
        var clock = ContinuousClock.now
        let registry = ConnectedAppRegistry(limits: .init(now: { clock }))
        let service = try await pairingFixture(registry)
        defer { service.stop() }
        let app = try await pair(service, registry, captures: true)
        clock += .seconds(60)
        let (session, result, controller) = try await picker(service, pickerJSON(extra: #","fields":["otp"]"#))
        defer { session.cancel(reason: "Done") }
        let duplicate = try open(service.listen())
        defer { duplicate.cancel(reason: "Done") }
        let limited = try send(pickerJSON(), on: duplicate)
        try await waitFor { limited.complete }
        XCTAssertEqual(limited.value?.status, "rate-limited")
        XCTAssertEqual(history.entries.first?.outcome, .rateLimited)
        XCTAssertEqual(presentations, 1)
        try await capture(ChromeFillView(controller: controller), 420, "server-picker")
        controller.choose(itemID)
        try await capture(ChromeFillView(controller: controller), 420, "server-share")
        controller.shareSelection(link: true)
        try await waitFor { result.complete }
        let reference = try XCTUnwrap(result.value?.clientItemRef)
        XCTAssertNotEqual(reference, itemID)
        XCTAssertEqual(registry.linkedItem(reference, for: app), itemID)
        XCTAssertEqual(result.value?.credential?.code?.count, 6)
        XCTAssertNil(result.value?.credential?.password)
        XCTAssertNil(result.value?.credential?.username)
        XCTAssertNil(result.value?.itemID)
        let (next, denied, retry) = try await picker(service, pickerJSON(extra: #","clientItemRef":"\#(reference)""#))
        defer { next.cancel(reason: "Done") }
        XCTAssertEqual(retry.pickerItems(coordinator.vault, search: "").map(\.id), [itemID])
        XCTAssertNil(retry.selection)
        retry.finish(outcome: .denied)
        try await waitFor { denied.complete }
        let (dbSession, dbResult, dbPicker) = try await picker(service, pickerJSON(database: true))
        defer { dbSession.cancel(reason: "Done") }
        try await capture(ChromeFillView(controller: dbPicker), 420, "database-picker")
        dbPicker.choose(databaseID)
        try await capture(ChromeFillView(controller: dbPicker), 420, "database-share")
        dbPicker.shareSelection(link: false)
        try await waitFor { dbResult.complete }
        let database = try XCTUnwrap(dbResult.value)
        XCTAssertEqual(database.pickedDatabase?.password, "db-secret")
        XCTAssertNil(database.database)
        XCTAssertNil(database.itemID)
        XCTAssertNil(database.sshAgent)
        XCTAssertNil(database.clientItemRef)
        let wire = String(decoding: try JSONEncoder().encode(database), as: UTF8.self)
        for secret in [databaseID, itemID, "jump.invalid", "fixture-secret"] { XCTAssertFalse(wire.contains(secret)) }
        registry.setEnabled(false, for: app.id)
        registry.setEnabled(true, for: app.id)
        XCTAssertNil(registry.linkedItem(reference, for: app))
        registry.remove(app.id)
        XCTAssertNil(registry.app(app.id))
        XCTAssertEqual(history.entries.map(\.operation), [.removeApp, .revoke, .pickDatabase, .pickLogin, .pickLogin, .pickLogin, .pair])
        XCTAssertEqual(history.entries.map(\.outcome), [.allowed, .allowed, .allowed, .denied, .allowed, .rateLimited, .allowed])
        let stored = String(decoding: try JSONEncoder().encode(history.entries), as: UTF8.self)
        for field in [reference, databaseID, itemID, "Example", "fixture-", "https", ".invalid", "private-argument",
                      "JBSWY3DPEHPK3PXP", "db-secret", TEST_EMAIL, "com.nckrtl.vault.mac"] {
            XCTAssertFalse(stored.contains(field), field)
        }
    }
}

extension ConnectedAppsXPCTests {
    func testRegistrationSurvivesOnlyTheApprovingAccountAndOrdinaryLock() async throws {
        for action in ["switch", "signout", "revocation", "epoch"] {
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: directory) }
            let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {},
                recovery: .init(directory: directory), loadCache: { nil }, persistCache: { _ in }, refreshToken: { nil }, localPreferences: nil)
            coordinator = MacVaultCoordinator(vault: vault, defaults: nil)
            let suite = "vault-connected-" + UUID().uuidString
            let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
            defer { defaults.removePersistentDomain(forName: suite) }
            let registry = ConnectedAppRegistry(defaults: defaults, domain: suite)
            let service = try await pairingFixture(registry)
            defer { service.stop() }
            let app = try await pair(service, registry)
            let reloaded = ConnectedAppRegistry(defaults: defaults, domain: suite)
            XCTAssertNil(reloaded.app(app.id))
            reloaded.bind(try VaultBinding(cache()))
            XCTAssertEqual(reloaded.app(app.id), app)
            let (session, response, pending) = try await picker(service, pickerJSON())
            defer { session.cancel(reason: "Done") }
            pending.choose(itemID)
            switch action {
            case "switch": vault.cache = cache(account: UUID().uuidString)
            case "epoch":
                var replaced = cache()
                replaced.epoch = UUID()
                vault.cache = replaced
            case "signout": await coordinator.signOut(history: history, clearLocalData: {})
            default:
                try VaultRevocations(directory: directory).revoke(cache())
                vault.checkRevocation()
                XCTAssertEqual(vault.syncIssue, .signInRequired)
            }
            XCTAssertTrue(pending.finished, action)
            pending.shareSelection(link: false)
            try await waitFor { response.complete }
            XCTAssertNil(response.value?.credential)
            XCTAssertNil(registry.app(app.id))
            let restored = ConnectedAppRegistry(defaults: defaults, domain: suite)
            restored.bind(try VaultBinding(cache()))
            XCTAssertNil(restored.app(app.id), action)
            XCTAssertEqual(restored.apps.map(\.id), [ConnectedApp.conn.id])
            XCTAssertFalse(restored.apps[0].enabled)
        }
    }

    func testPickerRefusesStaleSelectionAndFinalDeliveryForLoginAndDatabase() async throws {
        for state in ["snapshot", "encoded", "pending", "denied"] {
            let storage = try await CredentialDeliveryFixture(self, loginID: itemID, databaseID: databaseID)
            coordinator = MacVaultCoordinator(vault: storage.desktop, defaults: nil)
            let registry = ConnectedAppRegistry()
            let service = ConnectedAppsXPC(coordinator: coordinator, registry: registry, history: history, presentWindow: { _ in })
            defer { service.stop() }
            try await pair(service, registry)
            let database = state == "encoded" || state == "denied"
            let (session, response, pending) = try await picker(service, pickerJSON(database: database))
            defer { session.cancel(reason: "Done") }
            pending.choose(database ? databaseID : itemID)
            XCTAssertNotNil(pending.selection)
            XCTAssertTrue(pending.mayDeliverInteractiveResult("ok"))
            switch state {
            case "pending": try storage.recovery.mark()
            case "denied": storage.probe.denied.withLock { $0 = true }
            default: await storage.commit()
            }
            XCTAssertFalse(pending.mayDeliverInteractiveResult("ok"))
            if state == "encoded" {
                pending.finish(response: .init(id: id, status: "ok", pickedDatabase: .init(driver: "mysql",
                    host: "db.invalid", port: 3306, database: "public", username: "reader", password: "public-db-password", tls: "required")))
            } else { pending.shareSelection(link: true) }
            try await waitFor { response.complete }
            XCTAssertTrue(pending.finished)
            XCTAssertNil(pending.selection)
            XCTAssertNil(response.value?.credential)
            XCTAssertNil(response.value?.pickedDatabase)
            XCTAssertNil(response.value?.clientItemRef)
            XCTAssertNotEqual(history.entries.first?.outcome, .allowed)
        }
    }

    func testPickerSurvivesUnrelatedCatalogAndFavoriteChanges() async throws {
        let registry = ConnectedAppRegistry()
        let service = try await pairingFixture(registry)
        defer { service.stop() }
        try await pair(service, registry)
        let (session, response, pending) = try await picker(service, pickerJSON())
        defer { session.cancel(reason: "Done") }
        pending.choose(itemID)
        coordinator.vault.items[1].favorite.toggle()
        registry.openPairing(in: coordinator.vault)
        XCTAssertNotNil(registry.pairingWindow)
        registry.closePairing()
        XCTAssertTrue(pending.authorized)
        pending.shareSelection(link: false)
        try await waitFor { response.complete }
        XCTAssertEqual(response.value?.credential?.password, "fixture-secret")
    }

    func testPickerDisconnectLockRevisionExpiryAndAccessChangesCancelSelection() async throws {
        for action in ["disconnect", "lock", "revision", "expiry", "disable", "remove", "retire"] {
            var clock = ContinuousClock.now
            let registry = ConnectedAppRegistry(limits: .init(now: { clock }))
            let service = try await pairingFixture(registry)
            defer { service.stop() }
            let app = try await pair(service, registry)
            let (session, response, pending) = try await picker(service, pickerJSON())
            defer { if action != "disconnect" { session.cancel(reason: "Done") } }
            pending.choose(itemID)
            XCTAssertNotNil(pending.selection)
            switch action {
            case "disconnect":
                session.cancel(reason: "Abandon")
                try await waitFor { pending.finished }
                XCTAssertEqual(history.entries.first?.outcome, .cancelled)
            case "lock":
                coordinator.lock()
                XCTAssertEqual(registry.app(app.id), app)
            case "revision":
                coordinator.vault.items[0].cipherRevision = "new-revision"
            case "expiry":
                clock += .seconds(29)
                XCTAssertTrue(pending.authorized)
                clock += .seconds(1)
                XCTAssertFalse(pending.authorized)
            case "retire": service.stop()
            case "disable":
                registry.setEnabled(false, for: app.id)
                registry.setEnabled(true, for: app.id)
                XCTAssertNotEqual(registry.app(app.id)?.authorizationGeneration, app.authorizationGeneration)
            default: registry.remove(app.id)
            }
            pending.shareSelection(link: true)
            XCTAssertTrue(pending.finished, action)
            XCTAssertNil(pending.selection)
            try await waitFor { response.complete }
            XCTAssertNil(response.value?.credential, action)
            XCTAssertNil(response.value?.clientItemRef, action)
            XCTAssertEqual(history.entries.first { $0.operation == .pickLogin }?.outcome, .cancelled, action)
            // Two real denials after this cancellation must still leave a prompt.
            for _ in 0..<2 {
                clock += .seconds(61)
                let permit = try XCTUnwrap(registry.limits.begin(client: app.signerKey, request: UUID()))
                registry.limits.end(permit, outcome: .denied)
            }
            clock += .seconds(61)
            let third = try XCTUnwrap(registry.limits.begin(client: app.signerKey, request: UUID()), action)
            registry.limits.end(third, outcome: .denied)
            clock += .seconds(299)
            XCTAssertNil(registry.limits.begin(client: app.signerKey, request: UUID()))
            clock += .seconds(1)
            XCTAssertNotNil(registry.limits.begin(client: app.signerKey, request: UUID()))
            XCTAssertFalse(history.entries.contains { $0.operation == .pickLogin && $0.outcome == .allowed })
        }
    }

    func testLockedServerNeedsLocalGestureAndNeverRefreshesIdle() async throws {
        let registry = ConnectedAppRegistry()
        let service = try await pairingFixture(registry)
        defer { service.stop() }
        try await pair(service, registry)
        let vault = coordinator.vault
        let items = vault.items
        coordinator.lock()
        coordinator.policy = .fiveMinutes
        coordinator.activity(now: Date.now.addingTimeInterval(-299))
        vault.biometricEnabled = true
        let (session, response, pending) = try await picker(service, pickerJSON())
        defer { session.cancel(reason: "Done") }
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertFalse(vault.busy)
        XCTAssertTrue(pending.pickerItems(vault, search: "").isEmpty)
        try await capture(ChromeFillView(controller: pending), 420, "server-unlock")
        XCTAssertFalse(vault.isUnlocked)
        await pending.unlock(password: TEST_PASSWORD)
        XCTAssertTrue(vault.isUnlocked)
        XCTAssertFalse(response.complete)
        vault.items = items
        pending.choose(itemID)
        pending.shareSelection(link: false)
        try await waitFor { response.complete }
        XCTAssertEqual(response.value?.credential?.username, "fixture-user")
        XCTAssertEqual(response.value?.credential?.password, "fixture-secret")
        coordinator.checkTimeout(now: Date.now.addingTimeInterval(2))
        XCTAssertFalse(vault.isUnlocked)
    }

    func testPerClientAndGlobalRollingLimitsCooldownAndStalePermit() throws {
        var clock = ContinuousClock.now
        let limits = ConnectedAppLimits(now: { clock })
        func begin(_ name: String) -> ConnectedAppLimits.Permit? { limits.begin(client: name, request: UUID()) }
        let first = try XCTUnwrap(begin("A"))
        XCTAssertNil(begin("A"))
        limits.end(first, outcome: .allowed)
        for _ in 0..<2 {
            let current = try XCTUnwrap(begin("A"))
            limits.end(first, outcome: .denied)
            XCTAssertTrue(limits.current(current))
            limits.end(current, outcome: .allowed)
        }
        XCTAssertNil(begin("A"))
        for index in 1...7 { limits.end(try XCTUnwrap(begin("other-\(index)")), outcome: .allowed) }
        XCTAssertNil(begin("B"))
        clock += .seconds(59)
        XCTAssertNil(begin("B"))
        clock += .seconds(1)
        for _ in 0..<3 { limits.end(try XCTUnwrap(begin("A")), outcome: .denied) }
        clock += .seconds(299)
        XCTAssertNil(begin("A"))
        XCTAssertNotNil(begin("B"))
        clock += .seconds(1)
        XCTAssertNotNil(begin("A"))
    }

    func testOpaqueReferencesAreScopedToOneSignerAndAuthorizationGeneration() throws {
        let binding = try VaultBinding(cache())
        let suite = "vault-links-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let apps = ["org.example.first", "org.example.second"].map { identifier in
            ConnectedPairRequest(version: 1, id: id, kind: "pair", mode: "pair", signingIdentifier: identifier,
                teamIdentifier: "ABCD123456", displayName: "Example", clientKind: .server)
                .registration(category: .developerID, binding: binding)
        }
        defaults.set(try JSONEncoder().encode(apps), forKey: "connectedApps.paired.v1")
        let registry = ConnectedAppRegistry(defaults: defaults, domain: suite)
        registry.bind(binding)
        let first = try XCTUnwrap(registry.link(itemID, to: apps[0]))
        let second = try XCTUnwrap(registry.link(itemID, to: apps[1]))
        XCTAssertNotEqual(first, second)
        XCTAssertNil(registry.linkedItem(first, for: apps[1]))
        XCTAssertNil(registry.linkedItem(second, for: apps[0]))
        registry.setEnabled(false, for: apps[0].id)
        registry.setEnabled(true, for: apps[0].id)
        XCTAssertNil(registry.linkedItem(first, for: try XCTUnwrap(registry.app(apps[0].id))))
        XCTAssertEqual(registry.linkedItem(second, for: apps[1]), itemID)
        let encoded = try XCTUnwrap(defaults.data(forKey: "connectedApps.paired.v1"))
        let stored = String(decoding: encoded, as: UTF8.self)
        XCTAssertFalse(stored.contains(itemID))
        XCTAssertFalse(stored.contains(first))
        defaults.set(Data(stored.replacingOccurrences(of: "pickLogin", with: "trustedBrowserPasskeys").utf8),
                     forKey: "connectedApps.paired.v1")
        let corrupt = ConnectedAppRegistry(defaults: defaults, domain: suite)
        corrupt.bind(binding)
        XCTAssertEqual(corrupt.apps.map(\.id), [ConnectedApp.conn.id])
    }
}

extension ConnectedAppsXPCTests {
    func testDeadlinesAutomaticallyDismissPairingAndPickerWithoutAnyUserAction() async throws {
        var clock = ContinuousClock.now
        let limits = ConnectedAppLimits(now: { clock }, sleepUntil: { deadline in
            while clock < deadline { try await Task.sleep(for: .milliseconds(5)) }
        })
        let registry = ConnectedAppRegistry(limits: limits)
        let service = try await pairingFixture(registry)
        defer { service.stop() }
        registry.openPairing(in: coordinator.vault)
        clock += .seconds(60)
        try await waitFor { registry.pairingWindow == nil }
        try await pair(service, registry)
        let (session, response, pending) = try await picker(service, pickerJSON())
        defer { session.cancel(reason: "Done") }
        pending.choose(itemID)
        clock += .seconds(30)
        try await waitFor { response.complete && pending.finished }
        XCTAssertEqual(response.value?.status, "cancelled")
        XCTAssertNil(response.value?.credential)
        XCTAssertNil(pending.window)
        XCTAssertNil(pending.selection)
        XCTAssertEqual(history.entries.first?.outcome, .cancelled)
    }
}
