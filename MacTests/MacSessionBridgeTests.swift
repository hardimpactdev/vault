import XCTest
import SwiftUI
import DesignKit
import Darwin
import BitwardenSdk
@testable import Vault
@testable import VaultCore

final class MacSessionBridgeTests: XCTestCase {
    func testSignedSandboxSocketAuthenticatesBothEndpoints() async throws {
        let path = try VaultLocalSocket.path() + "-test-" + String(UUID().uuidString.prefix(6))
        defer { unlink(path) }
        let listener = try VaultLocalSocket.listen(at: path)
        defer { Darwin.close(listener) }
        let accepted = Task.detached { () -> Bool in
            let fd = Darwin.accept(listener, nil, nil)
            guard fd >= 0 else { return false }
            defer { Darwin.close(fd) }
            return VaultLocalSocket.trustedVaultPeer(fd)
        }
        let client = try VaultLocalSocket.connect(at: path)
        defer { Darwin.close(client) }
        let valid = await accepted.value
        XCTAssertTrue(valid)
    }

    func testSocketRefusesSymlinkAndRegularFile() throws {
        let path = try VaultLocalSocket.path() + "-test-" + String(UUID().uuidString.prefix(6))
        defer { unlink(path) }
        try Data("public fixture".utf8).write(to: URL(fileURLWithPath: path))
        XCTAssertThrowsError(try VaultLocalSocket.listen(at: path))
        unlink(path)
        XCTAssertEqual(symlink("/tmp", path), 0)
        XCTAssertThrowsError(try VaultLocalSocket.listen(at: path))
        XCTAssertFalse(VaultLocalSocket.trustedVaultPeer(-1))
    }

    @MainActor func testFailedUnlockKeepsChromeAndConnRequestsOpenForPasswordRetry() async throws {
        for kind in ["chrome", "database", "login"] {
            let vault = isolatedVaultSession()
            vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
                kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
                encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
                sync: Data(), syncedAt: .now)
            let input = Pipe(), output = Pipe()
            var finished = false, activity = 0
            let integration = ConnectedAppRegistry.enabledFixture()
            let controller = ChromeFillController(connection: kind == "chrome" ? .chromeFixture : integration.fixtureConnection, registry: integration,
                input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault,
                unlockVault: { session, password in
                    if password == "correct-public-password" { session.isUnlocked = true; session.error = nil }
                    else { session.error = password == nil ? "Touch ID cancelled." : "Master password could not unlock this vault." }
                }, noteActivity: { activity += 1 }) { finished = true }
            let id = UUID().uuidString
            if kind == "chrome" {
                controller.request = ChromeFillRequest(version: 1, id: id, url: "https://example.com", mode: "list-login", recentItemID: nil, choose: true, allowUnlock: true)
            } else if kind == "database" {
                controller.databaseRequest = try JSONDecoder().decode(VaultDatabaseRequest.self, from: Data("{\"version\":1,\"id\":\"\(id)\",\"kind\":\"database\",\"mode\":\"list-database\",\"allowUnlock\":true}".utf8))
            } else {
                controller.loginRequest = try JSONDecoder().decode(VaultLoginRequest.self, from: Data("{\"version\":1,\"id\":\"\(id)\",\"kind\":\"login\",\"url\":\"https://example.com\",\"mode\":\"list-login\",\"allowUnlock\":true}".utf8))
            }
            if kind != "chrome" {
                XCTAssertTrue(controller.beginAppRequest(id, capability: kind == "login" ? .loginList : .databaseList))
            }
            await controller.unlock() // A cancelled biometric prompt must allow password fallback.
            XCTAssertFalse(finished, kind); XCTAssertNotNil(controller.vault); XCTAssertNotNil(vault.error)
            await controller.unlock(password: "wrong-public-password")
            XCTAssertFalse(finished, kind); XCTAssertNotNil(controller.vault); XCTAssertNotNil(vault.error)
            await controller.unlock(password: "correct-public-password")
            XCTAssertEqual(activity, 1, kind)
            if kind == "chrome" {
                XCTAssertTrue(vault.isUnlocked)
                XCTAssertFalse(finished)
                controller.finish()
                XCTAssertTrue(vault.isUnlocked)
            } else {
                XCTAssertTrue(finished); XCTAssertEqual(activity, 1, kind)
                XCTAssertTrue(vault.isUnlocked, kind)
            }
            try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
        }
    }

    @MainActor func testBrowserUnlockAfterRepeatedIdleLocksReturnsSuggestionsOnce() async throws {
        let vault = isolatedVaultSession()
        vault.cache = nil
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: true)
        coordinator.policy = .fiveMinutes
        var prompts = 0
        vault.isUnlocked = true
        for cycle in 1...3 {
            coordinator.activity(now: Date.now.addingTimeInterval(-301))
            coordinator.checkTimeout()
            XCTAssertFalse(vault.isUnlocked, "Idle cycle \(cycle) must lock")
            let input = Pipe(), output = Pipe()
            let id = UUID().uuidString
            let controller = ChromeFillController(connection: .chromeFixture,
                input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault,
                unlockVault: { session, _ in prompts += 1; session.isUnlocked = true },
                noteActivity: { coordinator.activity() }) {}
            controller.request = ChromeFillRequest(version: 1, id: id, url: "https://example.com", mode: "list-login", recentItemID: nil, choose: true, allowUnlock: true)
            await controller.unlock()
            let data = try ChromeFraming.read(from: output.fileHandleForReading)
            let reply = try JSONDecoder().decode(ChromeFillResponse.self, from: data)
            XCTAssertEqual(reply.id, id)
            XCTAssertEqual(reply.status, "suggestions")
            coordinator.checkTimeout()
            XCTAssertTrue(vault.isUnlocked, "Fresh browser unlock must not inherit the expired idle clock")
            XCTAssertEqual(prompts, cycle, "Exactly one authentication per idle lock")
            controller.finish(response: ChromeFillResponse(id: id, status: "ok"))
            try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
        }
    }

    @MainActor func testBusySessionContinuesToSuggestionsWithoutAnotherUnlockClick() async throws {
        for alreadyUnlocked in [false, true] {
            let vault = isolatedVaultSession()
            vault.cache = nil
            vault.isUnlocked = alreadyUnlocked
            vault.busy = true
            let input = Pipe(), output = Pipe()
            var prompts = 0, activity = 0
            let controller = ChromeFillController(connection: .chromeFixture,
                input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault,
                unlockVault: { session, _ in prompts += 1; session.isUnlocked = true },
                noteActivity: { activity += 1 }) {}
            controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com", mode: "list-login", recentItemID: nil, choose: true, allowUnlock: true)
            let pending = Task { @MainActor in await controller.unlock() }
            // Run after the first task has registered its observation.
            await Task { @MainActor in
                XCTAssertEqual(prompts, 0)
                vault.busy = false
            }.value
            await pending.value
            let data = try ChromeFraming.read(from: output.fileHandleForReading)
            XCTAssertEqual(try JSONDecoder().decode(ChromeFillResponse.self, from: data).status, "suggestions")
            XCTAssertEqual(prompts, alreadyUnlocked ? 0 : 1)
            XCTAssertEqual(activity, alreadyUnlocked ? 0 : 1)
            controller.finish()
            XCTAssertTrue(vault.isUnlocked)
            try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
        }
    }

    @MainActor func testLockClearsOpenSuggestionsWithoutUnlockingAgain() async throws {
        let vault = isolatedVaultSession()
        vault.cache = nil
        vault.items = [VaultItem(id: "00000000-0000-0000-0000-000000000001", name: "Public fixture", username: "public", password: "public", notes: nil, uris: [], requiresMasterPassword: false, isLogin: true)]
        vault.isUnlocked = true
        let input = Pipe(), output = Pipe()
        var finished = false
        let controller = ChromeFillController(connection: .chromeFixture,
            input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault) { finished = true }
        let request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com", mode: "list-login", recentItemID: nil, choose: true, allowUnlock: false)
        controller.start()
        try input.fileHandleForWriting.write(contentsOf: ChromeFraming.frame(JSONEncoder().encode(request)))
        let list = try await Task.detached { try ChromeFraming.read(from: output.fileHandleForReading, maxSize: ChromeFraming.limit) }.value
        let response = try JSONDecoder().decode(ChromeFillResponse.self, from: list)
        XCTAssertEqual(response.status, "suggestions")
        XCTAssertTrue(vault.isUnlocked)
        vault.lock()
        NotificationCenter.default.post(name: .vaultDidLock, object: nil)
        let locked = try await Task.detached { try ChromeFraming.read(from: output.fileHandleForReading) }.value
        XCTAssertEqual(try JSONDecoder().decode(ChromeFillResponse.self, from: locked).status, "locked")
        XCTAssertTrue(finished)
        try? input.fileHandleForWriting.close()
    }
    @MainActor func testBrowserUnlockUsesAttachedRequestPanelAndPasswordRetry() async throws {
        let vault = browserFixture()
        vault.biometricEnabled = true
        let input = Pipe(), output = Pipe(), panel = AccessRequestPanel()
        panel.startsAuthentication = false
        var presentations = 0, calls: [String?] = [], contexts: [VaultUnlockRequest] = []
        panel.present = { _ in presentations += 1 }
        let controller = ChromeFillController(connection: .chromeFixture,
            input: input.fileHandleForReading, output: output.fileHandleForWriting,
            vault: vault, noteActivity: {}, presentWindow: { _ in XCTFail("Old unlock window presented") }) {}
        controller.authenticationPanel = panel
        controller.canAuthenticate = { _ in true }
        controller.authenticateRequest = { session, password, owner in
            XCTAssertTrue(panel.approval?.request === owner)
            calls.append(password); contexts.append(owner)
            if password == "public-correct" { session.isUnlocked = true; return true }
            return false
        }
        controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com/login",
            mode: "list-login", recentItemID: nil, choose: true, allowUnlock: true)
        let pending = Task { await controller.unlock() }
        try await browserWait { panel.approval != nil }
        XCTAssertEqual(calls.count, 0, "No evaluation before native attachment")
        XCTAssertEqual(panel.request?.title, "Unlock Vault for Google Chrome")
        XCTAssertEqual(panel.request?.requester.bundleIdentifier, "com.google.Chrome")
        let approval = try XCTUnwrap(panel.approval)
        approval.attached()
        try await browserWait { approval.mode == .password }
        approval.password = "public-wrong"; approval.submitPassword()
        try await browserWait { !approval.working }
        XCTAssertNotNil(approval.error); XCTAssertEqual(approval.password, "")
        approval.password = "public-correct"; approval.submitPassword()
        await pending.value
        XCTAssertEqual(calls, [nil, "public-wrong", "public-correct"])
        XCTAssertTrue(contexts.allSatisfy { $0 === contexts[0] })
        XCTAssertEqual(presentations, 1); XCTAssertNil(panel.request); XCTAssertTrue(vault.isUnlocked)
        controller.finish(response: ChromeFillResponse(id: controller.request!.id, status: "ok"))
        try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
    }

    @MainActor func testBrowserCloseFallbackTimeoutAndLockRejectLateUnlock() async throws {
        for ending in ["close", "fallback", "timeout", "lock"] {
            let vault = browserFixture(), input = Pipe(), output = Pipe(), panel = AccessRequestPanel()
            panel.present = { _ in }; panel.startsAuthentication = false
            var completion: CheckedContinuation<Bool, Never>?, finished = false
            let controller = ChromeFillController(connection: .chromeFixture,
                input: input.fileHandleForReading, output: output.fileHandleForWriting,
                vault: vault, noteActivity: {}) { finished = true }
            controller.authenticationPanel = panel
            // The deadline starts before AppKit builds the panel. Allow time for the
            // password attempt to reach the suspended authenticator on busy runners.
            controller.authenticationLifetime = ending == "timeout" ? .seconds(2) : .seconds(5)
            controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com/login",
                mode: "passkey-create", recentItemID: nil, choose: false, allowUnlock: true)
            controller.authenticateRequest = { _, _, owner in
                let allowed = await withCheckedContinuation { completion = $0 }
                // Models SDK's independent commit gate, not LA invalidation alone.
                if allowed && owner.isValid { vault.isUnlocked = true }
                completion = nil
                return allowed
            }
            let pending = Task { await controller.unlock() }
            try await browserWait { panel.approval != nil }
            let approval = try XCTUnwrap(panel.approval)
            approval.password = "public-fixture"; approval.submitPassword()
            try await browserWait { completion != nil || finished }
            let lateUnlock = try XCTUnwrap(completion, "Authentication must start before \(ending)")
            if ending == "close" { panel.cancel() }
            if ending == "fallback" { try XCTUnwrap(panel.useAnotherProvider)() }
            if ending == "lock" { vault.lock() }
            try await browserWait { finished }
            await pending.value
            XCTAssertEqual(approval.timedOut, ending == "timeout", ending)
            lateUnlock.resume(returning: true)
            try await browserWait { completion == nil }
            XCTAssertFalse(vault.isUnlocked, ending); XCTAssertFalse(approval.request.isValid, ending)
            XCTAssertNil(panel.request)
            let response = try JSONDecoder().decode(ChromeFillResponse.self, from: ChromeFraming.read(from: output.fileHandleForReading))
            XCTAssertEqual(response.status, ending == "fallback" ? "fallback" : "cancelled")
            try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
        }
    }

    @MainActor func testConnDefaultsOffAndRefusesEveryProtocolBeforeUnlock() async throws {
        let domain = "vault-test-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: domain))
        defer { defaults.removePersistentDomain(forName: domain) }
        let integration = ConnectedAppRegistry(defaults: defaults, domain: domain)
        XCTAssertFalse(integration.apps[0].enabled)
        for (scheme, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            let history = AccessHistory(defaults: nil)
            history.record(.ssh(nil), operation: .sshSign, outcome: .denied)
            history.record(.chrome, operation: .login, outcome: .allowed)
            history.record(.safari, operation: .otp, outcome: .allowed)
            history.record(.autofill, operation: .passkeySignIn, outcome: .allowed)
            history.record(.vault, operation: .unlock, outcome: .allowed)
            history.record(integration.fixtureConnection.client, operation: .database, outcome: .cancelled)
            let group = VStack(spacing: 22) {
                ConnectedAppsSettingsGroup(registry: integration)
                RecentAccessSettingsGroup(history: history)
            }.kitAppearance().padding(24).frame(width: 520).background(Color.kitContent)
            _ = try await renderConnFixture(group, width: 520, label: "conn-settings-\(scheme)", appearance: appearance)
        }
        for kind in ["login", "database", "passkey"] {
            let input = Pipe(), output = Pipe(), vault = browserFixture()
            let controller = ChromeFillController(connection: integration.fixtureConnection, registry: integration,
                input: input.fileHandleForReading, output: output.fileHandleForWriting,
                vault: vault, unlockVault: { _, _ in XCTFail("Disabled integration unlocked") },
                presentWindow: { _ in XCTFail("Disabled integration opened a window") }) {}
            let id = UUID().uuidString
            var request: [String: Any] = ["version": 1, "id": id, "kind": kind, "mode": "list-" + kind, "allowUnlock": true]
            if kind != "database" { request["url"] = "https://example.com" }
            if kind == "passkey" {
                request.removeValue(forKey: "allowUnlock")
                request["mode"] = "passkey-get"
                request["options"] = #"{"publicKey":{"rpId":"example.com","challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}}"#
            }
            try ChromeFraming.write(JSONSerialization.data(withJSONObject: request), to: input.fileHandleForWriting)
            controller.start()
            let reply = try await Task.detached { try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading) }.value
            XCTAssertEqual(reply.id, id)
            XCTAssertEqual(reply.status, "error")
            XCTAssertNil(reply.credential); XCTAssertNil(reply.passkey); XCTAssertNil(reply.databases)
            XCTAssertFalse(vault.isUnlocked)
        }
        integration.setEnabled(true, for: ConnectedApp.conn.id)
        XCTAssertTrue(ConnectedAppRegistry(defaults: defaults, domain: domain).apps[0].enabled)
        integration.setEnabled(false, for: ConnectedApp.conn.id)
        XCTAssertFalse(ConnectedAppRegistry(defaults: defaults, domain: domain).apps[0].enabled)
    }

    @MainActor func testOtherAppSecretsRequireOneNativeApprovalAndNeverResetIdleLock() async throws {
        let id = UUID().uuidString
        var login = VaultItem(id: id, name: "Public login", username: "public", password: "public-password", notes: nil,
            uris: [LoginUriView(uri: "https://example.com", match: .host, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
        login.totp = "JBSWY3DPEHPK3PXP"
        var database = VaultItem(id: UUID().uuidString, name: "Public database", username: nil, password: nil,
            notes: nil, uris: [], requiresMasterPassword: false)
        database.database = DatabaseConnection(driver: "postgres", host: "127.0.0.1", port: 5432, database: "public",
            username: "public", password: "public-db-password", tls: "disabled")
        let app = ConnectedApp(id: "fixture", displayName: "Public fixture", signingIdentifier: "org.example.fixture",
            teamIdentifier: "ABCD123456", permittedCapabilities: ConnectedApp.conn.permittedCapabilities, executionPolicy: .regularGUIApp)
        let integration = ConnectedAppRegistry(fixture: app)
        for kind in ["username", "password", "otp", "database"] {
            for outcome in ["cancel", "changed", "revision", "account", "off", "lock", "disconnect", "allow", "allow"] {
                let vault = browserFixture()
                let input = Pipe(), output = Pipe()
                var activity = 0, presentations = 0, finished = false
                vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
                    kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
                    encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
                    sync: Data(#"{"profile":{"id":"00000000-0000-0000-0000-000000000001"},"ciphers":[]}"#.utf8), syncedAt: .now)
                await vault.unlockFixture()
                XCTAssertTrue(vault.isUnlocked)
                vault.items = [login, database]
                integration.setEnabled(true, for: app.id)
                let history = AccessHistory(defaults: nil)
                let controller = ChromeFillController(connection: integration.fixtureConnection, registry: integration, history: history,
                    input: input.fileHandleForReading, output: output.fileHandleForWriting,
                    vault: vault, noteActivity: { activity += 1 },
                    presentWindow: { _ in presentations += 1 }) { finished = true }
                let requestID = UUID().uuidString
                let json = kind == "database"
                    ? #"{"version":1,"id":"\#(requestID)","kind":"database","mode":"database-credential","itemID":"\#(database.id)"}"#
                    : #"{"version":1,"id":"\#(requestID)","kind":"login","url":"https://example.com/login","mode":"login-credential","itemID":"\#(id)","field":"\#(kind)"}"#
                try ChromeFraming.write(Data(json.utf8), to: input.fileHandleForWriting)
                controller.start()
                try await browserWait { controller.confirmation != nil || finished }
                let pending = try XCTUnwrap(controller.confirmation)
                XCTAssertFalse(finished)
                XCTAssertEqual(presentations, 1)
                XCTAssertTrue(pending.title.contains("Public fixture"))
                XCTAssertTrue(pending.title.contains(kind == "otp" ? "one-time code" : kind == "username" ? "username" : "password"))
                XCTAssertEqual(pending.name, kind == "database" ? database.name : login.name)
                XCTAssertEqual(pending.destination, kind == "database" ? "127.0.0.1:5432/public" : "https://example.com")
                if outcome == "cancel" {
                    for (scheme, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                        let capture = try await renderConnFixture(ChromeFillView(controller: controller),
                            width: ChromeFillView.width, label: "app-share-\(kind)-\(scheme)", appearance: appearance)
                        XCTAssertFalse(capture.hasPasswordField)
                    }
                }
                switch outcome {
                case "cancel": controller.finish()
                case "changed": vault.items = []
                case "revision": vault.invalidateAuthorization()
                case "account": vault.cache = nil
                case "off": integration.setEnabled(false, for: app.id); integration.setEnabled(true, for: app.id)
                case "lock": vault.lock()
                case "disconnect":
                    try input.fileHandleForWriting.close()
                    try await browserWait { finished }
                default: break
                }
                controller.confirmRelease()
                controller.confirmRelease()
                try await browserWait { finished }
                XCTAssertTrue(finished)
                let reply = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
                XCTAssertEqual(reply.id, requestID)
                XCTAssertEqual(history.entries.count, 1)
                XCTAssertEqual(history.entries.first?.client, integration.fixtureConnection.client)
                XCTAssertEqual(history.entries.first?.operation, kind == "otp" ? .otp : kind == "database" ? .database : .login)
                let expected: AccessOutcome = outcome == "allow" ? .allowed : .cancelled
                XCTAssertEqual(history.entries.first?.outcome, expected, outcome)
                if outcome == "allow" {
                    if kind == "username" { XCTAssertEqual(reply.credential?.username, "public"); XCTAssertNil(reply.credential?.password) }
                    XCTAssertEqual(reply.status, "ok", kind)
                    if kind == "database" { XCTAssertEqual(reply.database?.password, "public-db-password") }
                    if kind == "password" { XCTAssertEqual(reply.credential?.password, "public-password") }
                    if kind == "otp" {
                        XCTAssertEqual(reply.credential?.code?.count, 6)
                        XCTAssertNil(reply.credential?.password)
                        let expiry = try XCTUnwrap(reply.credential?.expiresAt) / 1000
                        XCTAssertGreaterThan(expiry - Date.now.timeIntervalSince1970, 2.5)
                    }
                } else {
                    XCTAssertNotEqual(reply.status, "ok")
                    XCTAssertNil(reply.credential); XCTAssertNil(reply.database)
                }
                XCTAssertEqual(activity, 0)
                try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
                vault.lock()
            }
        }
    }

    /// Conn's signed relay takes the same direct path as XPC.
    @MainActor func testConnRelayReleasesDirectlyAndOnlyAnUnlockCountsAsActivity() async throws {
        var login = VaultItem(id: UUID().uuidString, name: "Public login", username: "public", password: "public-password", notes: nil,
            uris: [LoginUriView(uri: "https://example.com", match: .host, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
        login.totp = "JBSWY3DPEHPK3PXP"
        var database = VaultItem(id: UUID().uuidString, name: "Public database", username: nil, password: nil,
            notes: nil, uris: [], requiresMasterPassword: false)
        database.database = DatabaseConnection(driver: "postgres", host: "127.0.0.1", port: 5432, database: "public",
            username: "public", password: "public-db-password", tls: "disabled")
        let items = [login, database]
        let integration = ConnectedAppRegistry.enabledFixture()
        for kind in ["username", "password", "otp", "database", "timeout"] {
            for locked in kind == "timeout" ? [false] : [false, true] {
                let vault = browserFixture()
                vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
                    kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
                    encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
                    sync: Data(#"{"profile":{"id":"00000000-0000-0000-0000-000000000001"},"ciphers":[]}"#.utf8), syncedAt: .now)
                if !locked {
                    await vault.unlockFixture()
                    XCTAssertTrue(vault.isUnlocked)
                    vault.items = items
                }
                // With biometrics on, the request unlocks without Vault's own window.
                vault.biometricEnabled = true
                let input = Pipe(), output = Pipe()
                var activity = 0, presentations = 0, finished = false
                let history = AccessHistory(defaults: nil)
                let controller = ChromeFillController(connection: integration.fixtureConnection, registry: integration, history: history,
                    input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault,
                    unlockVault: { session, _ in
                        XCTAssertTrue(locked, "An unlocked release must not ask to unlock")
                        await session.unlockFixture()
                        session.items = items
                    },
                    noteActivity: { activity += 1 }, presentWindow: { _ in presentations += 1 }) { finished = true }
                if kind == "timeout" {
                    // Every one-second-period code ends too soon, so this request can only wait.
                    vault.items[0].totp = "otpauth://totp/Public:public?secret=JBSWY3DPEHPK3PXP&issuer=Public&period=1"
                    controller.requestLifetime = .milliseconds(500)
                }
                let requestID = UUID().uuidString
                let json = kind == "database"
                    ? #"{"version":1,"id":"\#(requestID)","kind":"database","mode":"database-credential","itemID":"\#(database.id)","allowUnlock":\#(locked)}"#
                    : #"{"version":1,"id":"\#(requestID)","kind":"login","url":"https://example.com/login","mode":"login-credential","itemID":"\#(login.id)","field":"\#(kind == "timeout" ? "otp" : kind)","allowUnlock":\#(locked)}"#
                try ChromeFraming.write(Data(json.utf8), to: input.fileHandleForWriting)
                controller.start()
                try await browserWait { finished }
                guard finished else { controller.finish(); return }
                let reply = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
                XCTAssertEqual(reply.id, requestID)
                XCTAssertEqual(presentations, 0, kind)
                XCTAssertEqual(activity, locked ? 1 : 0, kind)
                if kind == "timeout" {
                    XCTAssertEqual(reply.message, "Request timed out.")
                    XCTAssertNil(reply.credential)
                    XCTAssertEqual(history.entries.map(\.outcome), [.cancelled])
                } else {
                    XCTAssertEqual(reply.status, "ok", kind)
                    XCTAssertEqual(reply.credential?.username, kind == "username" ? "public" : nil)
                    XCTAssertEqual(reply.credential?.password, kind == "password" ? "public-password" : nil)
                    XCTAssertEqual(reply.credential?.code?.count, kind == "otp" ? 6 : nil)
                    XCTAssertEqual(reply.database?.password, kind == "database" ? "public-db-password" : nil)
                    let operation: AccessOperation = kind == "otp" ? .otp : kind == "database" ? .database : .login
                    XCTAssertEqual(history.entries.map(\.operation), locked ? [operation, .unlock] : [operation])
                    XCTAssertTrue(history.entries.allSatisfy { $0.outcome == .allowed })
                }
                try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
                vault.lock()
            }
        }
    }

    @MainActor func testConnLoginListKeepsCompletedUnlockEvenWhenEmpty() async throws {
        for empty in [true, false] {
            let vault = browserFixture()
            if !empty {
                vault.items = [VaultItem(id: "00000000-0000-0000-0000-000000000013", name: "Public login", username: "public",
                    password: "public-password", notes: nil, uris: [LoginUriView(uri: "https://example.com", match: .host, uriChecksum: nil)],
                    requiresMasterPassword: false, isLogin: true)]
            }
            let input = Pipe(), output = Pipe()
            let integration = ConnectedAppRegistry.enabledFixture()
            let controller = ChromeFillController(connection: integration.fixtureConnection, registry: integration,
                input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault,
                unlockVault: { session, _ in session.isUnlocked = true }, noteActivity: {}) {}
            controller.loginRequest = try JSONDecoder().decode(VaultLoginRequest.self, from: Data(
                "{\"version\":1,\"id\":\"\(UUID().uuidString)\",\"kind\":\"login\",\"url\":\"https://example.com\",\"mode\":\"list-login\",\"allowUnlock\":true}".utf8))
            XCTAssertTrue(controller.beginAppRequest(try XCTUnwrap(controller.loginRequest?.id), capability: .loginList))
            await controller.unlock()
            let reply = try JSONDecoder().decode(ChromeFillResponse.self, from: ChromeFraming.read(from: output.fileHandleForReading))
            XCTAssertEqual(reply.status, "suggestions")
            XCTAssertEqual(reply.suggestions?.count, empty ? 0 : 1)
            XCTAssertTrue(vault.isUnlocked)
            try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
        }
    }

    /// Conn's list carries a small icon per matching login, never for one that has none, and fits one frame.
    @MainActor func testConnLoginListCarriesIconsForMatchingLoginsOnly() async throws {
        let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 64, pixelsHigh: 64, bitsPerSample: 8, samplesPerPixel: 4,
            hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        let source = try XCTUnwrap(rep.representation(using: .png, properties: [:]))
        for icons in [true, false] {
            let vault = browserFixture()
            vault.isUnlocked = true
            vault.items = [
                VaultItem(id: "00000000-0000-0000-0000-000000000021", name: "With icon", username: "public", password: "public-password",
                    notes: nil, uris: [LoginUriView(uri: "https://example.com", match: .host, uriChecksum: nil)],
                    requiresMasterPassword: false, isLogin: true),
                VaultItem(id: "00000000-0000-0000-0000-000000000022", name: "Without icon", username: "public", password: "public-password",
                    notes: nil, uris: [LoginUriView(uri: "https://example.com/other", match: .host, uriChecksum: nil)],
                    requiresMasterPassword: false, isLogin: true)]
            let input = Pipe(), output = Pipe()
            let integration = ConnectedAppRegistry.enabledFixture()
            let controller = ChromeFillController(connection: integration.fixtureConnection, registry: integration,
                input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault,
                noteActivity: {}) {}
            // Both logins match the same host: both get the icon, or neither when Vault has none.
            controller.loginIconData = { _, _ in icons ? source : nil }
            controller.loginRequest = try JSONDecoder().decode(VaultLoginRequest.self, from: Data(
                "{\"version\":1,\"id\":\"\(UUID().uuidString)\",\"kind\":\"login\",\"url\":\"https://example.com\",\"mode\":\"list-login\"}".utf8))
            XCTAssertTrue(controller.beginAppRequest(try XCTUnwrap(controller.loginRequest?.id), capability: .loginList))
            await controller.unlock()
            let reply = try JSONDecoder().decode(ChromeFillResponse.self, from: ChromeFraming.read(from: output.fileHandleForReading))
            XCTAssertEqual(reply.status, "suggestions")
            XCTAssertEqual(reply.suggestions?.count, 2)
            for suggestion in reply.suggestions ?? [] {
                if icons {
                    let bytes = try XCTUnwrap(suggestion.icon.flatMap { Data(base64Encoded: $0) })
                    XCTAssertLessThanOrEqual(bytes.count, ConnLoginIcons.maxPNGBytes)
                    XCTAssertEqual(Array(bytes.prefix(4)), [0x89, 0x50, 0x4E, 0x47])
                } else { XCTAssertNil(suggestion.icon) }
            }
            try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
        }
    }

    /// A failed unlock owns nothing: closing the request never locks a session another flow unlocked.
    @MainActor func testFailedUnlockNeverOwnsAnotherFlowsSession() async throws {
        for path in ["legacy", "panel"] {
            let vault = browserFixture()
            vault.biometricEnabled = true
            let input = Pipe(), output = Pipe(), panel = AccessRequestPanel()
            panel.present = { _ in }; panel.startsAuthentication = false
            let controller = ChromeFillController(connection: .chromeFixture,
                input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault,
                unlockVault: { session, _ in session.error = "Touch ID cancelled." },
                noteActivity: {}, presentWindow: { _ in }) {}
            if path == "panel" { controller.unlockVault = nil }
            controller.authenticationPanel = panel
            controller.canAuthenticate = { _ in false }
            controller.authenticateRequest = { _, _, _ in false }
            controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com",
                mode: "list-login", recentItemID: nil, choose: true, allowUnlock: true)
            if path == "legacy" {
                await controller.unlock()
            } else {
                let pending = Task { await controller.unlock() }
                try await browserWait { panel.approval != nil }
                let approval = try XCTUnwrap(panel.approval)
                approval.password = "public-wrong"; approval.submitPassword()
                try await browserWait { !approval.working && approval.error != nil }
                // Another flow unlocks while this request still waits.
                vault.isUnlocked = true
                controller.finish()
                await pending.value
            }
            if path == "legacy" { vault.isUnlocked = true; controller.finish() }
            XCTAssertTrue(vault.isUnlocked, path)
            try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close()
        }
    }

    @MainActor private func browserFixture() -> VaultSession {
        let vault = isolatedVaultSession()
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: Data(), syncedAt: .now)
        return vault
    }

    @MainActor private func browserWait(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while !condition(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(condition(), "Timed out waiting for public browser request")
    }


    @MainActor func testCardPickerListsMaskedCardsAndReturnsOnlyThePickedCard() async throws {
        let vault = isolatedVaultSession()
        vault.cache = nil
        func card(_ index: Int, _ name: String, number: String, reprompt: Bool = false) -> VaultItem {
            var item = VaultItem(id: String(format: "00000000-0000-0000-0000-%012d", index), name: name, username: nil, password: nil,
                                 notes: nil, uris: [], requiresMasterPassword: reprompt)
            item.type = .card
            item.card = CardView(cardholderName: "Public Fixture", expMonth: "9", expYear: "2028", code: "123", brand: "Visa", number: number)
            return item
        }
        vault.items = [card(1, "Public card", number: "4111 1111 1111 1111"), card(2, "Reprompt card", number: "5555555555554444", reprompt: true),
                       VaultItem(id: "00000000-0000-0000-0000-000000000003", name: "Public login", username: "public", password: "public",
                                 notes: nil, uris: [], requiresMasterPassword: false, isLogin: true)]
        vault.isUnlocked = true
        let input = Pipe(), output = Pipe()
        let controller = ChromeFillController(connection: .chromeFixture,
            input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault) {}
        let request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://shop.example.com/pay", mode: "list-card", recentItemID: nil, choose: true, allowUnlock: false)
        controller.start()
        try input.fileHandleForWriting.write(contentsOf: ChromeFraming.frame(JSONEncoder().encode(request)))
        let list = try await Task.detached { try ChromeFraming.read(from: output.fileHandleForReading, maxSize: ChromeFraming.limit) }.value
        XCTAssertFalse(String(decoding: list, as: UTF8.self).contains("4111111111111111"), "The full number stays in the app until a pick")
        let suggestions = try JSONDecoder().decode(ChromeFillResponse.self, from: list)
        XCTAssertEqual(suggestions.status, "suggestions")
        XCTAssertEqual(suggestions.suggestions?.map(\.id), ["00000000-0000-0000-0000-000000000001"])
        XCTAssertEqual(suggestions.suggestions?.first?.username, "Visa · •••• 1111 · 09/28")
        let selection = ChromeFillRequest(version: 1, id: request.id, url: request.url, mode: "select", recentItemID: nil, choose: true,
                                          selectedItemID: "00000000-0000-0000-0000-000000000001")
        try input.fileHandleForWriting.write(contentsOf: ChromeFraming.frame(JSONEncoder().encode(selection)))
        let filled = try await Task.detached { try ChromeFraming.read(from: output.fileHandleForReading, maxSize: ChromeFraming.limit) }.value
        let response = try JSONDecoder().decode(ChromeFillResponse.self, from: filled)
        XCTAssertEqual(response.status, "ok")
        XCTAssertEqual(response.credential?.mode, "card")
        XCTAssertEqual(response.credential?.number, "4111111111111111")
        XCTAssertEqual(response.credential?.securityCode, "123")
        XCTAssertEqual(response.credential?.expMonth, "9"); XCTAssertEqual(response.credential?.expYear, "2028")
        XCTAssertNil(response.credential?.password); XCTAssertNil(response.credential?.username)
        try? input.fileHandleForWriting.close()
    }
}
