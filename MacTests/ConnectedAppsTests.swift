import XCTest
import BitwardenSdk
@testable import Vault
@testable import VaultCore

extension AuthenticatedConnection {
    static var chromeFixture: Self { .init(verifiedIdentity: .bundledChromeHelper) }
}

extension ConnectedAppRegistry {
    static func enabledFixture() -> ConnectedAppRegistry {
        let registry = ConnectedAppRegistry()
        registry.setEnabled(true, for: ConnectedApp.conn.id)
        return registry
    }

    var fixtureConnection: AuthenticatedConnection {
        let app = apps[0]
        return .init(verifiedIdentity: .vaultRelay(app, .init(teamID: app.teamIdentifier,
                                                              signingIdentifier: app.signingIdentifier)))
    }
}

@MainActor final class ConnectedAppsTests: XCTestCase {
    func testMigrationReadsOnlyThePersistentOptInAndRotatesGrants() throws {
        let suite = "vault-connected-\(UUID())"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let legacy = "connIntegrationEnabled"
        let id = ConnectedApp.conn.id
        defaults.register(defaults: [legacy: true, "connectedApps.\(id).enabled": true])
        var registry = ConnectedAppRegistry(defaults: defaults, domain: suite)
        XCTAssertEqual(registry.apps.map(\.id), [id])
        XCTAssertFalse(registry.apps[0].enabled)
        defaults.set(true, forKey: legacy)
        registry = ConnectedAppRegistry(defaults: defaults, domain: suite)
        XCTAssertNil(defaults.persistentDomain(forName: suite)?[legacy])
        let first = registry.fixtureConnection
        XCTAssertTrue(registry.authorizes(first, .loginRelease))
        registry.setEnabled(false, for: id)
        registry.setEnabled(true, for: id)
        XCTAssertFalse(registry.authorizes(first, .loginRelease))
        XCTAssertTrue(registry.authorizes(registry.fixtureConnection, .loginRelease))
        registry.setEnabled(false, for: id)
        defaults.set(true, forKey: legacy)
        XCTAssertFalse(ConnectedAppRegistry(defaults: defaults, domain: suite).apps[0].enabled)
    }

    func testRenamedConnKeepsItsStoredOptIn() throws {
        let current = "connectedApps.dev.hardimpact.conn.enabled"
        let previous = "connectedApps.com.nckrtl.conn.enabled"
        let legacy = "connIntegrationEnabled"
        let cases: [(stored: [String: Bool], expected: Bool?)] = [
            ([previous: true], true), ([previous: false], false), ([legacy: true], true),
            ([previous: true, legacy: false], true), ([previous: false, legacy: true], false),
            ([current: false, previous: true, legacy: true], false),
            ([current: true, previous: false, legacy: false], true), ([:], nil)
        ]
        for (stored, expected) in cases {
            let suite = "vault-connected-\(UUID())"
            let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
            defer { defaults.removePersistentDomain(forName: suite) }
            // Opposite registration defaults must never decide the outcome.
            let registered = expected != true
            defaults.register(defaults: [current: registered, previous: registered, legacy: registered])
            defer { defaults.register(defaults: [current: false, previous: false, legacy: false]) }
            for (key, value) in stored { defaults.set(value, forKey: key) }
            for _ in 0..<2 {
                let registry = ConnectedAppRegistry(defaults: defaults, domain: suite)
                XCTAssertEqual(registry.apps[0].enabled, expected == true, "\(stored)")
                let domain = defaults.persistentDomain(forName: suite) ?? [:]
                XCTAssertEqual(domain[current] as? Bool, expected, "\(stored)")
                XCTAssertNil(domain[previous], "\(stored)")
                XCTAssertNil(domain[legacy], "\(stored)")
            }
        }
    }

    func testOnlyTheUnpairedCompiledConnEntryIsBuiltInConn() throws {
        func edited(_ edit: (inout [String: Any]) -> Void) throws -> ConnectedApp {
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(ConnectedApp.conn)) as? [String: Any])
            edit(&object)
            return try JSONDecoder().decode(ConnectedApp.self, from: JSONSerialization.data(withJSONObject: object))
        }
        XCTAssertTrue(ConnectedApp.conn.isBuiltInConn)
        XCTAssertTrue(try edited { _ in }.isBuiltInConn)
        for id in ["fixture", ConnectedApp.retiredConnID, "dev.hardimpact.conn.dev", ""] {
            let other = try edited { $0["id"] = id }
            XCTAssertFalse(other.paired)
            XCTAssertFalse(other.isBuiltInConn, id)
        }
        for tier in ["standardPicker", "scopedMetadata", "server"] {
            XCTAssertFalse(try edited { $0["tier"] = tier }.isBuiltInConn, tier)
        }
        let cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: Data(#"{"profile":{"id":"00000000-0000-0000-0000-000000000001"},"ciphers":[]}"#.utf8), syncedAt: .now)
        let binding = try JSONSerialization.jsonObject(with: JSONEncoder().encode(VaultBinding(cache)))
        let paired = try edited { $0["accountBinding"] = binding }
        XCTAssertTrue(paired.paired)
        XCTAssertFalse(paired.isBuiltInConn)
    }

    /// Drive the desktop controller directly, bypassing both relays.
    func testCrossProtocolFramesNeverUnlockOrDispatchOnDesktop() async throws {
        let registry = ConnectedAppRegistry.enabledFixture()
        let id = UUID().uuidString
        let browser = #"{"version":1,"id":"\#(id)","mode":"login","url":"https://example.com","choose":false,"allowUnlock":true}"#
        let login = #"{"version":1,"id":"\#(id)","kind":"login","mode":"list-login","url":"https://example.com","choose":false,"allowUnlock":true}"#
        let database = #"{"version":1,"id":"\#(id)","kind":"database","mode":"list-database","allowUnlock":true}"#
        let passkey = #"{"version":1,"id":"\#(id)","kind":"passkey","mode":"passkey-get","url":"https://example.com","options":"{}"}"#
        for (context, frame) in [(registry.fixtureConnection, browser), (.chromeFixture, login),
                                 (.chromeFixture, database), (.chromeFixture, passkey)] {
            let response = try await refused(frame, context, registry)
            XCTAssertEqual(response.status, "cancelled")
        }
        let limited = AuthenticatedConnection(verifiedIdentity: registry.fixtureConnection.verifiedIdentity,
                                              restrictingTo: [.loginList])
        XCTAssertTrue(registry.authorizes(limited, .loginList))
        XCTAssertFalse(registry.authorizes(limited, .trustedBrowserPasskeys))
        let denied = try await refused(passkey, limited, registry)
        XCTAssertEqual(denied.error, "NotAllowedError")
        XCTAssertEqual(denied.id, id)
        let stale = registry.fixtureConnection
        registry.setEnabled(false, for: ConnectedApp.conn.id)
        registry.setEnabled(true, for: ConnectedApp.conn.id)
        let staleReply = try await refused(login, stale, registry)
        XCTAssertEqual(staleReply.status, "error")
    }

    private func refused(_ json: String, _ connection: AuthenticatedConnection,
                         _ registry: ConnectedAppRegistry) async throws -> ChromeFillResponse {
        let input = Pipe(), output = Pipe()
        let vault = isolatedVaultSession()
        let controller = ChromeFillController(connection: connection, registry: registry,
            input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault,
            unlockVault: { _, _ in XCTFail("Protocol rejection must precede unlock") },
            presentWindow: { _ in XCTFail("A rejected frame must never present UI") }) {}
        try ChromeFraming.write(Data(json.utf8), to: input.fileHandleForWriting)
        controller.start()
        controller.requestLifetime = .seconds(1)
        let reply = try await Task.detached { try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading) }.value
        XCTAssertNil(reply.credential)
        XCTAssertNil(reply.databases)
        XCTAssertNil(reply.passkey)
        XCTAssertNil(reply.suggestions)
        XCTAssertNil(controller.request)
        XCTAssertNil(controller.loginRequest)
        XCTAssertNil(controller.databaseRequest)
        XCTAssertFalse(vault.isUnlocked)
        return reply
    }

    func testChromeContinuationRejectsKindEvenWhenSelectionIsOtherwiseValid() throws {
        let id = UUID().uuidString
        let json = #"{"version":1,"id":"\#(id)","mode":"select","url":"https://example.com","choose":true,"selectedItemID":"\#(id)"}"#
        var valid = Data(json.utf8)
        guard case .browser = try AuthenticatedConnection.chromeFixture.decode(&valid) else { return XCTFail() }
        for kind in [#""login""#, #""database""#, "null"] {
            var bytes = Data((json.dropLast() + ",\"kind\":" + kind + "}").utf8)
            XCTAssertThrowsError(try AuthenticatedConnection.chromeFixture.decode(&bytes))
            XCTAssertTrue(bytes.allSatisfy { $0 == 0 })
        }
    }

    func testAlreadyUnlockedBrowserReleasesArePrivateAndSeparateFromUnlock() async throws {
        let suite = "vault-browser-access-\(UUID())"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let history = AccessHistory(defaults: defaults)
        let vault = isolatedVaultSession()
        defer { vault.lock() }
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: Data(#"{"profile":{"id":"00000000-0000-0000-0000-000000000001"},"ciphers":[]}"#.utf8), syncedAt: .now)
        await vault.unlockFixture()
        let site = "https://private.example.com"
        let item = VaultItem(id: UUID().uuidString, name: "private-name", username: "private-account",
            password: "private-password", notes: nil,
            uris: [LoginUriView(uri: site, match: .host, uriChecksum: nil)],
            requiresMasterPassword: false, totp: "JBSWY3DPEHPK3PXP", isLogin: true)
        vault.items = [item]
        let safari = SafariCredentialBroker(vault: vault)
        for mode in ["login", "code"] {
            let input = Pipe(), output = Pipe()
            let controller = ChromeFillController(connection: .chromeFixture, history: history,
                input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault, noteActivity: {}, presentWindow: { _ in }) {}
            controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: site, mode: mode,
                                                   recentItemID: nil, choose: true)
            await controller.unlock()
            controller.fill(item)
            let reply = try await Task.detached { try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading) }.value
            XCTAssertNotNil(reply.credential)
            var request = SafariFillRequest(id: UUID().uuidString, action: "list", url: site, tab: 1,
                                            document: UUID().uuidString, mode: mode)
            let list = await safari.handle(request)
            SafariSessionBridge.recordRelease(list, sent: true, record: history.recorder(for: .safari))
            request.action = "select"; request.itemID = item.id; request.token = list.token
            let selected = await safari.handle(request)
            XCTAssertNotNil(selected.credential)
            SafariSessionBridge.recordRelease(selected, sent: true, record: history.recorder(for: .safari))
        }
        XCTAssertEqual(history.entries.map(\.client), [.safari, .chrome, .safari, .chrome])
        XCTAssertEqual(history.entries.map(\.operation), [.otp, .otp, .login, .login])
        XCTAssertTrue(history.entries.allSatisfy { $0.outcome == .allowed })
        let data = try XCTUnwrap(defaults.data(forKey: "vault.mac.accessHistory"))
        let stored = String(decoding: data, as: UTF8.self)
        for field in ["private", "example.com", item.id, "JBSWY3DPEHPK3PXP", TEST_EMAIL] {
            XCTAssertFalse(stored.contains(field))
        }
    }
}
