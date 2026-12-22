import XCTest
@testable import Vault

@MainActor final class NotificationTests: XCTestCase {
    // Generated independently with Python msgpack from Vaultwarden's
    // create_update envelope, including a timestamp extension in the payload.
    private let update = "6b950180c0ae526563656976654d6573736167659183a9436f6e746578744964c0a45479706500a75061796c6f616482a24964d92430303030303030302d303030302d303030302d303030302d303030303030303030303831ac5265766973696f6e44617465d6ff6accb2c0"
    private func bytes(_ hex: String) -> Data {
        Data(stride(from: 0, to: hex.count, by: 2).map { index in
            let start = hex.index(hex.startIndex, offsetBy: index)
            return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
        })
    }
    private func message(_ type: String) -> Data { bytes(update.replacingOccurrences(of: "5479706500", with: "54797065" + type)) }
    private func ready() throws -> NotificationWire {
        var wire = NotificationWire(); XCTAssertEqual(try wire.consume(Data("{}\u{1e}".utf8)), [])
        XCTAssertTrue(wire.ready); return wire
    }
    func testVaultwardenEnvelopeAndTimestampWithFragmentedHandshakeAndMessages() throws {
        var wire = NotificationWire()
        XCTAssertEqual(try wire.consume(Data("{".utf8)), []); XCTAssertFalse(wire.ready)
        let packet = Data("}\u{1e}".utf8) + bytes(update)
        var events: [VaultNotification] = []
        for byte in packet { events += try wire.consume(Data([byte])) }
        XCTAssertTrue(wire.ready); XCTAssertEqual(events, [.refresh])
        XCTAssertEqual(try wire.consume(bytes(update) + message("01") + Data([2, 0x91, 6])), [.refresh, .refresh])
    }
    func testMultiByteLengthAndVaultwarden64BitTimestamp() throws {
        var wire = try ready()
        let packet = bytes("9c01950180c0ae526563656976654d6573736167659183a9436f6e746578744964c0a45479706500a75061796c6f616483a24964d92430303030303030302d303030302d303030302d303030302d303030303030303030303831a6557365724964d92430303030303030302d303030302d303030302d303030302d303030303030303030303031ac5265766973696f6e44617465d7ff00009c406accb2c0")
        XCTAssertEqual(try wire.consume(packet.prefix(1)), [])
        XCTAssertEqual(try wire.consume(packet.dropFirst()), [.refresh])
    }
    func testLogoutAndAllVaultInvalidationsButIgnoreSends() throws {
        var wire = try ready()
        for kind in Array(0...10) + Array(17...19) {
            XCTAssertEqual(try wire.consume(message(String(format: "%02x", kind))), [.refresh])
        }
        XCTAssertEqual(try wire.consume(message("0b")), [.logout])
        XCTAssertEqual(try wire.consume(message("0c")), [])
        XCTAssertEqual(try wire.consume(message("64")), [])
    }
    func testRevocationSurvivesRelaunchAndIsScopedToCanonicalAccount() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        func cache(_ server: String, _ email: String) -> EncryptedVault {
            EncryptedVault(version: 1, server: server, email: email,
                kdf: .init(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
                encryptedKey: "public", encryptedPrivateKey: "public", sync: Data(), syncedAt: .now)
        }
        try VaultRevocations(directory: directory).revoke(cache("https://HOST.invalid:443/vault/", "A@B.invalid"))
        let newProcess = VaultRevocations(directory: directory)
        XCTAssertTrue(newProcess.blocked(cache("https://host.invalid/vault", "a@b.invalid")))
        XCTAssertTrue(newProcess.blocked(cache("https://host.invalid/vault/old/..", "a@b.invalid")))
        XCTAssertFalse(newProcess.blocked(cache("https://host.invalid/other", "a@b.invalid")))
        XCTAssertFalse(newProcess.blocked(cache("https://host.invalid/vault", "different@b.invalid")))
    }

    func testRevokedCacheClearsRankingsAndRetriesIndexRemovalEvenAfterCacheDeletion() async throws {
        let suite = "fixture.revocation.\(UUID())"
        let group = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { group.removePersistentDomain(forName: suite) }
        group.set(false, forKey: "biometricEnabled")
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let cache = EncryptedVault(version: 1, server: "https://vault.invalid", email: "fixture@example.com",
            kdf: .init(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: "public", encryptedPrivateKey: "public",
            sync: Data(#"{"profile":{"id":"fixture"}}"#.utf8), syncedAt: .now)
        let sites = ["login.example.com"]
        let id = UUID().uuidString.lowercased()
        WebsiteLoginPreference.remember(id, services: sites, in: group)
        RecentPasswordSelection.remember(id, services: sites, defaults: group)
        XCTAssertEqual(WebsiteLoginPreference.preferredID(services: sites, in: group), id)
        try VaultRevocations(directory: directory).revoke(cache)
        var disk: EncryptedVault? = cache
        let credentials = VaultCredentials(read: { nil }, save: { _ in }, delete: { _ in }, deleteCache: { disk = nil })
        let failed = expectation(description: "Removal attempted while locked")
        let first = VaultSession(preferences: group, revokeSafariSession: {}, recovery: .init(directory: directory),
            loadCache: { disk }, credentials: credentials, localPreferences: group, clearCodeSuggestions: { _ in
                failed.fulfill()
                throw CocoaError(.fileWriteNoPermission)
            })
        XCTAssertEqual(first.syncIssue, .signInRequired)
        XCTAssertNil(disk)
        XCTAssertNil(WebsiteLoginPreference.preferredID(services: sites, in: group))
        XCTAssertNil(RecentPasswordSelection.read(services: sites, defaults: group))
        await fulfillment(of: [failed], timeout: 2)

        let reopened = try XCTUnwrap(UserDefaults(suiteName: suite))
        XCTAssertNotNil(reopened.string(forKey: AutoFillIndex.pendingCleanupKey))
        let cleared = expectation(description: "Relaunch cleared the store without a cached account")
        let next = VaultSession(preferences: reopened, revokeSafariSession: {}, recovery: .init(directory: directory),
            loadCache: { disk }, credentials: credentials, localPreferences: reopened, clearCodeSuggestions: { forced in
                XCTAssertTrue(forced)
                cleared.fulfill()
            })
        await fulfillment(of: [cleared], timeout: 2)
        XCTAssertNil(next.cache)
        XCTAssertNil(reopened.object(forKey: AutoFillIndex.pendingCleanupKey))
    }

    func testMalformedAndOversizedFramesFailClosed() throws {
        let invalid: [Data] = [Data([0]), Data([0xff, 0xff, 0xff, 0xff, 0xff]),
            Data([1, 0xc1]), Data([2, 0x91, 7]), Data([3, 0x91, 6, 0]),
            Data([6, 0xdd, 0xff, 0xff, 0xff, 0xff, 0]), Data(repeating: 0, count: NotificationWire.limit + 1)]
        for packet in invalid {
            var wire = try ready(); XCTAssertThrowsError(try wire.consume(packet))
        }
        for handshake in ["{\"error\":\"secret server response\"}\u{1e}", "null\u{1e}", "[]\u{1e}", String(repeating: "x", count: 1_025)] {
            var wire = NotificationWire(); XCTAssertThrowsError(try wire.consume(Data(handshake.utf8)))
        }
        var wire = try ready()
        XCTAssertThrowsError(try wire.consume(bytes(update.replacingOccurrences(of: "5479706500", with: "54797065c0"))))
    }
    func testDeepPayloadAndHugeExtensionLengthAreRejected() throws {
        var wire = try ready()
        // Nested arrays and an extension length that would overflow unchecked arithmetic.
        XCTAssertThrowsError(try wire.consume(Data([20]) + Data(repeating: 0x91, count: 19) + Data([0xc0])))
        wire = try ready()
        XCTAssertThrowsError(try wire.consume(Data([6, 0xc9, 0xff, 0xff, 0xff, 0xff, 0])))
    }
    func testRedirectNeverReceivesBearerToken() throws {
        let connection = VaultNotifications()
        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }
        let request = try VaultNotifications.request(server: "https://example.com", token: "public-token")
        let task = session.webSocketTask(with: request)
        connection.urlSession(session, task: task,
            willPerformHTTPRedirection: HTTPURLResponse(url: request.url!, statusCode: 302, httpVersion: nil, headerFields: nil)!,
            newRequest: URLRequest(url: URL(string: "https://other.example.com")!)) { redirected in
                XCTAssertNil(redirected)
            }
    }
    func testRequestUsesSecureSameServerPathAndHeaderOnly() throws {
        let request = try VaultNotifications.request(server: "https://example.com:8443/vault/", token: "public-token")
        XCTAssertEqual(request.url?.absoluteString, "wss://example.com:8443/vault/notifications/hub")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer public-token")
        XCTAssertNil(request.url?.query)
        for server in ["http://example.com", "https://user:password@example.com", "https://example.com/?token=x", "https://example.com/#x", "wss://example.com"] {
            XCTAssertThrowsError(try VaultNotifications.request(server: server, token: "public-token"))
        }
    }
}

@MainActor final class NotificationFixture: VaultNotificationConnection {
    var receive: (@MainActor (VaultNotification) async -> Void)?
    var starts = 0
    var closed = false
    var fail = false
    var connected = false
    func run(server: String, token: String, receive: @escaping @MainActor (VaultNotification) async -> Void) async throws {
        starts += 1; closed = false; self.receive = receive
        if connected { await receive(.refresh) }
        while !Task.isCancelled && !closed {
            if fail { throw URLError(.networkConnectionLost) }
            try await Task.sleep(for: .milliseconds(10))
        }
    }
    func close() { closed = true }
}
