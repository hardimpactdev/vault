import os
import XCTest
@testable import Vault

struct ActivityCounter: Sendable {
    private let counts = OSAllocatedUnfairLock(initialState: (started: 0, active: 0))
    var started: Int { counts.withLock { $0.started } }
    var active: Int { counts.withLock { $0.active } }

    func begin(_ reason: String) -> MacActivityAssertion {
        counts.withLock { $0.started += 1; $0.active += 1 }
        return MacActivityAssertion { counts.withLock { $0.active -= 1 } }
    }
}

@MainActor final class MacActivityTests: XCTestCase {
    func testEndIsIdempotentAndDeinitIsAFallback() {
        let count = ActivityCounter()
        let activity = count.begin("first")
        activity.end()
        activity.end()
        XCTAssertEqual(count.active, 0)
        _ = count.begin("second")
        XCTAssertEqual(count.started, 2)
        XCTAssertEqual(count.active, 0)
    }

    func testAcceptCoversAuthenticationEvenWhenPeerIsRejected() async throws {
        let path = try VaultLocalSocket.path() + "-" + String(UUID().uuidString.prefix(6))
        defer { unlink(path) }
        let count = ActivityCounter()
        let listener = LocalSocketListener(beginActivity: count.begin)
        try listener.start(at: path, authenticate: { _ -> Bool? in
            XCTAssertEqual(count.active, 1)
            return nil
        }) { _, _, _, close in XCTFail("Rejected peer was dispatched"); close() }
        XCTAssertEqual(count.active, 0)
        let client = try await Task.detached { try VaultLocalSocket.connect(at: path) }.value
        defer { Darwin.close(client) }
        let deadline = ContinuousClock.now + .seconds(3)
        while count.started == 0 && ContinuousClock.now < deadline { await Task.yield() }
        await listener.stop()
        XCTAssertEqual(count.started, 1)
        XCTAssertEqual(count.active, 0)
    }

    func testSocketActivityEndsOnBadFrameAndRequestTimeout() async throws {
        for malformed in [true, false] {
            let input = Pipe(), output = Pipe(), count = ActivityCounter()
            let vault = isolatedVaultSession()
            vault.isUnlocked = true
            let controller = ChromeFillController(connection: .chromeFixture, history: AccessHistory(defaults: nil),
                input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault,
                noteActivity: {}, presentWindow: { _ in }) {}
            controller.beginActivity = count.begin
            controller.requestLifetime = .milliseconds(50)
            if malformed {
                try ChromeFraming.write(Data("invalid".utf8), to: input.fileHandleForWriting)
            } else {
                let request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com",
                                                mode: "login", recentItemID: nil, choose: true)
                try VaultLocalSocket.write(request, to: input.fileHandleForWriting)
            }
            controller.start()
            let deadline = ContinuousClock.now + .seconds(3)
            while !controller.finished && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
            XCTAssertTrue(controller.finished)
            XCTAssertEqual(count.started, 1)
            XCTAssertEqual(count.active, 0)
            try input.fileHandleForWriting.close()
            controller.finish()
        }
    }
}
