import Darwin
import Foundation
import os
import XCTest
@testable import Vault
@testable import VaultCore

/// XCTest instantiates the test bundle's principal class before the first case.
/// Compare only Vault keys. Never log the values or restore a polluted domain.
@objc(VaultDefaultsObserver)
final class VaultDefaultsObserver: NSObject, XCTestObservation {
    private static let installed = OSAllocatedUnfairLock(initialState: false)
    static var active: Bool { installed.withLock { $0 } }
    private var before: [String: NSDictionary] = [:]

    override init() {
        super.init()
        Self.installed.withLock { $0 = true }
        XCTestObservationCenter.shared.addTestObserver(self)
    }

    private func snapshot() -> [String: NSDictionary] {
        let domains = ["group": UserDefaults(suiteName: VaultStorage.group), "standard": UserDefaults.standard]
        return domains.mapValues { defaults in
            (defaults?.dictionaryRepresentation().filter {
                $0.key == "biometricEnabled" || $0.key.hasPrefix("vault.")
            } ?? [:]) as NSDictionary
        }
    }

    func testCaseWillStart(_ testCase: XCTestCase) { before = snapshot() }
    func testCaseDidFinish(_ testCase: XCTestCase) {
        for (domain, after) in snapshot() where before[domain] != after {
            testCase.record(XCTIssue(type: .assertionFailure, compactDescription: "Test changed Vault preferences in \(domain)"))
        }
    }
}

@MainActor final class ExternalBoundaryTests: XCTestCase {
    func testDefaultsObserverInstalled() {
        XCTAssertTrue(VaultDefaultsObserver.active)
        XCTAssertNotNil(UserDefaults(suiteName: VaultStorage.group))
    }

    func testAcceptRecoversAfterTransientAndFatalFailure() async throws {
        let path = try VaultLocalSocket.path() + "-" + String(UUID().uuidString.prefix(6))
        defer { unlink(path) }
        let attempts = OSAllocatedUnfairLock(initialState: 0)
        let listener = LocalSocketListener(acceptConnection: { fd in
            let attempt = attempts.withLock { $0 += 1; return $0 }
            switch attempt {
            case 1: errno = ECONNABORTED; return -1
            case 2: Darwin.close(fd); errno = EBADF; return -1
            default: return LocalSocketListener.acceptClient(fd)
            }
        })
        var accepted = false
        try listener.start(at: path, authenticate: { VaultLocalSocket.trustedVaultPeer($0) ? true : nil }) { _, _, _, close in
            accepted = true
            close()
        }
        let deadline = ContinuousClock.now + .seconds(5)
        while attempts.withLock({ $0 }) < 3 && ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertTrue(listener.listening)
        let client = try await Task.detached { try VaultLocalSocket.connect(at: path) }.value
        defer { Darwin.close(client) }
        while !accepted && ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(accepted)
        await listener.stop()
        XCTAssertFalse(listener.listening)
    }

    func testSignedBundledBridgeRoundTripAndResignedCopyRejected() async throws {
        let app = Bundle.main.bundleURL
        let helper = app.appendingPathComponent("Contents/Helpers/VaultChromeBridge")
        let path = try VaultLocalSocket.path() + "-" + String(UUID().uuidString.prefix(6))
        let bridge = MacSessionBridge()
        try bridge.listenForFixture(at: path, vault: isolatedVaultSession())
        defer { unlink(path) }
        // Sandboxed tests cannot exec a freshly written file in their container.
        let copy = app.deletingLastPathComponent().appendingPathComponent("ResignedVaultChromeBridge")
        for binary in [helper, copy] {
            let process = Process(), output = Pipe(), diagnostic = Pipe()
            process.executableURL = binary
            process.arguments = ["--probe-bundled-listener", path, app.path]
            process.standardOutput = output
            process.standardError = diagnostic
            try process.run()
            while process.isRunning { try await Task.sleep(for: .milliseconds(10)) }
            let trace = try diagnostic.fileHandleForReading.readToEnd() ?? Data()
            XCTAssertTrue(String(decoding: trace, as: UTF8.self).contains("bridge: connected"))
            if binary == helper {
                XCTAssertEqual(process.terminationStatus, 0)
                let reply = try VaultLocalSocket.read(ChromeFillResponse.self, from: output.fileHandleForReading)
                XCTAssertEqual(reply.status, "ready")
            } else {
                XCTAssertNotEqual(process.terminationStatus, 0)
                XCTAssertTrue(output.fileHandleForReading.readDataToEndOfFile().isEmpty)
            }
        }
        await bridge.stop()
    }
}
