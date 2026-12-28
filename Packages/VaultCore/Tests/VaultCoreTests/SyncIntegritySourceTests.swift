import XCTest

/// Source checks for rules that unit fixtures cannot observe directly.
final class SyncIntegritySourceTests: XCTestCase {
    private func source(_ path: String) throws -> String {
        let tests = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        let sources = tests.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Sources/VaultCore")
        return try String(contentsOf: sources.appendingPathComponent(path), encoding: .utf8)
    }

    /// Note 22: every sync body is decoded by the one detached helper.
    func testSyncBodiesAreDecodedOnlyByTheDetachedHelper() throws {
        let text = try source("VaultSession.swift")
        let lines = text.split(separator: "\n").filter { $0.contains("decode(SyncResponse.self") }
        XCTAssertEqual(lines.count, 1, lines.joined(separator: "\n"))
        XCTAssertTrue(lines.first?.contains("Task.detached") == true)
    }

    /// The cache read log keeps only the error domain and code public.
    func testCacheReadLogKeepsPathAndUnderlyingErrorPrivate() throws {
        let line = try XCTUnwrap(source("VaultStorage.swift").split(separator: "\n").first { $0.contains("Cache read failed") })
        XCTAssertTrue(line.contains("underlying, privacy: .private"))
        XCTAssertTrue(line.contains("url.path, privacy: .private"))
        XCTAssertTrue(line.contains("failure.domain, privacy: .public"))
    }
}
