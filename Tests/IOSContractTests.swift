import XCTest
@testable import VaultCore

// VaultCoreTests runs on macOS only. These repeat the two portable checks whose result depends on
// iOS: the upstream iOS SDK binary, and the iOS branch for account metadata.

@MainActor final class IOSPasskeyContractTests: PasskeyUpdateFixture {
    func testDesktopBrowserPasskeyCanBeReadAndUsedOnIOS() async throws {
        try await checkDesktopBrowserPasskeyCanBeReadAndUsed()
    }
}

@MainActor final class IOSAccountContractTests: SyncFixture {
    func testDirectReplacementClearsSeededAccountMetadata() async throws {
        try await checkDirectReplacementClearsAutoFill()
    }
}
