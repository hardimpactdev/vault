import XCTest
@testable import VaultCore

/// Frozen build-84 envelope layout (68c9af7). No production account, container,
/// Keychain service, or remote endpoint is read. These exercise real disk loading
/// and the production VaultSession initializer, not the SDK unlock path.

/// Setup shared by the hostless CacheCompatibilityTests and the app-hosted CacheCompatibilityViewTests.
@MainActor class CacheCompatibilityFixture: XCTestCase {
    func startupFixture(load: @escaping () throws -> EncryptedVault?) -> VaultSession {
        VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {},
                     recovery: .init(directory: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)),
                     loadCache: load, refreshToken: { nil }, localPreferences: nil)
    }
}
