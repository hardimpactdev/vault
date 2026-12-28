import XCTest
@testable import VaultCore

final class RecentPasswordSelectionTests: XCTestCase {
    func testProviderActivationPurgesWithoutReadingOrConsumingALiveSelection() throws {
        let suite = "vault-provider-\(UUID())"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let now = Date.now, key = "recentPasswordSelection"
        func remember() {
            RecentPasswordSelection.remember(UUID().uuidString, services: ["https://example.com"],
                                             defaults: defaults, now: now)
        }
        remember()
        RecentPasswordSelection.purgeExpired(defaults: defaults, now: now.addingTimeInterval(299))
        XCTAssertNotNil(defaults.dictionary(forKey: key))
        RecentPasswordSelection.purgeExpired(defaults: defaults, now: now.addingTimeInterval(300))
        XCTAssertNil(defaults.object(forKey: key))
        remember()
        defaults.set(UUID().uuidString, forKey: key + ".epoch")
        RecentPasswordSelection.purgeExpired(defaults: defaults, now: now)
        XCTAssertNil(defaults.object(forKey: key))
        remember()
        RecentPasswordSelection.purgeExpired(defaults: defaults, now: now.addingTimeInterval(-1))
        XCTAssertNil(defaults.object(forKey: key))
    }
}
