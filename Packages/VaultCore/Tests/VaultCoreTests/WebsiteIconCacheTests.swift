import XCTest
@testable import VaultCore

@MainActor final class WebsiteIconCacheTests: XCTestCase {
    func testCoalescesRowsAndSeparatesServersAndHosts() async throws {
        let fetcher = IconFetcher()
        let cache = WebsiteIconCache(enabled: { true }, fetch: { try await fetcher.fetch($0, $1) })
        async let first = cache.data(server: "https://one.invalid", host: "example.com")
        async let second = cache.data(server: "https://one.invalid", host: "example.com")
        let values = try await [first, second]
        XCTAssertEqual(values[0], values[1])
        _ = try await cache.data(server: "https://one.invalid", host: "example.com")
        var calls = await fetcher.calls; XCTAssertEqual(calls, 1)
        _ = try await cache.data(server: "https://two.invalid", host: "example.com")
        _ = try await cache.data(server: "https://one.invalid", host: "other.example")
        calls = await fetcher.calls; XCTAssertEqual(calls, 3)
    }

    func testRemoteIconsRequireOptInAndDisablingClearsCachedIcons() async throws {
        let suite = "fixture.icons.\(UUID())"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let fetcher = IconFetcher()
        let cache = WebsiteIconCache(enabled: { WebsiteIconPreference.enabled(in: defaults) },
                                     fetch: { try await fetcher.fetch($0, $1) })
        XCTAssertFalse(WebsiteIconPreference.enabled(in: nil))
        XCTAssertFalse(WebsiteIconPreference.enabled(in: defaults))
        let initial = try await cache.data(server: "https://fixture.invalid", host: "example.com")
        XCTAssertNil(initial)
        var calls = await fetcher.calls
        XCTAssertEqual(calls, 0)

        defaults.set(true, forKey: WebsiteIconPreference.key)
        XCTAssertTrue(WebsiteIconPreference.enabled(in: defaults))
        let icon = try await cache.data(server: "https://fixture.invalid", host: "example.com")
        XCTAssertNotNil(icon)
        calls = await fetcher.calls
        XCTAssertEqual(calls, 1)

        defaults.set(false, forKey: WebsiteIconPreference.key)
        for host in ["example.com", "another.example"] {
            let result = try await cache.data(server: "https://fixture.invalid", host: host)
            XCTAssertNil(result)
        }
        calls = await fetcher.calls
        XCTAssertEqual(calls, 1)
        defaults.set(true, forKey: WebsiteIconPreference.key)
        _ = try await cache.data(server: "https://fixture.invalid", host: "example.com")
        calls = await fetcher.calls
        XCTAssertEqual(calls, 2)
    }

    func testEvictionNegativeCacheAndClear() async throws {
        let fetcher = IconFetcher()
        let cache = WebsiteIconCache(capacity: 1, enabled: { true }, fetch: { try await fetcher.fetch($0, $1) })
        _ = try await cache.data(server: "https://one.invalid", host: "missing.example")
        let missing = try await cache.data(server: "https://one.invalid", host: "missing.example")
        XCTAssertNil(missing)
        var calls = await fetcher.calls; XCTAssertEqual(calls, 1)
        _ = try await cache.data(server: "https://one.invalid", host: "example.com")
        _ = try await cache.data(server: "https://one.invalid", host: "missing.example")
        calls = await fetcher.calls; XCTAssertEqual(calls, 3)
        cache.clear()
        _ = try await cache.data(server: "https://one.invalid", host: "missing.example")
        calls = await fetcher.calls; XCTAssertEqual(calls, 4)
    }

    func testLockClearRejectsLateCompletionAndForcesFreshFetch() async throws {
        let fetcher = IconFetcher()
        let cache = WebsiteIconCache(enabled: { true }, fetch: { try await fetcher.fetch($0, $1) })
        let loading = Task { try await cache.data(server: "https://one.invalid", host: "example.com") }
        while await fetcher.calls == 0 { await Task.yield() }
        cache.clear()
        do { _ = try await loading.value; XCTFail("A cleared fetch must not repopulate the cache") } catch {}
        _ = try await cache.data(server: "https://one.invalid", host: "example.com")
        let calls = await fetcher.calls; XCTAssertEqual(calls, 2)
    }
}

private actor IconFetcher {
    var calls = 0
    func fetch(_ server: String, _ host: String) async throws -> Data {
        calls += 1
        try await Task.sleep(for: .milliseconds(30))
        if host == "missing.example" { throw URLError(.fileDoesNotExist) }
        return Data((server + host).utf8)
    }
}
