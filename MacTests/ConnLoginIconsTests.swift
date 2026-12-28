import AppKit
import BitwardenSdk
import XCTest
@testable import Vault
@testable import VaultCore

/// Icons in Conn's `list-login` reply: bounded, optional, never blocking. Public fixtures only.
final class ConnLoginIconsTests: XCTestCase {
    /// A solid-colour PNG, or a noisy one that does not compress.
    private func png(side: Int, noisy: Bool = false) -> Data {
        let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: side, pixelsHigh: side, bitsPerSample: 8,
            samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        var generator = SystemRandomNumberGenerator()
        for x in 0..<side { for y in 0..<side {
            let color = noisy
                ? NSColor(red: .random(in: 0...1, using: &generator), green: .random(in: 0...1, using: &generator),
                          blue: .random(in: 0...1, using: &generator), alpha: 1)
                : NSColor(red: 0.2, green: 0.5, blue: 0.9, alpha: 1)
            rep.setColor(color, atX: x, y: y)
        } }
        return rep.representation(using: .png, properties: [:])!
    }

    private func login(_ id: String, host: String?) -> VaultItem {
        VaultItem(id: id, name: "Public login", username: "public", password: "public-password", notes: nil,
            uris: host.map { [LoginUriView(uri: "https://\($0)", match: .host, uriChecksum: nil)] } ?? [],
            requiresMasterPassword: false, isLogin: true)
    }

    func testThumbnailShrinksALargeIconToForty() throws {
        let thumb = try XCTUnwrap(ConnLoginIcons.thumbnail(from: png(side: 128)))
        let rep = try XCTUnwrap(NSBitmapImageRep(data: thumb))
        XCTAssertLessThanOrEqual(max(rep.pixelsWide, rep.pixelsHigh), ConnLoginIcons.maxPixels)
        XCTAssertLessThanOrEqual(thumb.count, ConnLoginIcons.maxPNGBytes)
        XCTAssertEqual(Array(thumb.prefix(4)), [0x89, 0x50, 0x4E, 0x47])
    }

    func testThumbnailRefusesInvalidEmptyAndOversizedIcons() {
        XCTAssertNil(ConnLoginIcons.thumbnail(from: Data()))
        XCTAssertNil(ConnLoginIcons.thumbnail(from: Data("not an image".utf8)))
        XCTAssertNil(ConnLoginIcons.thumbnail(from: Data(count: 300 * 1_024)), "Over the 256 KiB transport cap")
        let fine = png(side: 64, noisy: true)
        XCTAssertNotNil(ConnLoginIcons.thumbnail(from: fine, maxBytes: 100_000))
        XCTAssertNil(ConnLoginIcons.thumbnail(from: fine, maxBytes: 100), "A PNG over the byte cap gives no icon")
    }

    @MainActor func testLoadReturnsIconsOnlyForItemsWithAHostAndAnImage() async {
        let items = [login("a", host: "books.example.com"), login("b", host: nil), login("c", host: "missing.example.com"),
                     login("d", host: "broken.example.com")]
        let icon = png(side: 64)
        let icons = await ConnLoginIcons.load(for: items, server: "https://public.invalid") { _, host in
            switch host { case "books.example.com": icon; case "broken.example.com": Data("nope".utf8); default: nil }
        }
        XCTAssertEqual(Set(icons.keys), ["a"])
        XCTAssertNotNil(icons["a"].flatMap { Data(base64Encoded: $0) }.flatMap { ConnLoginIcons.thumbnail(from: $0) })
    }

    @MainActor func testLoadAsksOncePerHostAndNeedsAServer() async {
        var asked: [String] = []
        let icon = png(side: 32)
        let items = [login("a", host: "example.com"), login("b", host: "example.com")]
        let icons = await ConnLoginIcons.load(for: items, server: "https://public.invalid") { _, host in asked.append(host); return icon }
        XCTAssertEqual(asked, ["example.com"]); XCTAssertEqual(Set(icons.keys), ["a", "b"])
        let none = await ConnLoginIcons.load(for: items, server: nil) { _, _ in icon }
        XCTAssertTrue(none.isEmpty)
    }

    @MainActor func testLoadStopsWaitingAtTheDeadline() async {
        let started = ContinuousClock.now
        let items = [login("a", host: "slow.example.com"), login("b", host: "fast.example.com")]
        let icon = png(side: 32)
        let icons = await ConnLoginIcons.load(for: items, server: "https://public.invalid", fetch: { _, host in
            if host == "slow.example.com" { try? await Task.sleep(for: .seconds(5)) }
            return icon
        }, deadline: .milliseconds(150))
        XCTAssertLessThan(ContinuousClock.now - started, .seconds(2))
        XCTAssertEqual(Set(icons.keys), ["b"], "The slow icon is left out; the reply is not held")
    }

    @MainActor func testLoadKeepsAllIconsInsideTheReplyBudget() async {
        let icon = png(side: 40, noisy: false)
        let items = (0..<40).map { login("id-\($0)", host: "site\($0).example.com") }
        let icons = await ConnLoginIcons.load(for: items, server: "https://public.invalid") { _, _ in icon }
        XCTAssertLessThanOrEqual(icons.values.reduce(0) { $0 + $1.utf8.count }, ConnLoginIcons.maxTotalBase64)
        XCTAssertFalse(icons.isEmpty)
    }
}
