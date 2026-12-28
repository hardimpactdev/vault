import XCTest
import SwiftUI
import AppKit
@testable import Vault
@testable import VaultCore

final class MacHealthLayoutTests: XCTestCase {
    @MainActor func testPublicHealthLayout() async throws {
        let vault = isolatedVaultSession()
        vault.isUnlocked = true
        vault.items = ["Personal mail", "Example forum", "Work account"].enumerated().map { index, name in
            VaultItem(id: String(index), name: name, username: "public@example.com", password: index == 2 ? "123456" : "password",
                notes: nil, uris: [], requiresMasterPassword: false, isLogin: true)
        }
        await vault.refreshPasswordHealth()
        let controller = NSHostingController(rootView: NavigationStack {
            HealthPage(vault: vault, nav: VaultNavigation())
        }.environment(\.scenePhase, .active).unredacted())
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 840, height: 620), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentViewController = controller
        window.setContentSize(NSSize(width: 840, height: 620))
        window.makeKeyAndOrderFront(nil)
        defer { window.orderOut(nil); vault.lock() }
        try await Task.sleep(for: .milliseconds(200))
        let host = controller.view; host.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: bitmap)
        let data = try XCTUnwrap(bitmap.representation(using: .png, properties: [:]))
        let attachment = XCTAttachment(data: data, uniformTypeIdentifier: "public.png")
        attachment.name = "Password health public fixture"; attachment.lifetime = .keepAlways; add(attachment)
        XCTAssertEqual(vault.passwordHealth?.findings.count, 3)
    }
}
