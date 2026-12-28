import XCTest
import BitwardenSdk
import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif
@testable import Vault
@testable import VaultCore

final class EntryPropertiesViewTests: EntryPropertiesFixture {
    /// A tag typed in "New tag" but not added is kept on Save (V16).
    func testCustomFieldMovesUseVisibleNeighborsAndBoundaries() throws {
        var draft = EntryProperties()
        let a = CustomFieldDraft(name: "A")
        let b = CustomFieldDraft(name: "B")
        draft.fields = [a]
        try draft.setTags(["Public"])
        let marker = try XCTUnwrap(draft.fields.last)
        draft.fields.append(b)
        XCTAssertFalse(draft.canMove(a.id, .up))
        XCTAssertTrue(draft.canMove(a.id, .down))
        XCTAssertTrue(draft.canMove(b.id, .up))
        XCTAssertFalse(draft.canMove(b.id, .down))
        XCTAssertFalse(draft.canMove(marker.id, .up))
        draft.move(a.id, .down)
        XCTAssertEqual(draft.fields, [b, marker, a])
        draft.move(a.id, .up)
        XCTAssertEqual(draft.fields, [a, marker, b])
        draft.fields = [marker, a]
        XCTAssertFalse(draft.canMove(a.id, .up))
        draft.fields = [b, marker]
        XCTAssertFalse(draft.canMove(b.id, .down))
        draft.move(b.id, .down)
        XCTAssertEqual(draft.fields, [b, marker])
    }

    func testTypedTagCommitsOnSaveAndKeepsInvalidText() throws {
        var properties = EntryProperties()
        var typed = "  "
        XCTAssertNil(properties.commitTypedTag(&typed))
        XCTAssertEqual(properties.tags, [])
        XCTAssertEqual(typed, "  ")
        typed = "Orbit"
        XCTAssertNil(properties.commitTypedTag(&typed))
        XCTAssertEqual(properties.tags, ["Orbit"])
        XCTAssertEqual(typed, "")
        typed = "Laravel Cloud"
        XCTAssertNil(properties.commitTypedTag(&typed))
        XCTAssertEqual(typed, "")
        XCTAssertEqual(Set(properties.tags), ["Orbit", "Laravel Cloud"])
    }

    @MainActor func testPublicPropertiesLayout() async throws {
        let client = try await Self.sdk()
        let vault = isolatedVaultSession()
        do {
            vault.cache = try Self.cache([await Self.object(await Self.fixture(client: client))])
            await vault.unlock(password: TEST_PASSWORD)
            let item = try XCTUnwrap(vault.items.first)
            let view = EntryPropertiesEditor(vault: vault, item: item).environment(\.scenePhase, .active).unredacted()
            #if os(macOS)
            let host = NSHostingController(rootView: view)
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 580, height: 680), styleMask: [.titled], backing: .buffered, defer: false)
            window.contentViewController = host; window.makeKeyAndOrderFront(nil)
            try await Task.sleep(for: .milliseconds(200)); host.view.layoutSubtreeIfNeeded()
            let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
            host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
            let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
            window.orderOut(nil)
            #else
            let host = UIHostingController(rootView: view)
            let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
            let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
            host.view.frame = window.bounds
            try await Task.sleep(for: .milliseconds(200)); host.view.layoutIfNeeded()
            let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
            let attachment = XCTAttachment(image: image)
            window.isHidden = true
            #endif
            attachment.name = "Public custom fields editor"; attachment.lifetime = .keepAlways; add(attachment)
            vault.lock()
        }
    }
}
