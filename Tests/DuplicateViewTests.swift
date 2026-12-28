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

final class DuplicateViewTests: DuplicateFixture {
    @MainActor func testDuplicateDraftLayout() async throws {
        let client = try await Self.sdk(), original = try await Self.fixture(client)
        let vault = isolatedVaultSession()
        vault.cache = try Self.cache([original]); await vault.unlock(password: TEST_PASSWORD); defer { vault.lock() }
        let item = try XCTUnwrap(vault.items.first)
        let view = DuplicateEntryEditor(vault: vault, item: item) { _ in }.environment(\.scenePhase, .active)
        #if os(macOS)
        let host = NSHostingView(rootView: view.unredacted()); host.frame = NSRect(x: 0, y: 0, width: 580, height: 720)
        let window = NSWindow(contentRect: host.frame, styleMask: [.titled], backing: .buffered, defer: false)
        window.contentView = host; window.orderFront(nil)
        try await Task.sleep(for: .milliseconds(200)); host.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: host.bounds)); host.cacheDisplay(in: host.bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        window.orderOut(nil)
        #else
        let host = UIHostingController(rootView: view.unredacted())
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
        host.view.frame = window.bounds
        try await Task.sleep(for: .milliseconds(200)); host.view.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image); window.isHidden = true
        #endif
        attachment.name = "Duplicate draft public fixture"; attachment.lifetime = .keepAlways; add(attachment)
    }
}
