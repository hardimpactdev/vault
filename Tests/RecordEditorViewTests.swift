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

final class RecordEditorViewTests: RecordEditorFixture {
    @MainActor func testPublicEditorLayouts() async throws {
        let client = try await Self.sdk()
        let vault = isolatedVaultSession()
        for kind in RecordKind.allCases {
            vault.cache = try Self.cache([await Self.fixture(kind, client: client)])
            await vault.unlock(password: TEST_PASSWORD)
            let item = try XCTUnwrap(vault.items.first)
            let view = RecordEditor(vault: vault, kind: kind, item: item).environment(\.scenePhase, .active).unredacted()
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
            attachment.name = "Public \(kind.title) editor"; attachment.lifetime = .keepAlways; add(attachment)
            vault.lock()
        }
    }
}
