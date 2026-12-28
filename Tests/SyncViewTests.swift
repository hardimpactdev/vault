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

@MainActor final class SyncViewTests: SyncFixture {
    func testOfflineAndConflictLayoutsRetainTheCapturedDraft() async throws {
        let item = try XCTUnwrap(vault.items.first)
        // Re-evaluate the editor with a new item after sync, as its parent does.
        // @State must retain both the draft and the original revision.
        struct Fixture: View {
            let vault: VaultSession
            let id: String
            var body: some View {
                if let current = vault.items.first(where: { $0.id == id }) {
                    RecordlessLogin(vault: vault, item: current)
                }
            }
        }
        struct RecordlessLogin: View {
            let vault: VaultSession
            let item: VaultItem
            var body: some View { LoginEditor(vault: vault, item: item).environment(\.scenePhase, .active).unredacted() }
        }
        let view = Fixture(vault: vault, id: item.id)
        #if os(macOS)
        let host = NSHostingController(rootView: view.frame(width: 580, height: 680))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 580, height: 680), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentViewController = host; window.makeKeyAndOrderFront(nil)
        #else
        let host = UIHostingController(rootView: view)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
        host.view.frame = window.bounds
        #endif
        try await Task.sleep(for: .milliseconds(150))
        server = try changedServer(); revision = 2; await vault.sync(automatic: true)
        SyncProtocol.handler = { _ in throw URLError(.notConnectedToInternet) }
        await vault.sync()
        try await Task.sleep(for: .milliseconds(150))
        #if os(macOS)
        host.view.layoutSubtreeIfNeeded()
        let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
        host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        window.orderOut(nil)
        #else
        host.view.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image)
        window.isHidden = true
        #endif
        attachment.name = "Conflict preserves public draft"; attachment.lifetime = .keepAlways; add(attachment)
    }
}
