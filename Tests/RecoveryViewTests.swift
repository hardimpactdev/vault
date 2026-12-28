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

final class RecoveryViewTests: RecoveryFixture {
    @MainActor func testRecoveryLayoutsWithPublicFixtures() async throws {
        let client = try await Self.sdk()
        let object = try await Self.cipher(client: client)
        var deleted = object
        deleted["id"] = "00000000-0000-0000-0000-000000000098"
        deleted["deletedDate"] = "2026-10-12T01:00:00Z"
        let original = try Self.cache(object)
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: original.sync) as? [String: Any])
        root["ciphers"] = [object, deleted]
        let vault = isolatedVaultSession()
        vault.cache = EncryptedVault(version: 1, server: original.server, email: original.email,
            kdf: original.kdf, encryptedKey: original.encryptedKey, encryptedPrivateKey: original.encryptedPrivateKey,
            sync: try JSONSerialization.data(withJSONObject: root), syncedAt: .now)
        await vault.unlock(password: TEST_PASSWORD); defer { vault.lock() }
        XCTAssertEqual(vault.items.count, 1); XCTAssertEqual(vault.trash.count, 1)
        var views: [(String, AnyView)] = [
            ("Trash public fixture", AnyView(NavigationStack { TrashPage(vault: vault, nav: VaultNavigation()) })),
            ("History public fixture", AnyView(NavigationStack {
                Form { PasswordHistoryGroup(vault: vault, itemID: Self.itemID, copy: { _ in }, expanded: true) }
                    .formStyle(.grouped)
                    .navigationTitle("Public recovery fixture")
            }))
        ]
        let item = try XCTUnwrap(vault.items.first)
        #if os(macOS)
        views.append(("Entry actions public fixture", AnyView(NavigationStack { ItemDetailView(vault: vault, item: item) })))
        #else
        views.append(("Entry actions public fixture", AnyView(NavigationStack { ItemDetailView(vault: vault, item: item) })))
        if UIDevice.current.userInterfaceIdiom != .pad {
            views.append(("iPhone overview", AnyView(ContentView(vault: vault).environment(\.scenePhase, .active))))
        }
        if UIDevice.current.userInterfaceIdiom == .pad {
            for scheme in [ColorScheme.light, .dark] {
                views.append(("iPad overview \(scheme)", AnyView(ContentView(vault: vault)
                    .environment(\.scenePhase, .active).environment(\.colorScheme, scheme))))
            }
            views.append(("iPad entry detail", AnyView(ContentView(vault: vault, selection: item.id)
                .environment(\.scenePhase, .active))))
            views.append(("iPad compact window", AnyView(ContentView(vault: vault)
                .environment(\.scenePhase, .active).environment(\.horizontalSizeClass, .compact)
                .frame(width: 540, height: 720))))
        }

        #endif
        for (name, view) in views {
            #if os(macOS)
            let host = NSHostingController(rootView: view.unredacted())
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 800, height: 600), styleMask: [.titled], backing: .buffered, defer: false)
            window.contentViewController = host; window.setContentSize(NSSize(width: 800, height: 600)); window.makeKeyAndOrderFront(nil)
            try await Task.sleep(for: .milliseconds(200))
            host.view.layoutSubtreeIfNeeded()
            let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
            host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
            let image = try XCTUnwrap(bitmap.representation(using: .png, properties: [:]))
            let attachment = XCTAttachment(data: image, uniformTypeIdentifier: "public.png")
            window.orderOut(nil)
            #else
            let host = UIHostingController(rootView: view.unredacted())
            let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
            let window = UIWindow(windowScene: scene); window.rootViewController = host; window.makeKeyAndVisible()
            host.view.frame = window.bounds
            try await Task.sleep(for: .milliseconds(200))
            host.view.layoutIfNeeded()
            let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
            let attachment = XCTAttachment(image: image)
            window.isHidden = true
            #endif
            attachment.name = name; attachment.lifetime = .keepAlways; add(attachment)
        }
    }
}
