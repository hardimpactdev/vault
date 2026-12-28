import XCTest
import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif
@testable import Vault
@testable import VaultCore

/// Frozen build-84 envelope layout (68c9af7). No production account, container,
/// Keychain service, or remote endpoint is read. These exercise real disk loading
/// and the production VaultSession initializer, not the SDK unlock path.

@MainActor final class CacheCompatibilityViewTests: CacheCompatibilityFixture {
    func testCacheStartupNoticeLayouts() async throws {
        for (name, problem) in [("app group", VaultCacheLoadError.appGroupUnavailable as VaultCacheLoadError?),
                                ("denied", .fileDenied), ("unreadable", .unreadable), ("decode", .decodeFailed), ("missing", nil)] {
            let vault = startupFixture { if let problem { throw problem }; return nil }
            for dark in [false, true] {
                let scheme: ColorScheme = dark ? .dark : .light
                #if os(macOS)
                let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false)
                let content = MacLockScreen(vault: vault, coordinator: coordinator).environment(\.colorScheme, scheme)
                    .environment(\.scenePhase, .active)
                let host = NSHostingController(rootView: content)
                let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 600), styleMask: [.titled], backing: .buffered, defer: false)
                window.contentViewController = host; window.setContentSize(NSSize(width: 900, height: 600))
                window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua); window.makeKeyAndOrderFront(nil)
                try await Task.sleep(for: .milliseconds(200)); host.view.layoutSubtreeIfNeeded()
                let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: host.view.bounds))
                host.view.cacheDisplay(in: host.view.bounds, to: bitmap)
                let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
                window.orderOut(nil)
                #else
                let content = ContentView(vault: vault).environment(\.colorScheme, scheme).environment(\.scenePhase, .active)
                let host = UIHostingController(rootView: content)
                let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
                let window = UIWindow(windowScene: scene); window.rootViewController = host
                window.overrideUserInterfaceStyle = dark ? .dark : .light; window.makeKeyAndVisible()
                host.view.frame = window.bounds; try await Task.sleep(for: .milliseconds(200)); host.view.layoutIfNeeded()
                let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
                let attachment = XCTAttachment(image: image); window.isHidden = true
                #endif
                attachment.name = "Cache \(name) \(dark ? "dark" : "light")"; attachment.lifetime = .keepAlways; add(attachment)
            }
        }
    }
}
