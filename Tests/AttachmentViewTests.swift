import XCTest
import Foundation
import SwiftUI
#if os(macOS)
import AppKit
#else
import UIKit
#endif
import BitwardenSdk
@testable import Vault
@testable import VaultCore

final class AttachmentViewTests: XCTestCase {
    func testCopyPreservesKeyAndUnicodeTextExactly() throws {
        let key = "-----BEGIN PRIVATE KEY-----\nZml4dHVyZQ==\n-----END PRIVATE KEY-----\n"
        for text in [key, "GREETING=héllo 🌍\r\n"] {
            XCTAssertEqual(try AttachmentText.decode(Data(text.utf8)), text)
        }
    }

    func testCopyRejectsBinaryNULAndMalformedUTF8() {
        for data in [Data([0x89, 0x50, 0x4e, 0x47]), Data("a\0b".utf8), Data([0xc3, 0x28])] {
            XCTAssertThrowsError(try AttachmentText.decode(data)) { error in
                XCTAssertEqual(error.localizedDescription, "Only UTF-8 text files up to 1 MB can be copied.")
            }
        }
    }

    func testCopyLimitCountsBytesAndIncludesOneMiB() throws {
        let text = String(repeating: "é", count: 512 * 1_024)
        XCTAssertEqual(try AttachmentText.decode(Data(text.utf8)), text)
        XCTAssertThrowsError(try AttachmentText.decode(Data((text + "a").utf8)))
    }

    @MainActor func testAttachmentControlsWithPublicFixture() throws {
        for scheme in [ColorScheme.light, .dark] {
            try captureAttachmentControls(scheme)
        }
    }

    @MainActor private func captureAttachmentControls(_ scheme: ColorScheme) throws {
        let vault = isolatedVaultSession()
        vault.cache = nil
        var item = VaultItem(id: "public-ui-fixture", name: "Attachment layout", username: nil,
            password: nil, notes: nil, uris: [], requiresMasterPassword: false, isLogin: true)
        item.attachments = [VaultAttachment(id: "public-file", name: "Installation instructions.pdf", size: "128 KB"),
                            VaultAttachment(id: "public-key", name: "AuthKey_Example.p8", size: "257 B")]
        vault.items = [item]; vault.isUnlocked = true
        let content = ItemDetailView(vault: vault, item: item).environment(\.scenePhase, .active).environment(\.colorScheme, scheme)
        #if os(macOS)
        let host = NSHostingView(rootView: content)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 680, height: 360),
            styleMask: [.titled], backing: .buffered, defer: false)
        window.contentView = host
        window.appearance = NSAppearance(named: scheme == .dark ? .darkAqua : .aqua)
        host.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        let rep = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: rep)
        let data = try XCTUnwrap(rep.representation(using: .png, properties: [:]))
        let attachment = XCTAttachment(data: data, uniformTypeIdentifier: "public.png")
        window.orderOut(nil)
        #else
        let host = UIHostingController(rootView: content.environment(\.scenePhase, .active))
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene)
        window.overrideUserInterfaceStyle = scheme == .dark ? .dark : .light
        window.rootViewController = host; window.makeKeyAndVisible()
        host.view.layoutIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in
            window.drawHierarchy(in: window.bounds, afterScreenUpdates: true)
        }
        let attachment = XCTAttachment(image: image)
        window.isHidden = true
        #endif
        attachment.name = "Attachment controls - \(scheme)"; attachment.lifetime = .keepAlways
        add(attachment)
    }
}
