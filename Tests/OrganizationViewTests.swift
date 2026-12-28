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

@MainActor final class OrganizationViewTests: OrganizationFixture {
    func testReadOnlySharedAttachmentCopy() async throws {
        let sdk = try await client()
        var root = try await fixture(client: sdk, login: true)
        var rows = try XCTUnwrap(root["ciphers"] as? [[String: Any]])
        let source = try XCTUnwrap(try cache(root).response().ciphers.first)
        let text = "-----BEGIN PRIVATE KEY-----\nZml4dHVyZQ==\n-----END PRIVATE KEY-----\n"
        let file = try AttachmentUpload.encrypt(bytes: Data(text.utf8), name: "AuthKey_Example.p8",
                                                cipher: source.sdkValue(), client: sdk)
        rows[0]["attachments"] = [["id": "fixture", "fileName": try XCTUnwrap(file.attachment.fileName),
                                   "key": try XCTUnwrap(file.attachment.key), "size": String(file.contents.count)]]
        root["ciphers"] = rows
        let server = try SharedEditHarness(root: root, cache: cache)
        defer { server.close() }
        let vault = try XCTUnwrap(server.vault)
        await vault.unlock(password: TEST_PASSWORD)
        let item = try XCTUnwrap(vault.items.first { $0.id == itemID })
        XCTAssertFalse(item.canManageAttachments)
        XCTAssertEqual(item.attachments.first?.name, "AuthKey_Example.p8")

        let original = try XCTUnwrap(SharedEditingProtocol.handler)
        var lockDuringDownload = false
        SharedEditingProtocol.handler = { [itemID] request in
            switch request.url?.path {
            case "/api/ciphers/\(itemID)/attachment/fixture":
                return (200, Data(#"{"id":"fixture","url":"/download"}"#.utf8))
            case "/download":
                XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
                if lockDuringDownload { vault.lock() }
                return (200, file.contents)
            default: return try original(request)
            }
        }
        var copied: [String] = []
        try await AttachmentText.copy("fixture", from: item, vault: vault) { value in
            vault.copyCredential(value, from: item, lifetime: 60) { value, lifetime in
                XCTAssertEqual(lifetime, 60)
                copied.append(value)
            }
        }
        XCTAssertEqual(copied, [text])
        lockDuringDownload = true
        do {
            try await AttachmentText.copy("fixture", from: item, vault: vault) { _ in XCTFail("Copied after lock") }
            XCTFail("Lock must cancel the copy")
        } catch is CancellationError {}
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertEqual(server.writes, 0)

        var collections = try XCTUnwrap(root["collections"] as? [[String: Any]])
        collections[0]["hidePasswords"] = true
        root["collections"] = collections
        let restricted = try await read(root, client: sdk)
        XCTAssertTrue(try XCTUnwrap(restricted.items.first { $0.id == itemID }).attachments.isEmpty)
    }

    func testDatabaseLayoutWithPublicFixture() async throws {
        let client = try await client()
        let result = try await read(try await fixture(client: client), client: client)
        let session = isolatedVaultSession()
        session.cache = nil; session.items = result.items
        session.organizations = result.organizations; session.collections = result.collections
        session.isUnlocked = true
        captureLayout(session)
    }

    private func captureLayout(_ session: VaultSession) {
        #if os(macOS)
        let controller = NSHostingController(rootView: MacContentView(vault: session, selection: itemID)
            .environment(\.scenePhase, .active).unredacted())
        let host = controller.view
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1060, height: 740), styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        window.contentViewController = controller
        window.setContentSize(NSSize(width: 1060, height: 740)); window.makeKeyAndOrderFront(nil)
        host.layoutSubtreeIfNeeded(); RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        if let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) {
            host.cacheDisplay(in: host.bounds, to: bitmap)
            if let data = bitmap.representation(using: .png, properties: [:]) {
                let attachment = XCTAttachment(data: data, uniformTypeIdentifier: "public.png")
                attachment.name = "Database detail - public fixture"; attachment.lifetime = .keepAlways; add(attachment)
            }
        }
        window.orderOut(nil)
        #else
        let host = UIHostingController(rootView: ContentView(vault: session, selection: itemID)
            .environment(\.scenePhase, .active).environment(\.horizontalSizeClass, .regular).unredacted())
        let window = UIWindow(frame: CGRect(x: 0, y: 0, width: 1194, height: 834))
        window.rootViewController = host; window.makeKeyAndVisible()
        host.view.frame = window.bounds; host.view.layoutIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in
            host.view.drawHierarchy(in: host.view.bounds, afterScreenUpdates: true)
        }
        let attachment = XCTAttachment(image: image)
        attachment.name = "Database detail - public fixture"; attachment.lifetime = .keepAlways; add(attachment)
        window.isHidden = true
        #endif
    }

    func testSharedEditingPublicLayouts() async throws {
        let server = try await editableServer()
        let vault = server.vault!
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            func capture<V: View>(_ view: V, _ title: String) async throws {
                try await captureMoreTypes(view.environment(\.colorScheme, scheme), name: "Shared \(title) \(name)")
            }
            let item = try XCTUnwrap(vault.items.first { $0.id == itemID })
            try await capture(ItemDetailView(vault: vault, item: item, inColumn: true), "login detail")
            try await capture(LoginEditor(vault: vault, item: item), "login editor")
            try await capture(LoginEditor(vault: vault, collectionID: collectionID), "new login")
            try await capture(LoginEditor(vault: vault, collectionID: "revoked-collection"), "collection access changed")
            try await capture(EntryPropertiesEditor(vault: vault, item: item), "properties")
            try await capture(TagChangePreviewView(vault: vault, preview: vault.previewTags(.assign("Orbit", [itemID]))), "tag preview")
            try await capture(TagManagementView(vault: vault), "tag management")
            let previous = vault.editRevision(itemID: itemID)
            var rows = server.ciphers; rows[0]["revisionDate"] = name == "light" ? "2026-10-13T03:00:00Z" : "2026-10-13T04:00:00Z"; server.ciphers = rows
            await vault.sync()
            try await capture(VaultSheet(title: "Shared entry changed", primary: SheetAction(title: "Done") {}) {
                OrganizationEditorSection(vault: vault, itemID: self.itemID, collectionID: .constant(""))
                VaultEditConflict(vault: vault, itemID: self.itemID, revision: previous) { _ in }
            }, "conflict")
            server.online = false; await vault.sync()
            try await capture(LoginEditor(vault: vault, item: item), "offline editor")
            try await capture(EntryPropertiesEditor(vault: vault, item: item), "offline properties")
            try await capture(TagChangePreviewView(vault: vault, preview: vault.previewTags(.assign("Orbit", [itemID]))), "offline tags")
            server.online = true; await vault.sync()
            var collections = server.root["collections"] as! [[String: Any]]
            collections[0]["readOnly"] = true; server.root["collections"] = collections; await vault.sync()
            try await capture(ItemDetailView(vault: vault, item: item, inColumn: true), "read only")
            XCTAssertFalse(vault.items.first { $0.id == itemID }?.canDuplicate ?? true)
            collections[0]["hidePasswords"] = true; server.root["collections"] = collections; await vault.sync()
            try await capture(ItemDetailView(vault: vault, item: item, inColumn: true), "hidden contents")
            collections[0]["hidePasswords"] = false; collections[0]["readOnly"] = false; server.root["collections"] = collections; await vault.sync()
        }
        server.close()
        let notes = try await editableServer(login: false); defer { notes.close() }
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            let item = try XCTUnwrap(notes.vault.items.first { $0.id == itemID })
            try await captureMoreTypes(RecordEditor(vault: notes.vault, kind: .secureNote, item: item).environment(\.colorScheme, scheme), name: "Shared note editor \(name)")
            try await captureMoreTypes(RecordEditor(vault: notes.vault, kind: .secureNote, collectionID: collectionID).environment(\.colorScheme, scheme), name: "Shared new note \(name)")
            notes.online = false; await notes.vault.sync()
            try await captureMoreTypes(RecordEditor(vault: notes.vault, kind: .secureNote, item: item).environment(\.colorScheme, scheme), name: "Shared offline note \(name)")
            notes.online = true; await notes.vault.sync()
        }
    }

    private func captureMoreTypes<V: View>(_ content: V, name: String) async throws {
        let view = content.environment(\.scenePhase, .active).unredacted()
        #if os(macOS)
        let host = NSHostingController(rootView: view)
        // Installing the controller can reset the window to an empty content size.
        // Propose the detail viewport and let fixed-size sheets report their own size.
        host.sizingOptions = []
        let size = host.sizeThatFits(in: NSSize(width: 560, height: 640))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.titled], backing: .buffered, defer: false)
        window.contentViewController = host
        window.setContentSize(size)
        window.appearance = NSAppearance(named: name.hasSuffix("dark") ? .darkAqua : .aqua)
        window.makeKeyAndOrderFront(nil)
        defer { window.orderOut(nil) }
        window.layoutIfNeeded()
        host.view.layoutSubtreeIfNeeded()
        let bounds = host.view.bounds
        let bitmap = try XCTUnwrap(host.view.bitmapImageRepForCachingDisplay(in: bounds), "\(name) at \(bounds)")
        host.view.cacheDisplay(in: bounds, to: bitmap)
        let attachment = XCTAttachment(data: try XCTUnwrap(bitmap.representation(using: .png, properties: [:])), uniformTypeIdentifier: "public.png")
        #else
        let host = UIHostingController(rootView: view)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene); window.rootViewController = host
        window.overrideUserInterfaceStyle = name.hasSuffix("dark") ? .dark : .light; window.makeKeyAndVisible()
        host.view.frame = window.bounds; try await Task.sleep(for: .milliseconds(200)); host.view.layoutIfNeeded()
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in window.drawHierarchy(in: window.bounds, afterScreenUpdates: true) }
        let attachment = XCTAttachment(image: image); window.isHidden = true
        #endif
        attachment.name = name; attachment.lifetime = .keepAlways; add(attachment)
    }
}
