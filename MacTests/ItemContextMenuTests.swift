import XCTest
import SwiftUI
import AppKit
import DesignKit
@testable import Vault
@testable import VaultCore

@MainActor final class ItemContextMenuTests: XCTestCase {
    func testDatabaseHandoffSeparatesURLAndExpiringClipboard() {
        for tunnel in [nil, "jump.example.com"] {
            let entry = DatabaseConnection(driver: "mysql", host: "db.example.com", port: 3306, database: "app",
                                           username: "user", password: "fixture:secret", tls: "required", sshHost: tunnel)
            var copied: [String] = [], opened: [URL] = []
            entry.handOff(name: "Public", copy: { copied.append($0); XCTAssertEqual($1, 60) }, open: { opened.append($0) })
            XCTAssertEqual(copied, ["fixture:secret"])
            XCTAssertEqual(opened.count, 1)
            XCTAssertNil(opened.first?.password)
            XCTAssertFalse(opened[0].absoluteString.contains("secret"))
        }
    }

    func testContextMenuTargetsClickedRow() async throws {
        let previousDemo = getenv("VAULT_UI_DEMO").map { String(cString: $0) }
        setenv("VAULT_UI_DEMO", "1", 1)
        defer {
            if let previousDemo { setenv("VAULT_UI_DEMO", previousDemo, 1) }
            else { unsetenv("VAULT_UI_DEMO") }
        }
        for health in [false, true] {
            try await checkTarget(health: health)
        }
    }

    private func checkTarget(health: Bool) async throws {
        let vault = VaultDemo.session(unlocked: true)
        vault.items = ["A selected", "B clicked"].map { name in
            VaultItem(id: name, name: name, username: "public@example.com", password: "password",
                notes: nil, uris: [], requiresMasterPassword: false, isLogin: true)
        }
        await vault.refreshPasswordHealth()
        let nav = VaultNavigation()
        if health { nav.open(.health) }
        nav.selectedID = "A selected"
        let host = NSHostingView(rootView: VaultWindow(vault: vault, nav: nav, lock: {}) { EmptyView() }
            .ignoresSafeArea().kitAppearance().environment(\.scenePhase, .active).unredacted())
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 600),
            styleMask: [.titled, .closable, .fullSizeContentView], backing: .buffered, defer: false)
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isReleasedWhenClosed = false
        window.contentView = host
        window.center()
        window.makeKeyAndOrderFront(nil)
        defer {
            if let sheet = window.sheets.first { window.endSheet(sheet, returnCode: .cancel); sheet.close() }
            window.close(); vault.lock()
        }
        try await Task.sleep(for: .milliseconds(500))

        let location = NSPoint(x: 320, y: health ? 302 : 458)
        let event = try XCTUnwrap(NSEvent.mouseEvent(with: .rightMouseDown,
            location: location, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
            windowNumber: window.windowNumber, context: nil, eventNumber: 0, clickCount: 1, pressure: 1))
        let captured = CapturedMenu()
        NotificationCenter.default.addObserver(captured, selector: #selector(CapturedMenu.began(_:)),
            name: NSMenu.didBeginTrackingNotification, object: nil)
        defer { NotificationCenter.default.removeObserver(captured) }
        window.sendEvent(event)
        try await Task.sleep(for: .milliseconds(300))
        let menu = try XCTUnwrap(captured.menu)
        XCTAssertEqual(menu.items.map(\.title), ["Tags, fields and folder…", "Duplicate…", "", "Move to Trash…"])
        menu.performActionForItem(at: 3)
        try await Task.sleep(for: .milliseconds(400))
        XCTAssertEqual(nav.selectedID, "A selected")
        let sheet = try XCTUnwrap(window.sheets.first)
        let text = accessibilityElements(sheet).flatMap {
            [$0.accessibilityLabel(), $0.accessibilityValue() as? String].compactMap { $0 }
        }.joined(separator: " ")
        XCTAssertTrue(text.contains("Move “B clicked” to Trash?"), text)
        XCTAssertFalse(text.contains("Move “A selected” to Trash?"), text)
    }

    @MainActor private final class CapturedMenu: NSObject {
        var menu: NSMenu?
        @objc func began(_ notification: Notification) {
            guard let menu = notification.object as? NSMenu else { return }
            self.menu = menu
            let timer = Timer(timeInterval: 0.01, repeats: false) { [self] _ in
                MainActor.assumeIsolated { self.menu?.cancelTrackingWithoutAnimation() }
            }
            RunLoop.main.add(timer, forMode: .eventTracking)
        }
    }

    private func accessibilityElements(_ object: Any) -> [any NSAccessibilityProtocol] {
        guard let element = object as? any NSAccessibilityProtocol else { return [] }
        return [element] + (element.accessibilityChildren() ?? []).flatMap(accessibilityElements)
    }
}
