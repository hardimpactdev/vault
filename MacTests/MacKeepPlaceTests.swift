import XCTest
import SwiftUI
import AppKit
@testable import Vault
@testable import VaultCore

/// A lock keeps the place in the Mac window: unlocking returns to the same page and entry.
@MainActor final class MacKeepPlaceTests: XCTestCase {
    private let entries = ["A first", "B open"].map { name in
        VaultItem(id: name, name: name, username: "public@example.com", password: "public-fixture-password",
            notes: nil, uris: [], requiresMasterPassword: false, isLogin: true)
    }

    private func account(_ email: String) -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://public.invalid", email: email,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: "", encryptedPrivateKey: "", sync: Data(), syncedAt: .now)
    }

    /// The production window on an unlocked public fixture, with "B open" open in Passwords.
    private func desktop() -> (VaultSession, MacVaultCoordinator, VaultNavigation, NSWindow) {
        let vault = isolatedVaultSession()
        vault.cache = account("first@example.com")
        vault.items = entries
        vault.isUnlocked = true
        let coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false, desktopActivationEnabled: false)
        let nav = VaultNavigation()
        nav.show(.passwords)
        nav.search = "open"
        nav.selectedID = "B open"
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 900, height: 600),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: MacContentView(coordinator: coordinator, nav: nav)
            .environment(\.scenePhase, .active).unredacted())
        window.orderFront(nil)
        addTeardownBlock { @MainActor in window.contentView = nil; window.orderOut(nil); vault.lock() }
        return (vault, coordinator, nav, window)
    }

    private func settle() async throws { try await Task.sleep(for: .milliseconds(300)) }

    func testUnlockReturnsToTheOpenEntry() async throws {
        let (vault, coordinator, nav, _) = desktop()
        try await settle()
        nav.tags = VaultTagFilter(selected: ["orbit"], match: .any)

        coordinator.lock()
        try await settle()
        XCTAssertFalse(vault.isUnlocked)
        XCTAssertEqual(nav.selectedID, "B open")
        XCTAssertEqual(nav.section, .passwords)
        XCTAssertEqual(nav.search, "open")
        XCTAssertTrue(nav.tags.selected.isEmpty, "tag names are vault content and go with the lock")

        vault.items = entries
        vault.isUnlocked = true
        try await settle()
        XCTAssertEqual(nav.selectedID, "B open")
        XCTAssertEqual(nav.section, .passwords)
        XCTAssertEqual(nav.search, "open")
    }

    func testUnlockKeepsAnOpenPage() async throws {
        let (vault, coordinator, nav, _) = desktop()
        nav.open(.settings)
        try await settle()

        coordinator.lock()
        try await settle()
        vault.items = entries
        vault.isUnlocked = true
        try await settle()
        XCTAssertEqual(nav.page, .settings)
    }

    func testUnlockDropsAnEntryAndAFilterThatAreGone() async throws {
        let (vault, coordinator, nav, _) = desktop()
        nav.scope = .folder("folder-gone")
        try await settle()

        coordinator.lock()
        try await settle()
        XCTAssertEqual(nav.selectedID, "B open")
        XCTAssertEqual(nav.scope, .folder("folder-gone"))

        vault.items = [entries[0]]
        vault.isUnlocked = true
        try await settle()
        XCTAssertNil(nav.selectedID)
        XCTAssertEqual(nav.scope, .all)
        XCTAssertEqual(nav.section, .passwords)
    }

    func testAnotherAccountStartsAgain() async throws {
        let (vault, coordinator, nav, _) = desktop()
        try await settle()

        coordinator.lock()
        vault.cache = account("second@example.com")
        try await settle()
        XCTAssertNil(nav.selectedID)
        XCTAssertEqual(nav.section, .all)
        XCTAssertEqual(nav.search, "")
    }

    func testSignOutStartsAgain() async throws {
        let (vault, coordinator, nav, _) = desktop()
        try await settle()

        coordinator.lock()
        vault.cache = nil
        try await settle()
        XCTAssertNil(nav.selectedID)
        XCTAssertEqual(nav.section, .all)
    }
}
