import XCTest
import SwiftUI
import UIKit
@testable import Vault
@testable import VaultCore

/// A lock keeps the place on iPhone and iPad: unlocking returns to the same entry.
/// The iPhone locks at every app switch, so this is what a paste into another app needs.
@MainActor final class KeepPlaceTests: XCTestCase {
    private let entries = ["A first", "B open"].map { name in
        VaultItem(id: name, name: name, username: "public@example.com", password: "public-fixture-password",
            notes: nil, uris: [], requiresMasterPassword: false, isLogin: true)
    }

    private func account(_ email: String) -> EncryptedVault {
        EncryptedVault(version: 1, server: "https://public.invalid", email: email,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: "", encryptedPrivateKey: "", sync: Data(), syncedAt: .now)
    }

    private var isPad: Bool { UIDevice.current.userInterfaceIdiom == .pad }

    /// The app's content on an unlocked public fixture, with "B open" open.
    private func app() throws -> (VaultSession, VaultNavigation, UIHostingController<AnyView>) {
        let vault = isolatedVaultSession()
        vault.cache = account("first@example.com")
        vault.items = entries
        vault.isUnlocked = true
        let nav = TabletVaultView.navigation(selection: "B open")
        let host = UIHostingController(rootView: AnyView(ContentView(vault: vault, selection: "B open", tabletNav: nav)
            .environment(\.scenePhase, .active).unredacted()))
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.first as? UIWindowScene)
        let window = UIWindow(windowScene: scene)
        window.rootViewController = host
        window.makeKeyAndVisible()
        addTeardownBlock { @MainActor in window.isHidden = true; vault.lock() }
        return (vault, nav, host)
    }

    private func settle() async throws { try await Task.sleep(for: .milliseconds(600)) }

    /// How many screens the iPhone's stack shows: 1 is the list or the unlock screen, 2 is an open entry.
    private func depth(_ controller: UIViewController) -> Int? {
        if let stack = controller as? UINavigationController { return stack.viewControllers.count }
        return controller.children.lazy.compactMap(depth).first
    }

    func testUnlockReturnsToTheOpenEntry() async throws {
        let (vault, nav, host) = try app()
        try await settle()
        if !isPad { XCTAssertEqual(depth(host), 2) }

        vault.lock()
        try await settle()
        XCTAssertFalse(vault.isUnlocked)
        if isPad { XCTAssertEqual(nav.selectedID, "B open") }
        else { XCTAssertEqual(depth(host), 1, "the unlock screen must not sit under the entry") }

        vault.items = entries
        vault.isUnlocked = true
        try await settle()
        if isPad { XCTAssertEqual(nav.selectedID, "B open") } else { XCTAssertEqual(depth(host), 2) }

        // A second round: the place survives every lock, not only the first.
        vault.lock()
        try await settle()
        vault.items = entries
        vault.isUnlocked = true
        try await settle()
        if isPad { XCTAssertEqual(nav.selectedID, "B open") } else { XCTAssertEqual(depth(host), 2) }
    }

    func testUnlockDropsAnEntryThatIsGone() async throws {
        let (vault, nav, host) = try app()
        try await settle()

        vault.lock()
        try await settle()
        vault.items = [entries[0]]
        vault.isUnlocked = true
        try await settle()
        if isPad { XCTAssertNil(nav.selectedID) } else { XCTAssertEqual(depth(host), 1) }
    }

    func testAnotherAccountStartsAgain() async throws {
        let (vault, nav, host) = try app()
        try await settle()

        vault.lock()
        vault.cache = account("second@example.com")
        try await settle()
        vault.items = entries
        vault.isUnlocked = true
        try await settle()
        if isPad { XCTAssertNil(nav.selectedID) } else { XCTAssertEqual(depth(host), 1) }
    }
}
