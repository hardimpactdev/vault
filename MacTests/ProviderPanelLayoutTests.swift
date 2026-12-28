import AppKit
import SwiftUI
import XCTest
@testable import Vault
@testable import VaultCore

final class ProviderPanelLayoutTests: XCTestCase {
    @MainActor func testProviderReportsContentSizeFromAShortHostAndAfterUnlock() async throws {
        let vault = isolatedVaultSession()
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: Data(), syncedAt: .now)
        let request = PasskeyRegistrationRequest(rpID: "plumtree.test", userName: "demo@example.com",
            userHandle: Data([1, 2, 3]), clientDataHash: Data(repeating: 7, count: 32), algorithms: [-7], excludedIDs: [])
        let content = MacProviderView(vault: vault, services: ["https://plumtree.test"], assertion: nil,
            registration: request, code: false, configuring: false, requestedID: nil,
            done: {}, fill: { _ in }, usePasskey: { _ in }, create: { _ in }, cancel: {})
        let parent = ProviderSizeReceiver()
        let child = ContentSizedHostingController(content: content)
        parent.addChild(child)
        child.view.translatesAutoresizingMaskIntoConstraints = false
        parent.view.addSubview(child.view)
        NSLayoutConstraint.activate([
            child.view.leadingAnchor.constraint(equalTo: parent.view.leadingAnchor),
            child.view.trailingAnchor.constraint(equalTo: parent.view.trailingAnchor),
            child.view.topAnchor.constraint(equalTo: parent.view.topAnchor),
            child.view.bottomAnchor.constraint(equalTo: parent.view.bottomAnchor)
        ])
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 420, height: 100),
                              styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentViewController = parent
        window.orderFront(nil)
        defer { window.orderOut(nil); window.contentViewController = nil }
        await waitFor { parent.preferredContentSize.height > 200 }
        let lockedHeight = parent.preferredContentSize.height
        vault.isUnlocked = true
        await waitFor { parent.preferredContentSize.height > lockedHeight + 60 }
        let unlockedHeight = parent.preferredContentSize.height
        vault.error = String(repeating: "Public fixture error. ", count: 20)
        await waitFor { parent.preferredContentSize.height > unlockedHeight + 40 }
        vault.error = nil
        await waitFor { abs(parent.preferredContentSize.height - unlockedHeight) < 1 }
        XCTAssertEqual(parent.preferredContentSize.width, 420)
        XCTAssertEqual(window.contentView!.bounds.height, unlockedHeight, accuracy: 1)
    }

    @MainActor private func waitFor(_ predicate: @escaping @MainActor () -> Bool) async {
        let expectation = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in
            MainActor.assumeIsolated { predicate() }
        }, object: nil)
        await fulfillment(of: [expectation], timeout: 4)
    }
}

@MainActor private final class ProviderSizeReceiver: NSViewController {
    override func loadView() { view = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 100)) }
    override func preferredContentSizeDidChange(for child: NSViewController) {
        super.preferredContentSizeDidChange(for: child)
        preferredContentSize = child.preferredContentSize
        view.window?.setContentSize(preferredContentSize)
    }
}
