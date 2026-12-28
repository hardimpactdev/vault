import XCTest
import AppKit
import SwiftUI
@testable import Vault
@testable import VaultCore

final class ChromePanelLayoutTests: XCTestCase {
    @MainActor func testEmptyPasskeyPanelFitsAndResizesWithErrors() async throws {
        let vault = isolatedVaultSession()
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY, sync: Data(), syncedAt: .now)
        vault.isUnlocked = true
        let input = Pipe(), output = Pipe()
        let controller = ChromeFillController(connection: .chromeFixture,
            input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: vault) {}
        let challenge = BrowserPasskeyRequest.encode(Data(repeating: 7, count: 32))
        let json = #"{"publicKey":{"challenge":"\#(challenge)","rpId":"example.com"}}"#
        controller.request = ChromeFillRequest(version: 1, id: "fixture", url: "https://example.com/login", mode: "passkey-get", recentItemID: nil, choose: false, passkeyOptions: json)
        controller.browserRequest = try BrowserPasskeyRequest(url: "https://example.com/login", json: json, creating: false)
        controller.passkeyLookup = .loading
        controller.showWindow()
        defer { controller.finish(); try? input.fileHandleForWriting.close(); try? output.fileHandleForReading.close() }
        let window = try XCTUnwrap(NSApp.windows.first { $0.contentView?.subviews.first is NSHostingView<ChromeFillView> })
        let initialFits = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in
            MainActor.assumeIsolated { (window.contentView?.bounds.height ?? 0) > 220 }
        }, object: nil)
        await fulfillment(of: [initialFits], timeout: 3)
        let loadingHeight = try XCTUnwrap(window.contentView).bounds.height
        controller.completePasskeyLookup([], in: vault, revision: vault.authorizationGeneration)
        let emptyFits = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in
            MainActor.assumeIsolated {
                let height = window.contentView?.bounds.height ?? 0
                return height > 180 && height < loadingHeight - 10
            }
        }, object: nil)
        await fulfillment(of: [emptyFits], timeout: 3)
        let expectedHeight = NSHostingView(rootView: ChromeFillView(controller: controller)).fittingSize.height
        XCTAssertEqual(window.contentView!.bounds.height, expectedHeight, accuracy: 1)
        window.appearance = NSAppearance(named: .darkAqua)
        window.contentView?.layoutSubtreeIfNeeded()
        let initialHeight = try XCTUnwrap(window.contentView).bounds.height
        XCTAssertEqual(window.contentView?.bounds.width, 420)
        controller.message = String(repeating: "This public fixture explains why the passkey request failed. ", count: 5)
        let grew = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in
            MainActor.assumeIsolated { (window.contentView?.bounds.height ?? 0) > initialHeight + 60 }
        }, object: nil)
        await fulfillment(of: [grew], timeout: 3)
        controller.message = nil
        let shrank = XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in
            MainActor.assumeIsolated { abs((window.contentView?.bounds.height ?? 0) - initialHeight) < 2 }
        }, object: nil)
        await fulfillment(of: [shrank], timeout: 3)
        XCTAssertEqual(window.contentView!.bounds.height, expectedHeight, accuracy: 1)
    }
}
