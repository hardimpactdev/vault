import AppKit
import LocalAuthenticationEmbeddedUI
import XCTest
@testable import Vault
@testable import VaultCore

/// Page gestures may start a ceremony. Only Vault UI can establish presence.
@MainActor final class ChromePasskeyCeremonyTests: XCTestCase {
    private var pipes: [Pipe] = []
    private var unlocks = 0
    private var signed: [String] = []
    private var signFailures = 0

    private func state(_ revision: Int = 1) -> ChromePanelState {
        ChromePanelState(windowID: 4, tabID: 7, revision: revision, left: 100, top: 50,
                         width: 1000, height: 800, contentInset: 88, visible: true)
    }

    private func key(_ name: String) -> VaultPasskey {
        VaultDemo.passkey(VaultItem(id: "login-\(name)", name: name, username: "\(name)@example.com", password: nil,
            notes: nil, uris: [], requiresMasterPassword: false, isLogin: true), rpID: "example.com")
    }

    /// A native panel ceremony whose unlocks and SDK calls are recorded, never performed.
    /// `passive` is the extension's no-gesture offer (`choose: true`).
    private func ceremony(unlocked: Bool, passive: Bool, keys: [VaultPasskey], verification: String = "preferred",
                          presentWindow: @escaping @MainActor (NSWindow) -> Void = { _ in XCTFail("Second panel") }) -> ChromeFillController {
        let input = Pipe(), output = Pipe(), vault = isolatedVaultSession()
        pipes += [input, output]
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: Data("{\"ciphers\":[]}".utf8), syncedAt: .now)
        vault.isUnlocked = unlocked
        vault.biometricEnabled = true
        let controller = ChromeFillController(connection: .chromeFixture,
            input: input.fileHandleForReading, output: output.fileHandleForWriting,
            vault: vault, noteActivity: {}, presentWindow: presentWindow) {}
        let options = #"{"publicKey":{"userVerification":"\#(verification)","rpId":"example.com","challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}}"#
        controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com/login",
            mode: "passkey-get", recentItemID: nil, choose: passive, allowUnlock: true, passkeyOptions: options, panel: state(), focusPanel: !passive)
        controller.browserRequest = try? BrowserPasskeyRequest(url: "https://example.com/login", json: options, creating: false)
        controller.passkeyPanel.browserIsFrontmost = { _ in true }
        controller.passkeyPanel.update(state())
        controller.canAuthenticate = { _ in true }
        vault.items = keys.map { VaultItem(id: $0.info.cipherId, name: $0.title, username: nil,
            password: nil, notes: nil, uris: [], requiresMasterPassword: false, isLogin: true) }
        controller.loadPasskeys = { _ in keys }
        controller.confirmDocument = { true }
        controller.authenticateRequest = { [unowned self] vault, _, _ in
            unlocks += 1
            vault.isUnlocked = true
            return true
        }
        controller.assertPasskey = { [unowned self] _, selected, verified in
            guard await verified() else { throw VaultError.message("Not verified") }
            signed.append(selected.id)
            if signFailures > 0 { signFailures -= 1; throw VaultError.message("Public signing failure") }
            return "{}"
        }
        return controller
    }

    override func tearDown() async throws {
        for pipe in pipes { try? pipe.fileHandleForWriting.close(); try? pipe.fileHandleForReading.close() }
        pipes = []
        NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps])
    }

    private func wait(_ label: String, _ predicate: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(3))
        while !predicate(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(predicate(), label)
    }

    func testOnlyCompletedCurrentEmptyLookupShowsNone() async throws {
        for cancel in [false, true] {
            let controller = ceremony(unlocked: false, passive: true, keys: [])
            defer { controller.finish() }
            let view = ChromePasskeyView(controller: controller, panel: controller.passkeyPanel)
            controller.authenticateRequest = { vault, _, _ in
                vault.isUnlocked = true
                XCTAssertEqual(controller.passkeyLookup, .pending)
                XCTAssertEqual(view.step, .loading)
                await Task.yield()
                XCTAssertEqual(view.step, .loading)
                return true
            }
            var suspended: CheckedContinuation<[VaultPasskey], Never>?
            controller.loadPasskeys = { _ in await withCheckedContinuation { suspended = $0 } }
            controller.showWindow()
            let lookup = Task { await controller.unlock() }
            try await wait("Lookup suspended") { suspended != nil }
            XCTAssertEqual(controller.passkeyLookup, .loading)
            XCTAssertEqual(view.step, .loading)
            if cancel { controller.finish() }
            suspended?.resume(returning: [])
            await lookup.value
            if cancel {
                XCTAssertEqual(controller.passkeyLookup, .finished)
                XCTAssertNotEqual(view.step, .none)
                XCTAssertNil(controller.passkeyPanel.window)
            } else {
                XCTAssertEqual(controller.passkeyLookup, .loaded)
                XCTAssertEqual(view.step, .none)
                controller.vault?.invalidateAuthorization()
                XCTAssertNotEqual(view.step, .none)
                try await wait("Offer cancelled") { controller.finished }
            }
            controller.authenticateRequest = nil
        }
    }

    func testFailedLookupIsNotAnEmptyResultAndCanRetry() async throws {
        let candidate = key("retry")
        let controller = ceremony(unlocked: true, passive: true, keys: [candidate])
        defer { controller.finish() }
        controller.loadPasskeys = { _ in throw URLError(.cannotDecodeContentData) }
        await controller.unlock()
        XCTAssertEqual(controller.passkeyLookup, .failed)
        XCTAssertEqual(ChromePasskeyView(controller: controller, panel: controller.passkeyPanel).step, .failed)
        controller.loadPasskeys = { _ in [candidate] }
        controller.retryPasskey()
        try await wait("Lookup retried") { controller.passkeyLookup == .loaded }
        XCTAssertEqual(controller.browserPasskeys.first?.id, candidate.id)
    }

    func testSoleMatchArmsVisibleTouchIDBeforeConfirmingAndSigning() async throws {
        let candidate = key("Moneybird")
        for passive in [true, false] {
            for uv in ["required", "preferred", "discouraged"] {
                let controller = ceremony(unlocked: true, passive: passive, keys: [candidate], verification: uv)
                defer { controller.finish() }
                var scan: CheckedContinuation<Bool, Never>?
                var confirmations = 0
                controller.verifyUserRequest = { [unowned controller] _, password, request in
                    XCTAssertNil(password)
                    func control(_ view: NSView) -> LAAuthenticationView? {
                        if let control = view as? LAAuthenticationView { return control }
                        return view.subviews.lazy.compactMap { control($0) }.first
                    }
                    let window = controller.passkeyPanel.window
                    XCTAssertEqual(window?.isVisible, true)
                    XCTAssertEqual(window?.isKeyWindow, !passive)
                    let sensor = window?.contentView.flatMap { control($0) }
                    XCTAssertTrue(sensor?.context === request.context)
                    XCTAssertEqual(sensor?.frame.size, NSSize(width: 32, height: 32))
                    return await withCheckedContinuation { scan = $0 }
                }
                controller.confirmDocument = { [unowned controller] in
                    XCTAssertTrue(controller.userVerified)
                    confirmations += 1
                    return true
                }
                let before = signed.count
                await controller.unlockIfAllowed(true)
                try await wait("Sensor attached without a row click") { scan != nil }
                XCTAssertEqual(ChromePasskeyView(controller: controller, panel: controller.passkeyPanel).step, .verifying)
                XCTAssertEqual(controller.selectedPasskey?.id, candidate.id)
                XCTAssertEqual(controller.activeApproval?.mode, .biometric)
                XCTAssertFalse(controller.userVerified)
                XCTAssertEqual(confirmations, 0)
                XCTAssertEqual(signed.count, before)
                scan?.resume(returning: true)
                try await wait("Completed with fresh proof") { controller.finished }
                XCTAssertEqual(confirmations, 1)
                XCTAssertEqual(Array(signed.dropFirst(before)), [candidate.id])
                XCTAssertEqual(unlocks, 0)
            }
        }
    }

    func testSoleMatchWithoutTouchIDWaitsForNativeChoice() async throws {
        let candidate = key("Moneybird")
        for enabled in [false, true] {
            let controller = ceremony(unlocked: true, passive: enabled, keys: [candidate])
            defer { controller.finish() }
            controller.vault?.biometricEnabled = enabled
            controller.canAuthenticate = { _ in !enabled }
            let before = signed.count
            await controller.unlockIfAllowed(true)
            XCTAssertEqual(ChromePasskeyView(controller: controller, panel: controller.passkeyPanel).step, .choose)
            XCTAssertNil(controller.selectedPasskey)
            XCTAssertNil(controller.activeApproval)
            XCTAssertEqual(signed.count, before)
            controller.choosePasskey(candidate)
            try await wait("Native choice signs") { signed.count == before + 1 }
        }
    }

    func testLockedChromePasskeyWithoutUnlockRecordsOneDenial() async throws {
        let input = Pipe(), output = Pipe()
        let history = AccessHistory(defaults: nil)
        let controller = ChromeFillController(connection: .chromeFixture, history: history,
            input: input.fileHandleForReading, output: output.fileHandleForWriting, vault: isolatedVaultSession(),
            presentWindow: { _ in XCTFail("No unlock requested") }) {}
        let options = #"{"publicKey":{"rp":{"id":"example.com"},"user":{"name":"public","id":"AQID"},"challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","pubKeyCredParams":[{"type":"public-key","alg":-7}]}}"#
        let request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com",
            mode: "passkey-create", recentItemID: nil, choose: false, allowUnlock: false, passkeyOptions: options)
        try VaultLocalSocket.write(request, to: input.fileHandleForWriting)
        controller.start()
        try await wait("Locked request ends") { controller.finished }
        try input.fileHandleForWriting.close()
        XCTAssertEqual(history.entries.map(\.client), [.chrome])
        XCTAssertEqual(history.entries.map(\.operation), [.passkeyCreate])
        XCTAssertEqual(history.entries.map(\.outcome), [.denied])
    }

    func testAuthorizationChangeDuringDocumentConfirmationCancelsChromeAssertion() async throws {
        let selected = key("work")
        let controller = ceremony(unlocked: true, passive: false, keys: [selected])
        controller.verifyUserRequest = { _, _, _ in true }
        controller.confirmDocument = { [weak controller] in
            controller?.vault?.invalidateAuthorization()
            return true
        }
        await controller.unlockIfAllowed(true)
        try await wait("Stale offer cancelled") { controller.finished }
        XCTAssertTrue(signed.isEmpty)
        XCTAssertTrue(controller.browserPasskeys.isEmpty)
    }

    func testRequiredUVNeverSignsAfterFailureOrCancel() async throws {
        let github = key("GitHub")
        let controller = ceremony(unlocked: true, passive: false, keys: [github], verification: "required")
        controller.verifyUserRequest = { _, _, _ in false }
        controller.showWindow()
        await controller.unlock()
        try await wait("Failed authentication requires the password") { controller.activeApproval?.mode == .password }
        controller.finish()
        XCTAssertTrue(signed.isEmpty)
        XCTAssertNil(controller.verifiedAt)
    }

    func testFailedConfirmationWriteEndsTheCeremonyImmediately() async throws {
        let selected = key("public")
        let controller = ceremony(unlocked: true, passive: false, keys: [selected])
        defer { controller.finish() }
        controller.canAuthenticate = { _ in false }
        controller.confirmDocument = nil
        await controller.unlock()
        guard case .socket(_, let output) = controller.transport else { return XCTFail("Missing browser socket") }
        try output.close()
        controller.choosePasskey(selected)
        try await wait("Failed write closes the request") { controller.finished }
        XCTAssertNil(controller.confirmationReply)
        XCTAssertTrue(signed.isEmpty)
    }

    func testSubmittedCreationCannotStartAnotherProviderOrCancel() {
        let controller = ceremony(unlocked: true, passive: false, keys: [])
        defer { controller.finish() }
        controller.submittingPasskey = true
        controller.useBrowser()
        controller.passkeyEscape()
        XCTAssertFalse(controller.finished)
    }

    func testRequiredCreationVerifiesBeforeSavingButOptionalCreationDoesNotPrompt() async throws {
        for uv in ["required", "preferred", "discouraged"] {
            let controller = ceremony(unlocked: true, passive: false, keys: [], presentWindow: { $0.orderFront(nil) })
            defer { controller.finish() }
            let json = #"{"publicKey":{"rp":{"id":"example.com"},"user":{"name":"public","id":"AQID"},"challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","pubKeyCredParams":[{"type":"public-key","alg":-7}],"authenticatorSelection":{"userVerification":"\#(uv)"}}}"#
            controller.request = ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com",
                mode: "passkey-create", recentItemID: nil, choose: false, passkeyOptions: json)
            var prompts = 0, saved = false
            controller.verifyUserRequest = { _, _, _ in prompts += 1; return true }
            controller.createPasskey = { _, _, authorized in
                guard await authorized() else { return nil }
                XCTAssertEqual(prompts, uv == "required" ? 1 : 0)
                saved = true
                return "{}"
            }
            await controller.unlock()
            XCTAssertFalse(saved)
            controller.usePasskey(choice: nil)
            try await wait("Creation follows its native approval") { saved }
        }
    }

    func testUnlockedSeveralMatchesSignOnTheClickedIdentity() async throws {
        let work = key("work"), personal = key("personal")
        let controller = ceremony(unlocked: true, passive: false, keys: [work, personal])
        defer { controller.finish() }
        controller.showWindow()
        await controller.unlock()
        XCTAssertEqual(ChromePasskeyView(controller: controller, panel: controller.passkeyPanel).step, .choose)
        XCTAssertTrue(signed.isEmpty, "Several matches show the picker")
        XCTAssertNil(controller.selectedPasskey)
        XCTAssertNil(controller.activeApproval)
        controller.choosePasskey(personal)
        try await wait("A click signs the clicked identity") { signed == [personal.id] }
        XCTAssertEqual(unlocks, 0)
        XCTAssertNil(controller.activeApproval)
    }

    func testSoleMatchTouchIDFailureRequiresPasswordOrCancellation() async throws {
        let candidate = key("Moneybird")
        for cancel in [true, false] {
            let controller = ceremony(unlocked: true, passive: true, keys: [candidate], verification: "discouraged")
            defer { controller.finish() }
            let vault = try XCTUnwrap(controller.vault)
            controller.verifyUserRequest = { _, password, _ in password == TEST_PASSWORD }
            let before = signed.count
            await controller.unlockIfAllowed(true)
            try await wait("Touch ID failure offers the password") { controller.activeApproval?.mode == .password }
            XCTAssertEqual(ChromePasskeyView(controller: controller, panel: controller.passkeyPanel).step, .verifying)
            XCTAssertEqual(controller.selectedPasskey?.id, candidate.id)
            XCTAssertFalse(controller.userVerified)
            XCTAssertEqual(signed.count, before)
            if cancel {
                controller.useBrowser()
            } else {
                controller.activeApproval?.password = TEST_PASSWORD
                controller.activeApproval?.submitPassword()
            }
            try await wait("Ceremony ends") { controller.finished }
            XCTAssertEqual(signed.count, before + (cancel ? 0 : 1))
            XCTAssertTrue(vault.isUnlocked)
        }
    }

    func testDismissingConditionalOfferRejectsLateTouchIDSuccess() async throws {
        let controller = ceremony(unlocked: true, passive: true, keys: [key("Moneybird")])
        defer { controller.finish() }
        let vault = try XCTUnwrap(controller.vault)
        var scan: CheckedContinuation<Bool, Never>?
        controller.verifyUserRequest = { _, _, _ in await withCheckedContinuation { scan = $0 } }
        controller.confirmDocument = { XCTFail("Dismissed panel cannot confirm"); return false }
        await controller.unlockIfAllowed(true)
        try await wait("Touch ID started") { scan != nil }
        let approval = try XCTUnwrap(controller.activeApproval)
        controller.finish()
        scan?.resume(returning: true)
        await Task.yield()
        XCTAssertEqual(approval.result, false)
        XCTAssertNil(controller.passkeyPanel.window)
        XCTAssertFalse(controller.userVerified)
        XCTAssertTrue(signed.isEmpty)
        XCTAssertTrue(vault.isUnlocked)
    }

    func testAutomaticOptionalVerificationCannotExpireDuringConfirmation() async throws {
        let controller = ceremony(unlocked: true, passive: true, keys: [key("Moneybird")])
        defer { controller.finish() }
        controller.verifyUserRequest = { _, _, _ in true }
        controller.confirmDocument = { [unowned controller] in
            XCTAssertTrue(controller.userVerified)
            controller.verifiedAt = .now.advanced(by: .seconds(-61))
            return true
        }
        await controller.unlockIfAllowed(true)
        try await wait("Expired verification stops the request") { controller.finished }
        XCTAssertTrue(signed.isEmpty)
    }

    func testLockedCeremonyNeedsExactlyOneUnlock() async throws {
        let github = key("GitHub")
        for passive in [false, true] {
            let before = signed.count
            let single = ceremony(unlocked: false, passive: passive, keys: [github], verification: "required")
            defer { single.finish() }
            single.showWindow()
            let unlocksBefore = unlocks
            await single.unlock()
            XCTAssertEqual(unlocks, unlocksBefore + 1, "One unlock prompt")
            try await wait("After its own unlock, the one match signs at once") { signed.count == before + 1 }
            XCTAssertNil(single.activeApproval, "No prompt after the unlock")
        }

        let work = key("work"), personal = key("personal")
        let several = ceremony(unlocked: false, passive: true, keys: [work, personal])
        defer { several.finish() }
        several.showWindow()
        let unlocksBefore = unlocks
        await several.unlock()
        XCTAssertEqual(unlocks, unlocksBefore + 1)
        XCTAssertNil(several.selectedPasskey, "Several matches show the picker after the unlock")
        several.choosePasskey(personal)
        try await wait("Picking signs with no second prompt") { signed.last == personal.id }
        XCTAssertEqual(unlocks, unlocksBefore + 1)
        XCTAssertNil(several.activeApproval)
    }

    func testLockDuringTheCeremonyStopsIt() async throws {
        // Locked while the sign-in waits for the document round trip.
        let github = key("GitHub")
        let controller = ceremony(unlocked: true, passive: false, keys: [github])
        defer { controller.finish() }
        var release: CheckedContinuation<Bool, Never>?
        controller.verifyUserRequest = { _, _, _ in true }
        controller.confirmDocument = { await withCheckedContinuation { release = $0 } }
        controller.showWindow()
        await controller.unlock()
        try await wait("Signing waits for the document") { release != nil && controller.usingPasskey }
        controller.vault?.lock()
        release?.resume(returning: true)
        try await wait("The lock stops the sign-in") { !controller.usingPasskey }
        XCTAssertTrue(signed.isEmpty, "Nothing signs after a lock")

        // Locked while the sole match waits for its panel to show.
        let hidden = ceremony(unlocked: true, passive: false, keys: [github])
        defer { hidden.finish() }
        var front = false
        hidden.passkeyPanel.browserIsFrontmost = { _ in front }
        hidden.showWindow()
        await hidden.unlock()
        try await Task.sleep(for: .milliseconds(150))
        hidden.vault?.lock()
        front = true
        hidden.passkeyPanel.update(state(2))
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertTrue(signed.isEmpty, "A locked Vault never signs, also when the panel shows later")
    }

    func testHiddenPanelNeedsANativeChoiceEvenOnceItShowsAndTakesFocus() async throws {
        let github = key("GitHub")
        let controller = ceremony(unlocked: true, passive: false, keys: [github])
        defer { controller.finish() }
        var front = false
        controller.passkeyPanel.browserIsFrontmost = { _ in front }
        controller.canAuthenticate = { _ in false }
        var keyWhenSigning: Bool?
        let sign = try XCTUnwrap(controller.assertPasskey)
        controller.assertPasskey = { [unowned controller] web, key, verified in
            keyWhenSigning = controller.passkeyPanel.window?.isKeyWindow
            return try await sign(web, key, verified)
        }
        controller.showWindow()
        let window = try XCTUnwrap(controller.passkeyPanel.window)
        await controller.unlock()
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertTrue(signed.isEmpty, "Signing waits until the panel is on screen")
        front = true
        controller.passkeyPanel.update(state(2))
        try await wait("Panel is visible") { controller.passkeyPanel.visible }
        XCTAssertTrue(signed.isEmpty)
        controller.choosePasskey(github)
        try await wait("Signs on a native click") { signed == [github.id] }
        XCTAssertEqual(keyWhenSigning, true, "The ceremony takes key focus when it first shows")
        XCTAssertNotEqual(window.standardWindowButton(.closeButton)?.isHidden, false, "No traffic lights")
        for button in [NSWindow.ButtonType.miniaturizeButton, .zoomButton] {
            XCTAssertNotEqual(window.standardWindowButton(button)?.isHidden, false, "No minimize or zoom")
        }
    }

    func testSigningFailureKeepsThePanelAndTryAgainSignsWithNoPrompt() async throws {
        let github = key("GitHub")
        let controller = ceremony(unlocked: true, passive: false, keys: [github])
        defer { controller.finish() }
        controller.canAuthenticate = { _ in false }
        signFailures = 1
        controller.showWindow()
        await controller.unlock()
        controller.choosePasskey(github)
        try await wait("Signing failure shows the error") { controller.message != nil && !controller.usingPasskey }
        XCTAssertNotNil(controller.passkeyPanel.window, "The panel stays open")
        XCTAssertEqual(controller.selectedPasskey?.id, github.id)
        controller.retryPasskey()
        try await wait("Try again signs again") { signed.count == 2 && controller.message == nil }
        XCTAssertEqual(unlocks, 0)
        XCTAssertNil(controller.activeApproval)
    }

    func testNoSigningPathOutsideTheNativePanel() async throws {
        let options = #"{"publicKey":{"rpId":"example.com","challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}}"#
        func request(_ mode: String, panel: ChromePanelState?) -> ChromeFillRequest {
            ChromeFillRequest(version: 1, id: UUID().uuidString, url: "https://example.com/login", mode: mode,
                recentItemID: nil, choose: false, allowUnlock: true, passkeyOptions: options, panel: panel)
        }
        XCTAssertFalse(request("passkey-list", panel: nil).isValid, "The passive list mode is gone")
        XCTAssertFalse(request("passkey-list", panel: state()).isValid)
        XCTAssertFalse(request("passkey-get", panel: nil).isValid, "A sign-in needs the native panel")
        XCTAssertTrue(request("passkey-get", panel: state()).isValid)

        // A controller given a panel-less request directly still refuses to sign.
        let github = key("GitHub")
        let controller = ceremony(unlocked: true, passive: false, keys: [github], presentWindow: { _ in })
        defer { controller.finish() }
        controller.request?.panel = nil
        controller.browserPasskeys = [github]
        controller.usePasskey(github)
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertTrue(signed.isEmpty)
        XCTAssertNotNil(controller.message)

        // An identity the panel does not show cannot sign either.
        let other = ceremony(unlocked: true, passive: false, keys: [github])
        defer { other.finish() }
        other.browserPasskeys = [github]
        other.usePasskey(key("Unlisted"))
        try await Task.sleep(for: .milliseconds(150))
        XCTAssertTrue(signed.isEmpty)
    }
}
