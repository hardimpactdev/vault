import AppKit
import SwiftUI
import XCTest
@testable import Vault
@testable import VaultCore

/// Conn's passkey ceremony, from the framed request to the framed reply, on public fixtures.
/// Unlike Chrome's, every sign-in and every creation needs a Touch ID or master password
/// check made for that ceremony, and Vault's panel stands alone (no browser tab).
@MainActor final class ConnPasskeyCeremonyTests: XCTestCase {
    private struct Harness {
        let controller: ChromeFillController
        let send: FileHandle
        let output: FileHandle
        let reply: FileHandle
        let id: String
    }

    private var harnesses: [Harness] = []
    private let history = AccessHistory(defaults: nil)
    private var pipes: [Pipe] = []
    private var unlocks = 0
    private var verifications = 0
    private var signed: [String] = []
    private var created = 0
    /// How many Touch ID checks had passed when the SDK was asked to sign or create.
    private var verifiedAtWork: [Int] = []
    private var windows: [NSWindow] = []

    private static let challenge = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"
    private static let getOptions = #"{"publicKey":{"rpId":"example.com","challenge":"\#(challenge)"}}"#
    private static let createOptions = #"{"publicKey":{"rp":{"id":"example.com","name":"Example"},"user":{"id":"AQID","name":"demo-handle"},"# +
        #""pubKeyCredParams":[{"type":"public-key","alg":-7}],"challenge":"\#(challenge)"}}"#

    private func key(_ name: String) -> VaultPasskey {
        VaultDemo.passkey(VaultItem(id: "login-\(name)", name: name, username: "\(name)@example.com", password: nil,
            notes: nil, uris: [], requiresMasterPassword: false, isLogin: true), rpID: "example.com")
    }

    /// A controller that has been sent Conn's request. Unlocks, Touch ID and SDK calls are
    /// recorded, never performed. `verify` answers the ceremony's own Touch ID check.
    private func ceremony(unlocked: Bool = true, keys: [VaultPasskey] = [], mode: String = "passkey-get",
                          url: String = "https://example.com/login", options: String? = nil, anchor: Any? = nil,
                          enabled: Bool = true, verify: (@MainActor (String?) async -> Bool)? = nil,
                          presentWindow: @escaping @MainActor (NSWindow) -> Void = { $0.orderFront(nil) }) throws -> Harness {
        let input = Pipe(), output = Pipe(), vault = isolatedVaultSession()
        pipes += [input, output]
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: Data("{\"ciphers\":[]}".utf8), syncedAt: .now)
        vault.isUnlocked = unlocked
        vault.biometricEnabled = true
        let integration = enabled ? ConnectedAppRegistry.enabledFixture() : ConnectedAppRegistry()
        let controller = ChromeFillController(connection: integration.fixtureConnection, registry: integration, history: history,
            input: input.fileHandleForReading, output: output.fileHandleForWriting,
            vault: vault, noteActivity: {}, presentWindow: { [unowned self] window in
                windows.append(window); presentWindow(window)
            }) {}
        controller.canAuthenticate = { _ in true }
        vault.items = keys.map { VaultItem(id: $0.info.cipherId, name: $0.title, username: nil,
            password: nil, notes: nil, uris: [], requiresMasterPassword: false, isLogin: true) }
        controller.loadPasskeys = { _ in keys }
        controller.authenticateRequest = { [unowned self] vault, _, _ in
            unlocks += 1
            vault.isUnlocked = true
            return true
        }
        controller.verifyUserRequest = { [unowned self] _, password, _ in
            if let verify { return await verify(password) }
            verifications += 1
            return true
        }
        controller.assertPasskey = { [unowned self] _, selected, verified in
            guard await verified() else { throw VaultError.message("Not verified") }
            verifiedAtWork.append(verifications)
            signed.append(selected.id)
            return #"{"id":"\#(selected.id)","type":"public-key"}"#
        }
        controller.createPasskey = { [unowned self] _, _, verified in
            guard await verified() else { throw VaultError.message("Not verified") }
            verifiedAtWork.append(verifications)
            created += 1
            return #"{"id":"new-credential","type":"public-key"}"#
        }
        let id = UUID().uuidString
        var object: [String: Any] = ["version": 1, "id": id, "kind": "passkey", "mode": mode,
            "url": url, "options": options ?? (mode == "passkey-get" ? Self.getOptions : Self.createOptions)]
        if let anchor { object["anchor"] = anchor }
        let payload = try JSONSerialization.data(withJSONObject: object)
        try input.fileHandleForWriting.write(contentsOf: ChromeFraming.frame(payload))
        let harness = Harness(controller: controller, send: input.fileHandleForWriting,
                              output: output.fileHandleForWriting, reply: output.fileHandleForReading, id: id)
        harnesses.append(harness)
        controller.start()
        return harness
    }

    override func tearDown() async throws {
        for harness in harnesses { harness.controller.finish() }
        for pipe in pipes { try? pipe.fileHandleForWriting.close(); try? pipe.fileHandleForReading.close() }
        harnesses = []; pipes = []
        for window in windows { window.orderOut(nil) }
        windows = []
        NSRunningApplication.current.activate(options: [.activateIgnoringOtherApps])
    }

    private func wait(_ label: String, _ predicate: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while !predicate(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(predicate(), label)
    }

    /// The framed reply. Call it only once the request has ended.
    private func reply(_ harness: Harness) async throws -> [String: Any] {
        let handle = harness.reply
        let data = try await Task.detached { try ChromeFraming.read(from: handle) }.value
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    private func ended(_ harness: Harness) -> Bool { harness.controller.vault == nil }

    private func assertAccess(_ harness: Harness, _ operation: AccessOperation, _ outcome: AccessOutcome) {
        XCTAssertTrue(ended(harness))
        harness.controller.finish() // A late disconnect must not add another entry.
        XCTAssertEqual(history.entries.map(\.client), [harness.controller.connection.client])
        XCTAssertEqual(history.entries.map(\.operation), [operation])
        XCTAssertEqual(history.entries.map(\.outcome), [outcome])
    }

    func testDisabledAccessRecordsDenialBeforePresentingCreation() async throws {
        let harness = try ceremony(mode: "passkey-create", enabled: false)
        let answer = try await reply(harness)
        XCTAssertEqual(answer["error"] as? String, "NotAllowedError")
        XCTAssertTrue(windows.isEmpty)
        XCTAssertEqual(verifications, 0)
        assertAccess(harness, .passkeyCreate, .denied)
    }

    func testDisconnectDuringSignInRecordsCancellation() async throws {
        let harness = try ceremony(keys: [key("work"), key("personal")])
        try await wait("Awaiting a choice") { harness.controller.browserPasskeys.count == 2 }
        try harness.send.close()
        try await wait("Disconnect ends the ceremony") { ended(harness) }
        assertAccess(harness, .passkeySignIn, .cancelled)
    }

    func testExpiredVerificationBeforeDeliveryRecordsFailure() async throws {
        let harness = try ceremony(mode: "passkey-create")
        let controller = harness.controller
        controller.createPasskey = { [unowned controller] _, _, _ in
            XCTAssertTrue(controller.userVerified)
            controller.verifiedAt = nil
            return "undelivered"
        }
        try await wait("Creation awaits confirmation") { !windows.isEmpty }
        controller.usePasskey()
        try await wait("Lost verification ends creation") { ended(harness) }
        let answer = try await reply(harness)
        XCTAssertNil(answer["passkey"])
        assertAccess(harness, .passkeyCreate, .failed)
    }

    func testFailedPasskeyWriteNeverRecordsAllowed() async throws {
        let harness = try ceremony(mode: "passkey-create")
        try await wait("Creation awaits confirmation") { !windows.isEmpty }
        try harness.output.close()
        harness.controller.usePasskey()
        try await wait("Delivery failed") { ended(harness) }
        XCTAssertEqual(created, 1)
        assertAccess(harness, .passkeyCreate, .failed)
    }

    // MARK: Sign in

    func testSoleMatchAsksTouchIDOnceThenSignsAndRepliesInChromesShape() async throws {
        let github = key("GitHub")
        let harness = try ceremony(keys: [github])
        try await wait("The ceremony signs") { signed == [github.id] }
        XCTAssertEqual(verifications, 1, "One Touch ID check for this sign-in, though the Vault was already unlocked")
        XCTAssertEqual(verifiedAtWork, [1], "It signs only after that check")
        XCTAssertEqual(unlocks, 0)
        XCTAssertEqual(harness.controller.source.name, "Conn")
        let answer = try await reply(harness)
        XCTAssertEqual(answer["id"] as? String, harness.id)
        XCTAssertEqual(answer["status"] as? String, "ok")
        XCTAssertNil(answer["error"])
        let credential = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(XCTUnwrap(answer["passkey"] as? String).utf8)) as? [String: Any])
        XCTAssertEqual(credential["id"] as? String, github.id)
        assertAccess(harness, .passkeySignIn, .allowed)
    }

    func testAuthorizationChangeCancelsConnOfferBeforeSelection() async throws {
        let work = key("work")
        let harness = try ceremony(keys: [work, key("personal")])
        try await wait("Conn offers credentials") { harness.controller.browserPasskeys.count == 2 }
        harness.controller.vault?.invalidateAuthorization()
        try await wait("Authorization change retires the offer") { self.ended(harness) }
        harness.controller.choosePasskey(work)
        XCTAssertTrue(signed.isEmpty)
        assertAccess(harness, .passkeySignIn, .cancelled)
    }

    func testSeveralMatchesWaitForAClickAndThenAskTouchID() async throws {
        let work = key("work"), personal = key("personal")
        let harness = try ceremony(keys: [work, personal])
        try await wait("The panel lists both identities") { harness.controller.browserPasskeys.count == 2 && harness.controller.passkeyPanel.current }
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertTrue(signed.isEmpty, "Several accounts: nothing signs before a choice")
        XCTAssertEqual(verifications, 0, "No Touch ID before a choice")
        XCTAssertNil(harness.controller.selectedPasskey)
        harness.controller.choosePasskey(personal)
        try await wait("The chosen identity signs") { signed == [personal.id] }
        XCTAssertEqual(verifications, 1)
        XCTAssertEqual(verifiedAtWork, [1])
    }

    func testAFailedTouchIDNeverSigns() async throws {
        let github = key("GitHub")
        let harness = try ceremony(keys: [github], verify: { _ in false })
        try await wait("The check is shown") { harness.controller.activeApproval != nil && harness.controller.usingPasskey }
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertTrue(signed.isEmpty, "Without the check nothing signs")
        XCTAssertEqual(harness.controller.activeApproval?.mode, .password, "A failed Touch ID offers the master password")
        XCTAssertTrue(history.entries.isEmpty, "Password fallback is still part of the same request")
        harness.controller.finish()
        let answer = try await reply(harness)
        XCTAssertEqual(answer["status"] as? String, "error")
        XCTAssertEqual(answer["error"] as? String, "NotAllowedError")
        XCTAssertTrue(signed.isEmpty)
        assertAccess(harness, .passkeySignIn, .cancelled)
    }

    func testTheMasterPasswordCanVerifyTheSignIn() async throws {
        let github = key("GitHub")
        var passwords: [String?] = []
        let harness = try ceremony(keys: [github], verify: { password in
            passwords.append(password)
            return password == "public-fixture-password"
        })
        try await wait("Touch ID fails and the password field appears") { harness.controller.activeApproval?.mode == .password }
        XCTAssertTrue(signed.isEmpty)
        let approval = try XCTUnwrap(harness.controller.activeApproval)
        approval.password = "wrong"; approval.submitPassword()
        try await wait("A wrong password is tried") { passwords.contains("wrong") }
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertTrue(signed.isEmpty, "A wrong password does not verify")
        approval.password = "public-fixture-password"; approval.submitPassword()
        try await wait("The right password signs") { signed == [github.id] }
    }

    func testALockedVaultsUnlockIsTheVerificationAndNothingAsksTwice() async throws {
        let github = key("GitHub")
        let harness = try ceremony(unlocked: false, keys: [github])
        try await wait("The ceremony signs after its unlock") { signed == [github.id] }
        XCTAssertEqual(unlocks, 1, "One unlock")
        XCTAssertEqual(verifications, 0, "The unlock was this ceremony's Touch ID, so there is no second check")
        _ = try await reply(harness)
    }

    func testAnAlreadyUnlockedVaultIsNeverTreatedAsVerified() async throws {
        let github = key("GitHub")
        let harness = try ceremony(keys: [github], verify: { _ in false })
        harness.controller.vault?.isUnlocked = true
        try await wait("The check is shown") { harness.controller.activeApproval != nil }
        XCTAssertNil(harness.controller.verifiedAt)
        XCTAssertTrue(signed.isEmpty)
    }

    func testCancelAnswersNotAllowedError() async throws {
        let harness = try ceremony(keys: [key("work"), key("personal")])
        try await wait("The panel is up") { harness.controller.passkeyPanel.current }
        XCTAssertNotNil(harness.controller.passkeyPanel.window)
        harness.controller.finish()
        let answer = try await reply(harness)
        XCTAssertEqual(answer["id"] as? String, harness.id)
        XCTAssertEqual(answer["status"] as? String, "error")
        XCTAssertEqual(answer["error"] as? String, "NotAllowedError")
        XCTAssertNil(answer["passkey"])
        XCTAssertFalse(harness.controller.passkeyPanel.current, "The panel is gone")
        assertAccess(harness, .passkeySignIn, .cancelled)
        XCTAssertTrue(signed.isEmpty)
    }

    func testNoPasskeyInVaultEndsAsNotAllowedWithNoOtherProvider() async throws {
        let harness = try ceremony(keys: [])
        try await wait("The panel says there is no passkey") { harness.controller.passkeyPanel.current && !harness.controller.loadingPasskeys }
        try await Task.sleep(for: .milliseconds(200))
        harness.controller.useBrowser()
        let answer = try await reply(harness)
        XCTAssertEqual(answer["status"] as? String, "error", "Conn has no other provider: no fallback status")
        XCTAssertEqual(answer["error"] as? String, "NotAllowedError")
    }

    func testALockStopsTheCeremony() async throws {
        let github = key("GitHub")
        var release: CheckedContinuation<Bool, Never>?
        let harness = try ceremony(keys: [github], verify: { _ in await withCheckedContinuation { release = $0 } })
        try await wait("Waiting on the check") { release != nil }
        harness.controller.vault?.lock()
        // The Mac coordinator announces every lock; the request ends on it.
        NotificationCenter.default.post(name: .vaultDidLock, object: nil)
        release?.resume(returning: true)
        try await wait("The lock ends the request") { self.ended(harness) }
        let answer = try await reply(harness)
        XCTAssertEqual(answer["error"] as? String, "NotAllowedError")
        XCTAssertTrue(signed.isEmpty, "A locked Vault never signs, even when the check passes after the lock")
        assertAccess(harness, .passkeySignIn, .cancelled)
    }

    func testAnotherMessageFromConnCancelsTheRequest() async throws {
        let harness = try ceremony(keys: [key("work"), key("personal")])
        try await wait("The panel is up") { harness.controller.passkeyPanel.current }
        try harness.send.write(contentsOf: ChromeFraming.frame(Data(#"{"x":1}"#.utf8)))
        try await wait("The request ends") { self.ended(harness) }
        let answer = try await reply(harness)
        XCTAssertEqual(answer["error"] as? String, "NotAllowedError")
    }

    // MARK: Refused requests show nothing

    func testRefusedRequestsAnswerWithTheirErrorNameAndShowNothing() async throws {
        let cases: [(String, String, String?, String)] = [
            ("http page", "http://example.com/login", nil, "SecurityError"),
            ("RP mismatch", "https://example.com/login", #"{"publicKey":{"rpId":"other.example","challenge":"\#(Self.challenge)"}}"#, "SecurityError"),
            ("public suffix", "https://example.com/login", #"{"publicKey":{"rpId":"com","challenge":"\#(Self.challenge)"}}"#, "SecurityError"),
            ("malformed options", "https://example.com/login", "{not json", "NotSupportedError"),
            ("no challenge", "https://example.com/login", #"{"publicKey":{"rpId":"example.com"}}"#, "NotSupportedError"),
            ("unsupported extension", "https://example.com/login", #"{"publicKey":{"rpId":"example.com","extensions":{"prf":{}},"challenge":"\#(Self.challenge)"}}"#, "NotSupportedError")]
        for (label, url, options, name) in cases {
            let before = windows.count
            let harness = try ceremony(keys: [key("work")], url: url, options: options,
                presentWindow: { _ in XCTFail("A refused request shows nothing") })
            let answer = try await reply(harness)
            XCTAssertEqual(answer["id"] as? String, harness.id, label)
            XCTAssertEqual(answer["status"] as? String, "error", label)
            XCTAssertEqual(answer["error"] as? String, name, label)
            XCTAssertNil(answer["passkey"], label)
            XCTAssertNil(harness.controller.passkeyPanel.window, "\(label): no panel")
            XCTAssertEqual(windows.count, before, "\(label): no window")
        }
        XCTAssertEqual(unlocks, 0, "A refused request never unlocks")
        XCTAssertTrue(history.entries.isEmpty)
        XCTAssertEqual(verifications, 0)
        XCTAssertTrue(signed.isEmpty)
    }

    func testAWrongKindOfFrameEndsWithoutSigning() async throws {
        let input = Pipe(), output = Pipe()
        pipes += [input, output]
        let integration = ConnectedAppRegistry.enabledFixture()
        let controller = ChromeFillController(connection: integration.fixtureConnection, registry: integration,
            input: input.fileHandleForReading, output: output.fileHandleForWriting,
            vault: isolatedVaultSession(), presentWindow: { _ in XCTFail("Nothing is shown") }) {}
        // Chrome's request form, sent as if by Conn, has no passkey kind and no native panel.
        let json = #"{"version":1,"id":"\#(UUID().uuidString)","kind":"passkey","mode":"passkey-get","url":"https://example.com/","options":"{}","origin":"https://evil.example"}"#
        try input.fileHandleForWriting.write(contentsOf: ChromeFraming.frame(Data(json.utf8)))
        controller.start()
        let handle = output.fileHandleForReading
        let data = try await Task.detached { try ChromeFraming.read(from: handle) }.value
        let answer = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(answer["status"] as? String, "cancelled", "An unknown field is not a passkey request at all")
        XCTAssertNil(answer["passkey"])
        XCTAssertFalse(controller.ceremonyPolicy.standalone)
    }

    // MARK: Creation

    func testCreatingAPasskeyAsksTouchIDBeforeItCreatesAndNamesTheSiteAndAccount() async throws {
        let harness = try ceremony(mode: "passkey-create", url: "https://example.com/signup")
        try await wait("The create window opens") { !self.windows.isEmpty && harness.controller.browserRequest?.creating == true }
        XCTAssertEqual(harness.controller.browserRequest?.username, "demo-handle", "The account")
        XCTAssertEqual(harness.controller.browserRequest?.rpID, "example.com", "The site")
        XCTAssertEqual(harness.controller.request?.host, "example.com")
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(created, 0, "Nothing is created until the user asks")
        XCTAssertEqual(verifications, 0)
        harness.controller.usePasskey(choice: nil)
        try await wait("The passkey is created") { created == 1 }
        XCTAssertEqual(verifications, 1, "Touch ID for this creation, though the Vault was unlocked")
        XCTAssertEqual(verifiedAtWork, [1], "Created only after the check")
        let answer = try await reply(harness)
        XCTAssertEqual(answer["status"] as? String, "ok")
        XCTAssertEqual(answer["id"] as? String, harness.id)
        let credential = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(XCTUnwrap(answer["passkey"] as? String).utf8)) as? [String: Any])
        XCTAssertEqual(credential["id"] as? String, "new-credential")
        assertAccess(harness, .passkeyCreate, .allowed)
    }

    func testCreationNeedsTheCheckEvenForASecondPasskeyInTheSameVaultSession() async throws {
        for _ in 0..<2 {
            let before = verifications
            let harness = try ceremony(mode: "passkey-create", url: "https://example.com/signup")
            try await wait("The create window opens") { harness.controller.browserRequest?.creating == true && !self.windows.isEmpty }
            harness.controller.usePasskey(choice: nil)
            try await wait("It asks again") { verifications == before + 1 }
            _ = try await reply(harness)
        }
    }

    func testAFailedCheckNeverCreatesAPasskey() async throws {
        let harness = try ceremony(mode: "passkey-create", url: "https://example.com/signup", verify: { _ in false })
        try await wait("The create window opens") { harness.controller.browserRequest?.creating == true && !self.windows.isEmpty }
        harness.controller.usePasskey(choice: nil)
        try await wait("The check is shown") { harness.controller.activeApproval != nil }
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(created, 0)
        harness.controller.finish()
        let answer = try await reply(harness)
        XCTAssertEqual(answer["error"] as? String, "NotAllowedError")
        XCTAssertEqual(created, 0)
    }

    func testASiteThatExcludesAnExistingPasskeyAnswersInvalidStateError() async throws {
        let harness = try ceremony(mode: "passkey-create", url: "https://example.com/signup")
        let controller = harness.controller
        controller.createPasskey = { [unowned controller] _, _, _ in
            controller.vault?.error = PasskeyRegistration.excludedMessage
            return nil
        }
        try await wait("The create window opens") { harness.controller.browserRequest?.creating == true && !self.windows.isEmpty }
        harness.controller.usePasskey(choice: nil)
        let answer = try await reply(harness)
        XCTAssertEqual(answer["status"] as? String, "error")
        XCTAssertEqual(answer["error"] as? String, "InvalidStateError")
        assertAccess(harness, .passkeyCreate, .failed)
    }

    func testCancellingCreationAnswersNotAllowedError() async throws {
        let harness = try ceremony(mode: "passkey-create", url: "https://example.com/signup")
        try await wait("The create window opens") { harness.controller.browserRequest?.creating == true && !self.windows.isEmpty }
        harness.controller.finish()
        let answer = try await reply(harness)
        XCTAssertEqual(answer["error"] as? String, "NotAllowedError")
        XCTAssertEqual(created, 0)
    }

    func testCreationOffersNoOtherProvider() async throws {
        let harness = try ceremony(mode: "passkey-create", url: "https://example.com/signup")
        try await wait("The create window opens") { harness.controller.browserRequest?.creating == true }
        XCTAssertTrue(harness.controller.ceremonyPolicy.standalone)
        XCTAssertFalse(harness.controller.hasNativePasskeyPanel, "Creation uses the create window, as in Chrome")
        harness.controller.useBrowser()
        let answer = try await reply(harness)
        XCTAssertEqual(answer["status"] as? String, "error")
        XCTAssertEqual(answer["error"] as? String, "NotAllowedError")
    }

    // MARK: Placement at Conn's browser content

    /// A rect well inside the main display's visible frame, as Conn would send it.
    private func browserContent() throws -> (rect: NSRect, json: [String: Double]) {
        let visible = try XCTUnwrap(NSScreen.main).visibleFrame.insetBy(dx: 120, dy: 120)
        return (visible, ["x": visible.minX, "y": visible.minY, "width": visible.width, "height": visible.height])
    }

    func testTheSignInPanelOpensAtTheTopRightOfConnsBrowserContent() async throws {
        let (content, json) = try browserContent()
        let harness = try ceremony(keys: [key("work"), key("personal")], anchor: json)
        try await wait("The panel shows") { harness.controller.passkeyPanel.current }
        let window = try XCTUnwrap(harness.controller.passkeyPanel.window)
        XCTAssertEqual(window.level, .floating, "Still above Conn")
        XCTAssertEqual(window.frame.maxX, content.maxX - 12, accuracy: 1)
        XCTAssertEqual(window.frame.maxY, content.maxY - 12, accuracy: 1)
        let top = window.frame.maxY
        harness.controller.passkeyPanel.resize(CGSize(width: ChromePasskeyView.width, height: 300))
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(window.frame.maxY, top, accuracy: 1, "The corner stays on the anchor as the panel grows")
        XCTAssertEqual(window.frame.maxX, content.maxX - 12, accuracy: 1)
    }

    func testTheCreationWindowOpensAtTheSameCorner() async throws {
        let (content, json) = try browserContent()
        let harness = try ceremony(mode: "passkey-create", url: "https://example.com/signup", anchor: json)
        try await wait("The create window opens") { !self.windows.isEmpty }
        let window = try XCTUnwrap(windows.first)
        XCTAssertEqual(window.level, .floating)
        XCTAssertEqual(window.frame.maxX, content.maxX - 12, accuracy: 1)
        XCTAssertEqual(window.frame.maxY, content.maxY - 12, accuracy: 1)
        XCTAssertEqual(harness.controller.passkeyRequest?.anchor?.rect, content)
    }

    func testAnAnchorOffEveryScreenOrMalformedKeepsTheTopCentrePlacement() async throws {
        let screen = try XCTUnwrap(NSScreen.main).visibleFrame
        for anchor in [["x": 90_000, "y": 90_000, "width": 500, "height": 500], ["x": 0, "y": 0, "width": -5, "height": 500]] {
            let harness = try ceremony(keys: [key("work")], anchor: anchor)
            harness.controller.passkeyPanel.standaloneScreen = { screen }
            try await wait("The panel shows") { harness.controller.passkeyPanel.current }
            let window = try XCTUnwrap(harness.controller.passkeyPanel.window)
            XCTAssertEqual(window.frame.midX, screen.midX, accuracy: 1, "\(anchor)")
            XCTAssertEqual(window.frame.maxY, screen.maxY - 120, accuracy: 1, "\(anchor)")
            harness.controller.finish()
            try await wait("It ends") { harness.controller.passkeyPanel.window == nil }
        }
    }

    // MARK: The standalone panel

    func testTheStandalonePanelIsCurrentOnlyWhileItIsOnScreen() async throws {
        let panel = ChromePasskeyPanel()
        panel.standalone = true
        XCTAssertFalse(panel.current, "No window yet")
        let harness = try ceremony(keys: [key("work"), key("personal")])
        try await wait("The panel shows") { harness.controller.passkeyPanel.current }
        let window = try XCTUnwrap(harness.controller.passkeyPanel.window)
        XCTAssertTrue(window.isVisible)
        XCTAssertEqual(window.frame.width, ChromePasskeyView.width)
        let top = window.frame.maxY
        harness.controller.passkeyPanel.resize(CGSize(width: ChromePasskeyView.width, height: 260))
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(window.frame.maxY, top, accuracy: 1, "The top edge stays put as the panel changes height")
        window.orderOut(nil)
        XCTAssertFalse(harness.controller.passkeyPanel.current, "A hidden panel never signs")
    }
}

/// Unlocked Conn passkey Touch ID -> master password fallback, Escape, and creation window.
/// Uses non-activating offscreen-ordered windows so tests never take desktop focus.
@MainActor final class ConnPasskeyMasterPasswordFallbackTests: XCTestCase {
    private struct Harness {
        let controller: ChromeFillController
        let send: FileHandle
        let reply: FileHandle
        let id: String
    }

    private var harnesses: [Harness] = []
    private var pipes: [Pipe] = []
    private var windows: [NSWindow] = []
    private var signed: [String] = []
    private var created = 0

    private static let challenge = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"
    private static let getOptions = #"{"publicKey":{"rpId":"example.com","challenge":"\#(challenge)"}}"#
    private static let createOptions = #"{"publicKey":{"rp":{"id":"example.com","name":"Example"},"user":{"id":"AQID","name":"demo-handle"},"# +
        #""pubKeyCredParams":[{"type":"public-key","alg":-7}],"challenge":"\#(challenge)"}}"#

    private func key(_ name: String) -> VaultPasskey {
        VaultDemo.passkey(VaultItem(id: "login-\(name)", name: name, username: "\(name)@example.com", password: nil,
            notes: nil, uris: [], requiresMasterPassword: false, isLogin: true), rpID: "example.com")
    }

    private func ceremony(keys: [VaultPasskey] = [], mode: String = "passkey-get",
                          url: String = "https://example.com/login",
                          lifetime: Duration = .seconds(120),
                          verify: @escaping @MainActor (String?) async -> Bool) throws -> Harness {
        let input = Pipe(), output = Pipe(), vault = isolatedVaultSession()
        pipes += [input, output]
        vault.cache = EncryptedVault(version: 1, server: "https://public.invalid", email: TEST_EMAIL,
            kdf: KDFSettings(kdf: 0, kdfIterations: 100_000, kdfMemory: nil, kdfParallelism: nil),
            encryptedKey: MASTER_KEY_WRAPPED_USER_KEY, encryptedPrivateKey: PRIVATE_KEY,
            sync: Data("{\"ciphers\":[]}".utf8), syncedAt: .now)
        vault.isUnlocked = true
        vault.biometricEnabled = true
        let integration = ConnectedAppRegistry.enabledFixture()
        let controller = ChromeFillController(connection: integration.fixtureConnection, registry: integration,
            input: input.fileHandleForReading, output: output.fileHandleForWriting,
            vault: vault, noteActivity: {}, presentWindow: { [unowned self] window in
                windows.append(window)
                window.alphaValue = 0
                window.orderBack(nil)
            }) {}
        controller.passkeyPanel.present = { [unowned self] window, _ in
            windows.append(window)
            window.alphaValue = 0
            window.orderBack(nil)
        }
        controller.authenticationLifetime = lifetime
        controller.canAuthenticate = { _ in true }
        vault.items = keys.map { VaultItem(id: $0.info.cipherId, name: $0.title, username: nil,
            password: nil, notes: nil, uris: [], requiresMasterPassword: false, isLogin: true) }
        controller.loadPasskeys = { _ in keys }
        controller.verifyUserRequest = { _, password, _ in await verify(password) }
        controller.assertPasskey = { [unowned self] _, selected, verified in
            guard await verified() else { throw VaultError.message("Not verified") }
            signed.append(selected.id)
            return #"{"id":"\#(selected.id)","type":"public-key"}"#
        }
        controller.createPasskey = { [unowned self] _, _, verified in
            guard await verified() else { throw VaultError.message("Not verified") }
            created += 1
            return #"{"id":"new-credential","type":"public-key"}"#
        }
        let id = UUID().uuidString
        let payload = try JSONSerialization.data(withJSONObject: [
            "version": 1, "id": id, "kind": "passkey", "mode": mode, "url": url,
            "options": mode == "passkey-get" ? Self.getOptions : Self.createOptions
        ])
        try input.fileHandleForWriting.write(contentsOf: ChromeFraming.frame(payload))
        let harness = Harness(controller: controller, send: input.fileHandleForWriting, reply: output.fileHandleForReading, id: id)
        harnesses.append(harness)
        controller.start()
        return harness
    }

    override func tearDown() async throws {
        for harness in harnesses { harness.controller.finish() }
        for pipe in pipes { try? pipe.fileHandleForWriting.close(); try? pipe.fileHandleForReading.close() }
        harnesses = []; pipes = []
        for window in windows { window.orderOut(nil) }
        windows = []
    }

    private func wait(_ label: String, _ predicate: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while !predicate(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(predicate(), label)
    }

    private func reply(_ harness: Harness) async throws -> [String: Any] {
        let handle = harness.reply
        let data = try await Task.detached { try ChromeFraming.read(from: handle) }.value
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    /// Touch ID that waits until cancelled; the right password verifies.
    private func pendingTouchID(_ seen: @escaping (String?) -> Void = { _ in }) -> @MainActor (String?) async -> Bool {
        { password in
            seen(password)
            guard let password else { try? await Task.sleep(for: .seconds(30)); return false }
            return password == "public-fixture-password"
        }
    }

    private func verifyWithPassword(_ harness: Harness) async throws {
        try await wait("The password field replaces Touch ID") { harness.controller.activeApproval?.mode == .password }
        XCTAssertTrue(signed.isEmpty && created == 0)
        let approval = try XCTUnwrap(harness.controller.activeApproval)
        approval.password = "public-fixture-password"; approval.submitPassword()
    }

    func testUseMasterPasswordInUnlockedSignInSwitchesToPasswordVerifiesAndSigns() async throws {
        let github = key("GitHub")
        var tried: [String?] = []
        let harness = try ceremony(keys: [github], verify: pendingTouchID { tried.append($0) })
        try await wait("Touch ID is asked") { harness.controller.activeApproval?.mode == .biometric && harness.controller.usingPasskey }
        let panelWindow = try XCTUnwrap(harness.controller.passkeyPanel.window)
        harness.controller.passkeyPassword()
        try await wait("Password field appears in the same panel") { harness.controller.activeApproval?.mode == .password }
        XCTAssertTrue(harness.controller.passkeyPanel.window === panelWindow, "Panel stays open across switch")
        let approval = try XCTUnwrap(harness.controller.activeApproval)
        approval.password = "wrong"; approval.submitPassword()
        try await wait("Wrong password shows inline error") { approval.error != nil }
        XCTAssertTrue(signed.isEmpty)
        XCTAssertTrue(harness.controller.passkeyPanel.window === panelWindow)
        approval.password = "public-fixture-password"; approval.submitPassword()
        try await wait("The right password signs") { signed == [github.id] }
        let answer = try await reply(harness)
        XCTAssertEqual(answer["status"] as? String, "ok")
        XCTAssertTrue(tried.contains("wrong") && tried.contains("public-fixture-password"))
    }

    func testEscapeInUnlockedSignInBiometricModeCancelsDirectly() async throws {
        let harness = try ceremony(keys: [key("GitHub")], verify: pendingTouchID())
        let vault = try XCTUnwrap(harness.controller.vault)
        try await wait("Touch ID is asked") { harness.controller.activeApproval?.mode == .biometric && harness.controller.usingPasskey }
        harness.controller.passkeyEscape()
        let answer = try await reply(harness)
        XCTAssertEqual(answer["status"] as? String, "error")
        XCTAssertEqual(answer["error"] as? String, "NotAllowedError")
        XCTAssertTrue(signed.isEmpty)
        XCTAssertTrue(vault.isUnlocked, "Cancelling does not lock Vault")
    }

    func testEscapeInUnlockedSignInPasswordModeClearsTextThenCancels() async throws {
        let harness = try ceremony(keys: [key("GitHub")], verify: pendingTouchID())
        let vault = try XCTUnwrap(harness.controller.vault)
        try await wait("Touch ID is asked") { harness.controller.activeApproval?.mode == .biometric && harness.controller.usingPasskey }
        harness.controller.passkeyPassword()
        try await wait("Password mode active") { harness.controller.activeApproval?.mode == .password }
        harness.controller.activeApproval?.password = "typed"
        harness.controller.passkeyEscape()
        XCTAssertEqual(harness.controller.activeApproval?.password, "", "First Escape clears non-empty text")
        XCTAssertNotNil(harness.controller.passkeyPanel.window, "Panel stays open after clearing text")
        harness.controller.passkeyEscape()
        let answer = try await reply(harness)
        XCTAssertEqual(answer["error"] as? String, "NotAllowedError", "Second Escape cancels")
        XCTAssertTrue(signed.isEmpty)
        XCTAssertTrue(vault.isUnlocked)
    }

    func testCancellingTouchIDInUnlockedSignInFallsBackToPassword() async throws {
        let github = key("GitHub")
        let harness = try ceremony(keys: [github], verify: pendingTouchID())
        try await wait("Touch ID is asked") { harness.controller.activeApproval?.mode == .biometric && harness.controller.usingPasskey }
        // Cancelling or detaching the Touch ID control ends the biometric approval.
        harness.controller.activeApproval?.cancel()
        try await verifyWithPassword(harness)
        try await wait("The password signs") { signed == [github.id] }
        XCTAssertNil(harness.controller.message, "No \"could not confirm\" failure")
        let answer = try await reply(harness)
        XCTAssertEqual(answer["status"] as? String, "ok")
    }

    func testTimeoutFailureKeepsPanelOpenWithErrorAndIdentityChoicesAndRetry() async throws {
        let work = key("work"), personal = key("personal")
        var allowTouchID = false
        let harness = try ceremony(keys: [work, personal], lifetime: .milliseconds(100), verify: { password in
            if password == nil, allowTouchID { return true }
            try? await Task.sleep(for: .seconds(30))
            return false
        })
        try await wait("Panel lists both identities") { harness.controller.browserPasskeys.count == 2 && harness.controller.passkeyPanel.visible }
        let panelWindow = try XCTUnwrap(harness.controller.passkeyPanel.window)
        harness.controller.choosePasskey(personal)
        try await wait("Timeout fails with error while keeping panel and choices") {
            harness.controller.message != nil && !harness.controller.usingPasskey
        }
        XCTAssertTrue(harness.controller.passkeyPanel.window === panelWindow)
        XCTAssertEqual(harness.controller.selectedPasskey?.id, personal.id)
        XCTAssertEqual(harness.controller.browserPasskeys.map(\.id), [work.id, personal.id])
        // Retry starts cleanly on Touch ID again and signs.
        harness.controller.authenticationLifetime = .seconds(30)
        allowTouchID = true
        harness.controller.retryPasskey()
        try await wait("Retry signs the selected passkey") { signed == [personal.id] }
        let answer = try await reply(harness)
        XCTAssertEqual(answer["status"] as? String, "ok")
    }

    func testUseMasterPasswordWhenCreatingWhileUnlocked() async throws {
        let harness = try ceremony(mode: "passkey-create", url: "https://example.com/signup", verify: pendingTouchID())
        try await wait("The create window opens") { harness.controller.browserRequest?.creating == true && !self.windows.isEmpty }
        harness.controller.usePasskey(choice: nil)
        try await wait("Touch ID is asked") { harness.controller.activeApproval?.mode == .biometric }
        harness.controller.passkeyPassword()
        try await verifyWithPassword(harness)
        try await wait("The password creates the passkey") { created == 1 }
        let answer = try await reply(harness)
        XCTAssertEqual(answer["status"] as? String, "ok")
    }

    func testCancellingTouchIDWhenCreatingWhileUnlockedFallsBackToPassword() async throws {
        let harness = try ceremony(mode: "passkey-create", url: "https://example.com/signup", verify: pendingTouchID())
        try await wait("The create window opens") { harness.controller.browserRequest?.creating == true && !self.windows.isEmpty }
        harness.controller.usePasskey(choice: nil)
        try await wait("Touch ID is asked") { harness.controller.activeApproval?.mode == .biometric }
        harness.controller.activeApproval?.cancel()
        try await verifyWithPassword(harness)
        try await wait("The password creates the passkey") { created == 1 }
        XCTAssertNil(harness.controller.message)
        let answer = try await reply(harness)
        XCTAssertEqual(answer["status"] as? String, "ok")
    }

    func testEscapeWhenCreatingWhileUnlockedCancelsDirectlyFromBiometric() async throws {
        let harness = try ceremony(mode: "passkey-create", url: "https://example.com/signup", verify: pendingTouchID())
        let vault = try XCTUnwrap(harness.controller.vault)
        try await wait("The create window opens") { harness.controller.browserRequest?.creating == true && !self.windows.isEmpty }
        harness.controller.usePasskey(choice: nil)
        try await wait("Touch ID is asked") { harness.controller.activeApproval?.mode == .biometric }
        harness.controller.passkeyEscape()
        let answer = try await reply(harness)
        XCTAssertEqual(answer["status"] as? String, "error")
        XCTAssertEqual(answer["error"] as? String, "NotAllowedError")
        XCTAssertEqual(created, 0)
        XCTAssertTrue(vault.isUnlocked)
    }

    func testEscapeInPasswordModeClearsPasswordBeforeCancelling() async throws {
        let harness = try ceremony(mode: "passkey-create", url: "https://example.com/signup", verify: pendingTouchID())
        let vault = try XCTUnwrap(harness.controller.vault)
        try await wait("The create window opens") { harness.controller.browserRequest?.creating == true && !self.windows.isEmpty }
        let window = try XCTUnwrap(windows.last)
        harness.controller.usePasskey(choice: nil)
        try await wait("Touch ID is asked") { harness.controller.activeApproval?.mode == .biometric }
        harness.controller.passkeyPassword()
        try await wait("Master password takes over") { harness.controller.activeApproval?.mode == .password }
        harness.controller.activeApproval?.password = "typed-secret"
        let revisionBefore = harness.controller.passkeyPasswordRevision
        let escape = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
            timestamp: 0, windowNumber: window.windowNumber, context: nil,
            characters: "\u{1b}", charactersIgnoringModifiers: "\u{1b}", isARepeat: false, keyCode: 53))
        let repeatEscape = try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
            timestamp: 0, windowNumber: window.windowNumber, context: nil,
            characters: "\u{1b}", charactersIgnoringModifiers: "\u{1b}", isARepeat: true, keyCode: 53))
        window.sendEvent(escape)
        XCTAssertEqual(harness.controller.activeApproval?.password, "")
        XCTAssertGreaterThan(harness.controller.passkeyPasswordRevision, revisionBefore)
        XCTAssertEqual(harness.controller.activeApproval?.mode, .password)
        window.sendEvent(repeatEscape)
        XCTAssertEqual(harness.controller.activeApproval?.mode, .password, "Holding Escape must not clear then cancel")
        window.sendEvent(escape)
        let answer = try await reply(harness)
        XCTAssertEqual(answer["status"] as? String, "error")
        XCTAssertEqual(answer["error"] as? String, "NotAllowedError")
        XCTAssertEqual(created, 0)
        XCTAssertTrue(vault.isUnlocked)
    }

    func testVerifyViewsRenderBiometricAndPasswordModes() async throws {
        let vault = VaultDemo.session(unlocked: true)
        let input = Pipe(), output = Pipe()
        pipes += [input, output]
        let integration = ConnectedAppRegistry.enabledFixture()
        let controller = ChromeFillController(connection: integration.fixtureConnection, registry: integration,
            input: input.fileHandleForReading, output: output.fileHandleForWriting,
            vault: vault, noteActivity: {}, presentWindow: { _ in }) {}
        defer { controller.finish() }
        controller.demoConn(VaultPasskeyRequest(mode: "passkey-create", url: "https://example.com/signup", options: Self.createOptions))
        controller.usingPasskey = true

        // Conn passkey creation verification (ChromeFillView)
        controller.showPasskeyDemoApproval(biometric: true)
        let createBioLight = try await renderConnFixture(ChromeFillView(controller: controller, fixtureFingerprint: true),
                                              width: ChromeFillView.width, label: "create-verify-light", appearance: .aqua)
        XCTAssertFalse(createBioLight.hasPasswordField, "Biometric creation verification does not show password field")
        _ = try await renderConnFixture(ChromeFillView(controller: controller, fixtureFingerprint: true),
                             width: ChromeFillView.width, label: "create-verify-dark", appearance: .darkAqua)

        controller.showPasskeyDemoApproval(biometric: false)
        let createPwLight = try await renderConnFixture(ChromeFillView(controller: controller, fixtureFingerprint: true),
                                             width: ChromeFillView.width, label: "create-verify-password-light", appearance: .aqua)
        XCTAssertTrue(createPwLight.hasPasswordField, "Password creation verification embeds a secure password field")
        XCTAssertNotEqual(createBioLight.png, createPwLight.png)
        _ = try await renderConnFixture(ChromeFillView(controller: controller, fixtureFingerprint: true),
                             width: ChromeFillView.width, label: "create-verify-password-dark", appearance: .darkAqua)

        // Conn passkey sign-in verification (ChromePasskeyView)
        controller.demoConn(VaultPasskeyRequest(mode: "passkey-get", url: "https://example.com/login", options: Self.getOptions))
        controller.usingPasskey = true
        if let item = vault.items.first {
            let key = VaultDemo.passkey(item)
            controller.browserPasskeys = [key]
            controller.selectedPasskey = key
        }
        controller.showPasskeyDemoApproval(biometric: true)
        let signInBioView = ChromePasskeyView(controller: controller, panel: controller.passkeyPanel, fixtureFingerprint: true)
        let signInBioLight = try await renderConnFixture(signInBioView, width: ChromePasskeyView.width,
                                              label: "signin-verify-light", appearance: .aqua)
        XCTAssertFalse(signInBioLight.hasPasswordField, "Biometric sign-in verification does not show password field")
        _ = try await renderConnFixture(signInBioView, width: ChromePasskeyView.width,
                             label: "signin-verify-dark", appearance: .darkAqua)

        controller.showPasskeyDemoApproval(biometric: false)
        let signInPwView = ChromePasskeyView(controller: controller, panel: controller.passkeyPanel, fixtureFingerprint: true)
        let signInPwLight = try await renderConnFixture(signInPwView, width: ChromePasskeyView.width,
                                             label: "signin-verify-password-light", appearance: .aqua)
        XCTAssertTrue(signInPwLight.hasPasswordField, "Password sign-in verification embeds a secure password field")
        XCTAssertNotEqual(signInBioLight.png, signInPwLight.png)
        _ = try await renderConnFixture(signInPwView, width: ChromePasskeyView.width,
                             label: "signin-verify-password-dark", appearance: .darkAqua)
    }
}

extension XCTestCase {
    @MainActor func renderConnFixture<V: View>(_ view: V, width: CGFloat, label: String, appearance: NSAppearance.Name) async throws -> (hasPasswordField: Bool, png: Data) {
        func hasSubview<T: NSView>(of type: T.Type, in view: NSView?) -> Bool {
            guard let view else { return false }
            if view is T { return true }
            return view.subviews.contains { hasSubview(of: type, in: $0) }
        }
        let host = NSHostingView(rootView: view)
        host.appearance = NSAppearance(named: appearance)
        let size = host.fittingSize
        XCTAssertEqual(size.width, width, accuracy: 1)
        XCTAssertGreaterThan(size.height, 140)
        host.frame = NSRect(origin: .zero, size: size)
        let rect = NSRect(origin: NSPoint(x: -10_000, y: -10_000), size: size)
        let window = NSPanel(contentRect: rect, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: appearance)
        window.alphaValue = 0
        window.contentView = host
        window.orderBack(nil)
        defer { window.orderOut(nil) }
        host.layoutSubtreeIfNeeded()
        try await Task.sleep(for: .milliseconds(25))
        let rep = try XCTUnwrap(host.bitmapImageRepForCachingDisplay(in: host.bounds))
        host.cacheDisplay(in: host.bounds, to: rep)
        let png = try XCTUnwrap(rep.representation(using: .png, properties: [:]))
        XCTAssertGreaterThan(png.count, 1000)
        let attachment = XCTAttachment(data: png, uniformTypeIdentifier: "public.png")
        attachment.name = label
        attachment.lifetime = .keepAlways
        add(attachment)
        return (hasSubview(of: NSSecureTextField.self, in: host), png)
    }
}
