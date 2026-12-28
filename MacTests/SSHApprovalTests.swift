import XCTest
import LocalAuthentication
import AppKit
import LocalAuthenticationEmbeddedUI
@testable import Vault
@testable import VaultCore

@MainActor final class SSHApprovalTests: XCTestCase {
    func testWaitsForAttachmentAndUsesRequestContext() async {
        let request = VaultUnlockRequest()
        var calls = 0
        let approval = SSHApproval(request: request, biometric: true, authorize: { password, received in
            XCTAssertNil(password); XCTAssertTrue(received === request)
            calls += 1; return true
        }, revoke: { _ in XCTFail("Successful approval revoked") })
        let result = Task { await approval.run() }
        await Task.yield()
        XCTAssertEqual(calls, 0)
        approval.attached(); approval.attached()
        let allowed = await result.value
        XCTAssertTrue(allowed); XCTAssertEqual(calls, 1)
        XCTAssertFalse(approval.authenticating)
    }

    func testUnattachedHostDoesNotCreateNativeAuthenticationControl() throws {
        let context = LAContext()
        let host = EmbeddedSSHAuthentication.AuthenticationHost(authenticationContext: context,
            attached: { XCTFail("An unattached control must not evaluate") })
        host.frame = NSRect(x: 0, y: 0, width: 30, height: 30)
        host.layoutSubtreeIfNeeded()
        XCTAssertTrue(host.subviews.isEmpty)
        host.dismantle()
    }

    func testCancellationAndDelayedBiometricSuccessStayDenied() async {
        var completion: CheckedContinuation<Bool, Never>?
        var revocations = 0
        let approval = SSHApproval(biometric: true, authorize: { _, request in
            request.setEvaluating(true)
            defer { request.setEvaluating(false) }
            return await withCheckedContinuation { completion = $0 }
        }, revoke: { _ in revocations += 1 })
        let result = Task { await approval.run() }
        approval.attached()
        while completion == nil { await Task.yield() }
        XCTAssertTrue(approval.authenticating)
        approval.password = "public-fixture"
        approval.cancel(); approval.cancel()
        let allowed = await result.value
        XCTAssertFalse(allowed); XCTAssertEqual(approval.password, ""); XCTAssertEqual(revocations, 1)
        completion?.resume(returning: true)
        await Task.yield()
        XCTAssertEqual(approval.result, false); XCTAssertFalse(approval.request.isValid)
    }

    func testTimeoutAndParentTaskCancellation() async {
        for parentCancellation in [false, true] {
            let approval = SSHApproval(biometric: true, lifetime: parentCancellation ? .seconds(5) : .milliseconds(10),
                                       authorize: { _, _ in XCTFail("Unattached request evaluated"); return true }, revoke: { _ in })
            let result = Task { await approval.run() }
            if parentCancellation { await Task.yield(); result.cancel() }
            let allowed = await result.value
            XCTAssertFalse(allowed); XCTAssertFalse(approval.request.isValid)
        }
    }

    func testFallbackIncorrectPasswordAndRetryClearInput() async {
        var attempts: [String?] = []
        let approval = SSHApproval(biometric: true, authorize: { password, _ in
            attempts.append(password)
            return password == "public-correct"
        }, revoke: { _ in })
        let result = Task { await approval.run() }
        approval.attached()
        while approval.mode != .password { await Task.yield() }
        XCTAssertNil(approval.error); XCTAssertFalse(approval.authenticating)
        approval.password = "public-wrong"; approval.submitPassword()
        XCTAssertEqual(approval.password, "")
        while approval.working { await Task.yield() }
        XCTAssertNotNil(approval.error); XCTAssertNil(approval.result)
        approval.password = "public-correct"; approval.submitPassword()
        let allowed = await result.value
        XCTAssertTrue(allowed); XCTAssertEqual(approval.password, "")
        XCTAssertEqual(attempts, [nil, "public-wrong", "public-correct"])
    }

    func testPanelRefusesReplacementAndCloseCancels() async {
        let panel = AccessRequestPanel()
        panel.present = { _ in }
        let first = SSHApproval(biometric: false, authorize: { _, _ in true }, revoke: { _ in })
        let second = SSHApproval(biometric: false, authorize: { _, _ in true }, revoke: { _ in })
        XCTAssertTrue(panel.show(.init(requester: .conn, title: "First"), approval: first))
        XCTAssertFalse(panel.show(.init(requester: .chrome, title: "Second"), approval: second))
        XCTAssertEqual(panel.request?.requester, .conn)
        first.password = "public-password"
        panel.close()
        XCTAssertEqual(first.result, false); XCTAssertEqual(first.password, ""); XCTAssertNil(panel.request)
    }

    func testClearPasswordActionKeepsRequestAndRefocusesSecureField() async throws {
        let (panel, approval, window) = try passwordPanel()
        defer { panel.close() }
        let field = try await secureField(in: window)
        approval.password = "public-fixture"
        // The trailing X calls this action. Move focus away, as a mouse or
        // accessibility press can, then verify the actual field editor returns.
        // SwiftUI virtual AX nodes are not enumerated by this unit-test host;
        // the actual button press requires a separate public-demo check.
        window.makeFirstResponder(nil)
        XCTAssertTrue(panel.clearPassword())
        try await waitUntil { field.currentEditor() != nil }
        XCTAssertEqual(approval.password, "")
        XCTAssertEqual(panel.passwordFocusRevision, 1)
        XCTAssertNil(approval.result); XCTAssertNotNil(panel.request)
        XCTAssertFalse(panel.clearPassword())
        XCTAssertEqual(panel.passwordFocusRevision, 1)
    }

    func testNativeEscapeWithSecureFocusClearsThenCancels() async throws {
        let (panel, approval, window) = try passwordPanel()
        defer { panel.close() }
        let field = try await secureField(in: window)
        approval.password = "public-fixture"
        XCTAssertTrue(window.makeFirstResponder(field))
        XCTAssertNotNil(field.currentEditor())
        window.sendEvent(try escapeKey(window))
        XCTAssertEqual(approval.password, "")
        XCTAssertNil(approval.result); XCTAssertNotNil(panel.request)
        try await waitUntil { field.currentEditor() != nil }
        window.sendEvent(try escapeKey(window, repeatKey: true))
        XCTAssertNil(approval.result, "Holding Escape must not clear then cancel")
        window.sendEvent(try escapeKey(window))
        XCTAssertEqual(approval.result, false); XCTAssertNil(panel.request)
    }

    func testCancelOperationUsesSameClearThenCancelAction() throws {
        let (panel, approval, window) = try passwordPanel()
        approval.password = "public-fixture"
        window.cancelOperation(nil)
        XCTAssertEqual(approval.password, ""); XCTAssertNil(approval.result)
        window.cancelOperation(nil)
        XCTAssertEqual(approval.result, false); XCTAssertNil(panel.request)
    }

    func testNativeCloseWithPasswordCancelsAndRejectsLateSuccess() async throws {
        var completion: CheckedContinuation<Bool, Never>?
        let panel = AccessRequestPanel()
        var window: NSWindow?
        panel.present = { window = $0 }
        let approval = SSHApproval(biometric: false, authorize: { _, _ in
            await withCheckedContinuation { completion = $0 }
        }, revoke: { _ in })
        panel.show(.init(requester: .conn, title: "Public request"), approval: approval)
        let native = try XCTUnwrap(window)
        let result = Task { await approval.run() }
        approval.password = "public-fixture"; approval.submitPassword()
        try await waitUntil { completion != nil }
        approval.password = "public-fixture-pending"
        XCTAssertFalse(panel.clearPassword(), "Input actions are disabled during authentication")
        native.performClose(nil)
        let allowed = await result.value
        XCTAssertFalse(allowed); XCTAssertEqual(approval.password, "")
        XCTAssertFalse(approval.request.isValid); XCTAssertNil(panel.request)
        completion?.resume(returning: true)
        await Task.yield()
        XCTAssertEqual(approval.result, false)
    }

    func testPopupHasNoTrafficLightsAndClosingCancels() throws {
        let (panel, approval, window) = try passwordPanel()
        for button in [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton] {
            XCTAssertNotEqual(window.standardWindowButton(button)?.isHidden, false, "The panel draws its own close control")
        }
        XCTAssertTrue(window.styleMask.contains(.closable), "Command-W and performClose still close the panel")
        approval.password = "public-fixture"
        window.performClose(nil)
        XCTAssertEqual(approval.result, false, "The close button cancels without clearing first")
        XCTAssertEqual(approval.password, ""); XCTAssertNil(panel.request)
    }

    private func passwordPanel() throws -> (AccessRequestPanel, SSHApproval, NSWindow) {
        let panel = AccessRequestPanel()
        var window: NSWindow?
        panel.present = { window = $0 }
        let approval = SSHApproval(biometric: false,
            authorize: { _, _ in XCTFail("Clearing must not authenticate"); return false }, revoke: { _ in })
        XCTAssertTrue(panel.show(.init(requester: .conn, title: "Public request"), approval: approval))
        return (panel, approval, try XCTUnwrap(window))
    }

    private func secureField(in window: NSWindow) async throws -> NSSecureTextField {
        func find(_ view: NSView?) -> NSSecureTextField? {
            guard let view else { return nil }
            if let field = view as? NSSecureTextField { return field }
            return view.subviews.lazy.compactMap { find($0) }.first
        }
        try await waitUntil { window.contentView?.layoutSubtreeIfNeeded(); return find(window.contentView) != nil }
        return try XCTUnwrap(find(window.contentView))
    }

    private func waitUntil(_ condition: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        while !condition(), ContinuousClock.now < deadline { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(condition(), "Timed out waiting for native fixture state")
    }

    private func escapeKey(_ window: NSWindow, repeatKey: Bool = false) throws -> NSEvent {
        try XCTUnwrap(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
            timestamp: 0, windowNumber: window.windowNumber, context: nil,
            characters: "\u{1b}", charactersIgnoringModifiers: "\u{1b}", isARepeat: repeatKey, keyCode: 53))
    }

    func testExpiredUnlocksNeverPresent() async {
        let agent = MacSSHAgent(), panel = AccessRequestPanel()
        agent.session = isolatedVaultSession(); agent.panel = panel
        panel.present = { _ in XCTFail("Invalid request presented") }
        let expired = await agent.handle(.init(id: 2, kind: "unlock", cipher_id: nil, process: "ssh", forwarding: false, remaining_ms: 0))
        XCTAssertFalse(expired)
    }

    func testTitlesAndUncertainTracePreserveMeaning() {
        var requester = AccessRequester(name: "Terminal", chain: ["claude.exe", "ssh"], destination: "vm", guessed: true)
        XCTAssertEqual(MacSSHAgent.title(requester: requester, key: nil), "Terminal wants to list your SSH keys")
        XCTAssertEqual(MacSSHAgent.title(requester: requester, key: "Development key"), "Terminal wants to sign with ‘Development key’")
        XCTAssertTrue(AccessRequestView.detail(requester)?.contains("claude.exe › ssh · vm") == true)
        XCTAssertTrue(AccessRequestView.detail(requester)?.contains("could not trace") == true)
        requester.guessed = false; requester.chain = []; requester.destination = nil
        XCTAssertNil(AccessRequestView.detail(requester))
        requester.forwarding = true
        XCTAssertEqual(MacSSHAgent.title(requester: requester, key: "Development key"), "Forwarded SSH wants to sign with ‘Development key’")
        XCTAssertEqual(MacSSHAgent.title(requester: requester, key: nil), "Forwarded SSH wants to unlock Vault")
        XCTAssertEqual(AccessRequestView.graceNote, "Allows SSH with this key for 1 minute")
    }

    /// The note and the space above it are the only difference, so the control keeps its natural size.
    func testGraceNoteOnlyAddsALineBelowTheControl() async throws {
        func height(note: Bool) async throws -> CGFloat {
            let panel = AccessRequestPanel()
            var window: NSWindow?
            panel.present = { window = $0 }
            panel.startsAuthentication = false
            let approval = SSHApproval(biometric: true, authorize: { _, _ in false }, revoke: { _ in })
            XCTAssertTrue(panel.show(.init(requester: .conn, title: "Public request", showsGraceNote: note), approval: approval))
            defer { panel.close() }
            let native = try XCTUnwrap(window)
            try await waitUntil { native.contentView?.layoutSubtreeIfNeeded(); return native.frame.height > 150 && native.frame.height != 200 }
            XCTAssertEqual(native.frame.width, 360)
            return native.frame.height
        }
        let plain = try await height(note: false), noted = try await height(note: true)
        XCTAssertEqual(noted - plain, 14 + 15, accuracy: 1.5)
        XCTAssertFalse(AccessRequestPanel.Request(requester: .conn, title: "").showsGraceNote)
    }

}
