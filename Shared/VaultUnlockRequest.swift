import Foundation
import LocalAuthentication
#if os(macOS)
import os
#endif

/// One visible request owns this context and its right to publish an unlock.
/// Validity is checked on MainActor after every suspension, before state changes.
@MainActor final class VaultUnlockRequest {
    let context: LAContext
    private var valid = true
    var evaluationChanged: (Bool) -> Void = { _ in }
    func setEvaluating(_ active: Bool) { if isValid { evaluationChanged(active) } }
    var onInvalidated: () -> Void = {}
    var validate: () -> Bool = { true }
    var isValid: Bool { valid && validate() }

    #if os(macOS)
    // Publish at the key read itself. EOF can reach MainActor before the
    // detached reader's result does. A failed attempt cannot approve a retry.
    private nonisolated let authenticated = OSAllocatedUnfairLock(initialState: false)
    nonisolated func markAuthenticated() { authenticated.withLock { $0 = true } }
    func endAuthenticationAttempt() { authenticated.withLock { $0 = false } }

    var isChromeUnlock = false
    private(set) var continuesWithoutBrowser = false

    func endPresentation() {
        guard isChromeUnlock, valid, authenticated.withLock({ $0 }) else { return }
        continuesWithoutBrowser = true
        // Drop only the presentation checks. invalidate() and the session's
        // generation, account and revocation checks still stop this unlock.
        validate = { true }
    }
    #endif

    init(context: LAContext = LAContext()) {
        self.context = context
        context.localizedFallbackTitle = ""
    }

    func invalidate() {
        guard valid else { return }
        valid = false; context.invalidate(); evaluationChanged(false); onInvalidated()
    }
}

/// LAContext supports an off-main protected Keychain read and concurrent invalidate().
/// The request serializes evaluations; this box only crosses the synchronous read boundary.
struct VaultAuthenticationContext: @unchecked Sendable {
    let value: LAContext?
}
