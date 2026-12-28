import Foundation
#if DEBUG
import AppKit
#endif
import LocalAuthentication
import Observation
import VaultCore

/// Persistent desktop owner: the locked SwiftUI subtree can disappear before
/// VaultSession finishes its post-commit work. Only that owned transition survives.
///
/// Touch ID is the default whenever biometrics are enabled and the sensor can
/// evaluate. The master password appears only when Touch ID is impossible or the
/// user picked it in this presentation. A cancelled or failed evaluation that the
/// user did not choose, a busy vault and a blocking popup all return to Touch ID.
@MainActor @Observable final class DesktopUnlock {
    #if VAULT_STUDIO
    func prepareStudio(password: Bool, passwordError: Bool = false, unlocking: Bool = false, sensor: Bool = true,
                       waiting: Bool = false) {
        demoFingerprint = true
        // A VM has no sensor; Studio shows the layout of a Mac that has one,
        // unless the state is about a Mac without one.
        canAuthenticate = { _ in sensor }
        visible = true
        active = true
        if waiting {
            // A popup owns activation: the real blocked path holds the fingerprint.
            blocked = { true }
            approval = nil
            waitingForTouchID = true
            return
        }
        approval = SSHApproval(biometric: !password, authorize: { [weak self] password, request in
            guard let self else { return false }
            if passwordError && password == "public-fixture" { return false }
            if unlocking {
                // Hold a public fixture in the real pending-password presentation.
                try? await Task.sleep(for: .seconds(3600))
                return false
            }
            return await vault.unlock(password: password, request: request)
        }, revoke: { _ in })
        if passwordError || unlocking {
            approval?.password = "public-fixture"
            approval?.submitPassword()
        }
    }
    #endif
    let vault: VaultSession
    private(set) var approval: SSHApproval?
    /// Touch ID is the way to unlock, but a busy vault or a popup that owns
    /// activation holds it back. The fingerprint shows; no evaluation runs.
    private(set) var waitingForTouchID = false
    private(set) var visible = false
    private(set) var active = false
    private(set) var passwordFocusRevision = 0
    @ObservationIgnored var canAuthenticate: (LAContext) -> Bool = {
        $0.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }
    @ObservationIgnored var blocked: () -> Bool = { AccessRequestPanel.shared.request != nil || MacPopupWindow.ownsActivation }
    @ObservationIgnored var authorize: (VaultSession, String?, VaultUnlockRequest) async -> Bool = {
        await $0.unlock(password: $1, request: $2)
    }
    @ObservationIgnored var didUnlock: () -> Void
    @ObservationIgnored var record: (AccessOutcome) -> Void = { AccessHistory.shared.record(.vault, operation: .unlock, outcome: $0) }
    @ObservationIgnored var lifetime: Duration = .seconds(55)
    /// A Touch ID failure that ends sooner than this after it started counts as fast.
    @ObservationIgnored var fastFailureWindow: Duration = .seconds(2)
    #if DEBUG
    var demoFingerprint = false
    #endif
    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private var epoch = UUID()
    /// The user picked the password in this presentation.
    @ObservationIgnored private var passwordChosen = false
    /// Touch ID cannot work in this presentation: no sensor, lockout, or the fast-failure guard.
    @ObservationIgnored private var touchIDImpossible = false
    @ObservationIgnored private var fastFailures = 0
    @ObservationIgnored private var mounted = false
    @ObservationIgnored private var surfaceID: UUID?
    @ObservationIgnored private var account: Account?

    private struct Account: Equatable {
        let server: String, email: String, key: String, privateKey: String
        @MainActor init?(_ vault: VaultSession) {
            guard let cache = vault.cache else { return nil }
            server = cache.server; email = cache.email; key = cache.encryptedKey; privateKey = cache.encryptedPrivateKey
        }
    }

    init(vault: VaultSession, didUnlock: @escaping () -> Void = {}) {
        self.vault = vault; self.didUnlock = didUnlock
    }

    /// A real activation, or the first one after deactivation, is a new presentation.
    func activate(automatically: Bool) {
        if automatically { cancel() }
        if automatically || !active { beginPresentation() }
        active = true
        sessionChanged()
    }

    /// Lock starts listening once the surface is mounted, visible and active.
    func locked(active: Bool) {
        self.active = active
        beginPresentation()
        prepareIfNeeded()
    }

    func surfaceAppeared(id: UUID? = nil) {
        surfaceID = id; mounted = true; prepareIfNeeded()
    }
    func visibilityChanged(_ visible: Bool) {
        let wasVisible = self.visible
        self.visible = visible
        if visible {
            // The window shown again is a new presentation.
            if !wasVisible { beginPresentation() }
            prepareIfNeeded()
        } else if wasVisible {
            // An actual hide revokes the desktop's own unfinished presentation.
            // A browser unlock and a remount of the desktop view are independent.
            if let request = approval?.request, vault.isUnlocking, vault.ownsUnlockedSession(request) {
                vault.lock()
            }
            cancel()
        }
    }
    func surfaceDisappeared(id: UUID? = nil) {
        // A fading old subtree must not retire its replacement.
        guard surfaceID == id else { return }
        surfaceID = nil
        // Subtree presence is separate from actual native window visibility.
        // Account recovery can remount this child in the same visible window.
        mounted = false
        retireUnlessCommitted()
    }
    func deactivate() {
        active = false
        retireUnlessCommitted()
    }

    func sessionChanged() {
        if vault.isUnlocked { retireUnlessCommitted(); return }
        if account != nil, account != Account(vault) { cancel() }
        // One evaluation owns the sensor: a popup takes it over, and this
        // window waits on the fingerprint until the popup lets go.
        if blocked(), approval?.mode == .biometric { cancel() }
        if let approval, !approval.working {
            // Typing into an existing password field picks the password.
            if approval.mode == .password, !approval.password.isEmpty { passwordChosen = true }
            else if approval.timedOut, !vault.busy, !blocked() { cancel() }
        }
        prepareIfNeeded()
    }

    private func retireUnlessCommitted() {
        if let request = approval?.request, vault.ownsUnlockedSession(request) { return }
        cancel()
    }

    func cancel() {
        epoch = UUID(); waitingForTouchID = false
        let old = approval; approval = nil
        if let old, old.result == nil { record(.cancelled) }
        old?.cancel()
        if let request = old?.request {
            vault.cancelUnlock(request)
            vault.stopObservingLock(for: request)
        }
        task?.cancel(); task = nil
    }

    /// Reparenting can detach the native host without removing MacUnlock.
    /// Never leave that request listening on a context retired by the host.
    func authenticationDetached(_ approval: SSHApproval) {
        guard self.approval === approval, approval.result == nil,
              !vault.ownsUnlockedSession(approval.request) else { return }
        cancel()
        prepareIfNeeded()
    }

    /// The lock screen's own Touch ID attempt is open (no password was submitted).
    var listeningForTouchID: Bool { approval.map { $0.mode == .biometric && $0.result == nil } ?? false }

    /// Password mode offers Touch ID again while the sensor can evaluate.
    var canUseTouchID: Bool {
        guard let approval, approval.mode == .password, !approval.working, approval.result == nil,
              vault.biometricEnabled else { return false }
        return canAuthenticate(LAContext())
    }

    func useTouchID() {
        guard canUseTouchID else { return }
        beginPresentation()
        cancel()
        prepareIfNeeded()
    }

    /// "Use master password", Escape or the coordinator: the password for this presentation.
    func requirePassword() {
        passwordChosen = true
        cancel()
        prepareIfNeeded()
    }

    func handleEscape() {
        if !clearPassword() { requirePassword() }
    }
    @discardableResult func clearPassword() -> Bool {
        guard let approval, approval.mode == .password, !approval.working,
              approval.result == nil, !approval.password.isEmpty else { return false }
        passwordChosen = true
        approval.password = ""; passwordFocusRevision += 1
        return true
    }

    /// Lock, activation and the window shown again each start on Touch ID,
    /// even when the password was picked last time.
    private func beginPresentation() {
        passwordChosen = false; touchIDImpossible = false; fastFailures = 0
    }

    /// Touch ID that keeps ending at once by itself would restart forever, so
    /// three fast failures in a row fall back to the password for this
    /// presentation. Wrong fingers end slower and lead to lockout, where
    /// canAuthenticate is false.
    private func touchIDFailed(after started: ContinuousClock.Instant) {
        fastFailures = ContinuousClock.now - started < fastFailureWindow ? fastFailures + 1 : 0
        if fastFailures >= 3 { touchIDImpossible = true }
    }

    private func prepareIfNeeded() {
        guard mounted, visible, active, !vault.isUnlocked, approval == nil,
              let account = Account(vault) else { return }
        self.account = account
        let wantsTouchID = vault.biometricEnabled && !passwordChosen && !touchIDImpossible
        // Blocked or busy is not a password state. The fingerprint waits with no
        // context; sessionChanged starts it when the popup or the busy vault lets go.
        waitingForTouchID = wantsTouchID && (blocked() || vault.busy)
        #if DEBUG
        if waitingForTouchID {
            DebugAuthLog.note("lock-screen waiting-for-touch-id blocked=\(blocked()) busy=\(vault.busy) appActive=\(NSApp?.isActive ?? false)")
        }
        #endif
        guard !waitingForTouchID else { return }
        let token = epoch, request = VaultUnlockRequest()
        let biometric = wantsTouchID && canAuthenticate(request.context)
        // Disabled, no sensor or locked out: the password, until a new presentation
        // checks availability again. Never a render loop.
        if wantsTouchID && !biometric { touchIDImpossible = true }
        request.validate = { [weak self, weak request] in
            guard let self, let request else { return false }
            return epoch == token && self.account == Account(vault) &&
                ((mounted && visible && active) || vault.ownsUnlockedSession(request))
        }
        weak var current: SSHApproval?
        let approval = SSHApproval(request: request, biometric: biometric, lifetime: lifetime,
            authorize: { [weak self] password, request in
                guard let self else { return false }
                if password != nil { passwordChosen = true }
                guard request.isValid, !vault.isUnlocked else { return false }
                guard !blocked(), !vault.busy else {
                    // Not an evaluation: the fingerprint waits for the block to clear.
                    if password == nil, epoch == token { current?.cancel() }
                    return false
                }
                let started = ContinuousClock.now
                let allowed = await authorize(vault, password, request)
                if !allowed, password == nil, epoch == token, request.isValid {
                    // Cancel, systemCancel or a failed match that the user did not
                    // choose. Retire this context before SSHApproval turns to the
                    // password; the task below starts Touch ID on a fresh one.
                    touchIDFailed(after: started)
                    current?.cancel()
                }
                return allowed
            }, revoke: { [weak vault] request in vault?.cancelUnlock(request) })
        current = approval
        self.approval = approval
        #if DEBUG
        approval.debugSurface = "lock-screen appActive=\(NSApp?.isActive ?? false)"
        #endif
        vault.observeLock(for: request)
        task = Task { [weak self, weak approval] in
            guard let self, let approval else { return }
            let allowed = await approval.run()
            guard self.approval === approval, epoch == token else { return }
            let success = allowed && request.isValid && vault.isUnlocked
            vault.stopObservingLock(for: request)
            request.invalidate()
            record(success ? .allowed : .cancelled)
            if success { didUnlock() }
            else {
                task = nil
                if approval.timedOut {
                    // Keep the fingerprint mounted while the expired SDK attempt
                    // releases busy; replace it directly with its fresh context.
                    sessionChanged()
                } else {
                    // Only a choice or an impossible sensor leads to the password.
                    self.approval = nil
                    prepareIfNeeded()
                }
            }
        }
    }
}
