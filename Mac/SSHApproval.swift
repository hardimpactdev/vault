import Foundation
import LocalAuthentication
import Observation
import VaultCore

/// A single SSH authorization, including password retry and an independent deadline.
/// Apple exposes evaluation start/end, not finger-contact or scan-start events.
@MainActor @Observable final class SSHApproval {
    enum Mode { case biometric, password }
    let request: VaultUnlockRequest
    private(set) var mode: Mode
    private(set) var authenticating = false
    private(set) var working = false
    private(set) var timedOut = false
    private(set) var result: Bool?
    var password = ""
    private(set) var error: String?
    @ObservationIgnored private var attempt: Task<Void, Never>?
    @ObservationIgnored private var timer: Task<Void, Never>?
    @ObservationIgnored private var answer: CheckedContinuation<Bool, Never>?
    @ObservationIgnored private let authorize: (String?, VaultUnlockRequest) async -> Bool
    @ObservationIgnored private let revoke: (VaultUnlockRequest) -> Void
    @ObservationIgnored private let deadline: ContinuousClock.Instant
    @ObservationIgnored private var started = false
    #if DEBUG
    /// Debug builds: the surface that shows this approval. Setting it logs the
    /// mode shown, and every later change, for VM scripts (`DebugAuthLog`).
    @ObservationIgnored var debugSurface: String? { didSet { debugNote("shown") } }
    private func debugNote(_ event: String) {
        guard let debugSurface else { return }
        DebugAuthLog.note("approval surface=\(debugSurface) mode=\(mode == .biometric ? "touch-id" : "password") \(event)")
    }
    #endif

    init(request: VaultUnlockRequest = VaultUnlockRequest(), biometric: Bool,
         lifetime: Duration = .seconds(55),
         authorize: @escaping (String?, VaultUnlockRequest) async -> Bool,
         revoke: @escaping (VaultUnlockRequest) -> Void) {
        self.request = request; self.mode = biometric ? .biometric : .password
        self.authorize = authorize; self.revoke = revoke
        deadline = .now.advanced(by: lifetime)
        request.evaluationChanged = { [weak self] active in
            guard let self, result == nil, mode == .biometric else { return }
            authenticating = active
        }
        request.onInvalidated = { [weak self] in self?.cancel() }
        let validate = request.validate
        request.validate = { [weak self] in
            guard let self else { return false }
            return ContinuousClock.now < self.deadline && validate()
        }
    }

    func run() async -> Bool {
        if let result { return result }
        guard request.isValid, !Task.isCancelled else { cancel(); return false }
        timer = Task { [weak self, deadline] in
            do { try await ContinuousClock().sleep(until: deadline) } catch { return }
            self?.timedOut = true
            self?.cancel()
        }
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if let result { continuation.resume(returning: result) }
                else { answer = continuation }
            }
        } onCancel: { Task { @MainActor [weak self] in self?.cancel() } }
    }

    /// Called only once the real Apple view is attached to the visible window.
    func attached() {
        guard mode == .biometric, !started else { return }
        started = true
        begin(password: nil)
    }

    func submitPassword() {
        let submitted = password
        password = ""
        guard mode == .password, !submitted.isEmpty else { return }
        begin(password: submitted)
    }

    private func begin(password: String?) {
        guard !working, result == nil, request.isValid else { return }
        working = true; error = nil
        attempt = Task { [weak self] in
            guard let self else { return }
            let allowed = await authorize(password, request)
            guard result == nil else { return }
            authenticating = false; working = false
            guard request.isValid, !Task.isCancelled else { cancel(); return }
            if allowed { finish(true) }
            else {
                // Unavailable/enrollment-invalid/locked-out biometrics recover in place.
                // The system control owns retries during its active evaluation.
                mode = .password
                #if DEBUG
                debugNote("fell back after \(password == nil ? "Touch ID ended" : "wrong password")")
                #endif
                self.password = ""
                error = password == nil ? nil : "Master password could not be verified. Try again."
            }
        }
    }

    func cancel() {
        guard result == nil else { return }
        // The panel can disappear before the browser socket reports EOF.
        request.endPresentation()
        finish(false)
        guard !request.continuesWithoutBrowser else { return }
        request.invalidate()
        revoke(request)
    }

    private func finish(_ allowed: Bool) {
        guard result == nil else { return }
        result = allowed; password = ""; authenticating = false; working = false
        #if DEBUG
        debugNote(allowed ? "allowed" : "ended")
        #endif
        timer?.cancel(); timer = nil
        if !request.continuesWithoutBrowser { attempt?.cancel() }
        attempt = nil
        request.context.invalidate()
        answer?.resume(returning: allowed); answer = nil
    }
}
