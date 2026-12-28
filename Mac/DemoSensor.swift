#if DEBUG
import VaultCore
import AppKit
import LocalAuthentication
import os

/// Debug builds only: one log line per authentication surface and mode, so a VM
/// script can tell the Touch ID row from the password field without pixels.
/// Lines go to the unified log (subsystem com.nckrtl.vault, category debug-auth)
/// and to stderr (`open --stderr`).
enum DebugAuthLog {
    private static let log = Logger(subsystem: "com.nckrtl.vault", category: "debug-auth")
    static func note(_ line: String) {
        log.notice("\(line, privacy: .private)")
        FileHandle.standardError.write(Data("debug-auth: \(line)\n".utf8))
    }
}

/// Debug builds only. build-vm has no Touch ID sensor, so every prompt there shows
/// the master password and Touch ID paths are never exercised. With
/// `VAULT_UI_DEMO=1 VAULT_DEMO_SENSOR=waiting` the fixture behaves like a Mac
/// whose sensor nobody touches: `canAuthenticate` answers true and an evaluation
/// stays pending until its context is invalidated (cancel, lifetime, lock). It
/// never reports success. Only the evaluate step of the real Keychain read is
/// replaced; every caller above it is production code.
enum DemoSensor {
    @MainActor static var waiting: Bool { VaultDemo.enabled && ProcessInfo.processInfo.environment["VAULT_DEMO_SENSOR"] == "waiting" }

    static func canAuthenticate(_ context: LAContext) -> Bool { true }

    /// Stand-in for `VaultSession.readUnlockKey`.
    static let readUnlockKey: @Sendable (LAContext?, String, @Sendable (Bool) -> Void) throws -> String? = { context, reason, evaluation in
        try VaultKeychain.read("unlockKey", biometric: true, reason: reason, context: context,
                               evaluationChanged: evaluation, evaluate: DemoSensor.evaluate)
    }

    /// Waits like an untouched sensor. Ends only when the context is invalidated.
    static func evaluate(_ context: LAContext, policy: LAPolicy, reason: String) throws {
        let isActive = { MainActor.assumeIsolated { NSApp?.isActive ?? false } }
        let active = Thread.isMainThread ? isActive() : DispatchQueue.main.sync(execute: isActive)
        DebugAuthLog.note("sensor evaluate start appActive=\(active)")
        let started = Date()
        while true {
            var error: NSError?
            _ = context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
            if error?.code == LAError.invalidContext.rawValue { break }
            Thread.sleep(forTimeInterval: 0.1)
        }
        DebugAuthLog.note("sensor evaluate end after=\(Int(Date().timeIntervalSince(started)))s (context invalidated)")
        throw LAError(.systemCancel)
    }
}
#endif
