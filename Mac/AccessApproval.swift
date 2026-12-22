import LocalAuthentication

/// Touch ID for one approval that does not unlock Vault, such as letting an app sign with an SSH key.
enum AccessApproval {
    /// `reason` completes the system prompt "Vault is trying to …".
    static func biometric(reason: String) async -> Bool {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        let approved = (try? await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)) ?? false
        context.invalidate()
        return approved
    }
}
