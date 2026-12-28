import LocalAuthentication

/// The name of this device's biometric unlock, for labels: "Face ID" on an iPad Pro, "Touch ID"
/// on a Mac or an iPad Air. Nil when the device has none or it is not set up.
public enum Biometry {
    public static let name: String? = {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return nil }
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        case .opticID: return "Optic ID"
        default: return nil
        }
    }()
    /// The label when a device has none yet, so a setting can still be read.
    public static var label: String { name ?? "Face ID" }
    /// The system symbol that goes with `label`.
    public static var symbol: String {
        switch label { case "Touch ID": "touchid"; case "Optic ID": "opticid"; default: "faceid" }
    }
}
