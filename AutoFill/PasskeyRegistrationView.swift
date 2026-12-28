import SwiftUI
import DesignKit
import VaultCore

struct PasskeyRegistrationView: View {
    @Bindable var vault: VaultSession
    let request: PasskeyRegistrationRequest
    let create: (PasskeySaveChoice?) -> Void
    let cancel: () -> Void
    @State private var password = ""
    @State private var privacy = AutoFillPrivacy()

    var body: some View {
        AutoFillScreen(title: "Passkey", cancel: cancel, covered: privacy.covered) {
            Group {
                if vault.cache == nil {
                    AutoFillMessage("Open Vault and sign in before creating a passkey.", icon: .key)
                } else if !vault.isUnlocked {
                    AutoFillUnlock(biometricEnabled: vault.biometricEnabled, password: $password,
                                   unlockWithBiometrics: { Task { await vault.unlock() } },
                                   unlockWithPassword: {
                                       let submitted = password; password = ""
                                       Task { await vault.unlock(password: submitted) }
                                   })
                } else {
                    KitGroup("Create passkey") {
                        PasskeySaveView(vault: vault, request: request, save: create)
                    }
                }
                if vault.busy { AutoFillProgress("Working…") }
                if let error = vault.error { AutoFillError(error) }
            }
            .disabled(vault.busy)
        }
        .onChange(of: vault.isUnlocked, initial: true) { _, unlocked in if unlocked { privacy.didUnlock() } }
        .onReceive(NotificationCenter.default.publisher(for: .NSExtensionHostWillResignActive)) { _ in privacy.willResignActive() }
        .onReceive(NotificationCenter.default.publisher(for: .NSExtensionHostDidBecomeActive)) { _ in privacy.didBecomeActive() }
        .onReceive(NotificationCenter.default.publisher(for: .NSExtensionHostDidEnterBackground)) { _ in
            privacy.didEnterBackground(); password = ""; vault.lock()
        }
        .privacySensitive()
    }
}
