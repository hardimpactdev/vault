import SwiftUI
import DesignKit
import VaultCore

struct PasskeyAutoFillView: View {
    @Bindable var vault: VaultSession
    let request: PasskeyRequest
    let services: [String]?
    let fill: (String) -> Void
    let fillPassword: (VaultItem) -> Void
    let cancel: () -> Void
    @State private var password = ""
    @State private var privacy = AutoFillPrivacy()
    @State private var attemptedPasswordContinuation = false

    /// The same filter as before; the section shows only when it has rows.
    private func passwords(_ services: [String]) -> [VaultItem] {
        vault.items.filter {
            !$0.requiresMasterPassword && $0.username != nil && $0.password != nil &&
            DomainMatcher.matches($0, services: services)
        }
    }

    var body: some View {
        AutoFillScreen(title: services == nil ? "Passkeys" : "Vault", cancel: cancel, covered: privacy.covered) {
            if vault.cache == nil {
                AutoFillMessage("Open Vault first", detail: "Sign in and sync your vault before using passkeys.", icon: .key)
            } else if !vault.isUnlocked {
                AutoFillUnlock(biometricEnabled: vault.biometricEnabled, password: $password, busy: vault.busy, error: vault.error,
                               unlockWithBiometrics: { Task { await vault.unlock() } },
                               unlockWithPassword: {
                                   let submitted = password; password = ""
                                   Task { await vault.unlock(password: submitted) }
                               })
            } else {
                Text(verbatim: request.rpID).font(.kitDetail).foregroundStyle(.secondary)
                    .padding(.horizontal, Kit.rowInset)
                if vault.busy || vault.isSyncing { AutoFillProgress("Preparing passkey…") }
                if let issue = vault.syncIssue { KitGroup { KitNotice(issue.message, tone: .warning) } }
                if let error = vault.error { AutoFillError(error) }
                if !vault.busy && !vault.isSyncing && vault.passkeys.isEmpty {
                    AutoFillMessage("No supported passkey found",
                                    detail: "Sync in Vault and try again. Organization items, password-reprompt items, and legacy passkeys requiring counter updates are not supported yet.",
                                    icon: .key)
                }
                if !vault.passkeys.isEmpty {
                    KitGroup("Passkeys") {
                        ForEach(vault.passkeys) { passkey in
                            AutoFillRow(title: passkey.title, detail: passkey.info.userNameForUi) { fill(passkey.id) }
                                .disabled(vault.busy)
                        }
                    }
                }
                if let services {
                    let items = passwords(services)
                    if !items.isEmpty {
                        KitGroup("Passwords") {
                            ForEach(items) { item in
                                AutoFillRow(title: item.name, detail: item.username) { fillPassword(item) }
                                    .disabled(vault.busy)
                            }
                        }
                    }
                }
            }
        }
        .task(id: vault.isUnlocked && !vault.isUnlocking) {
            guard vault.isUnlocked && !vault.isUnlocking else { return }
            if !attemptedPasswordContinuation, let services,
               let item = RecentPasswordSelection.continuation(in: vault.items, services: services, oneTimeCode: false) {
                attemptedPasswordContinuation = true
                fillPassword(item)
                return
            }
            await vault.loadAutoFillPasskeys(for: request)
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
