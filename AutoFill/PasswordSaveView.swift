import SwiftUI
import DesignKit
import VaultCore

struct PasswordSaveView: View {
    @Bindable var vault: VaultSession
    let request: PasswordSaveRequest
    let save: (PasswordSaveChoice, Bool) -> Void
    let cancel: () -> Void
    @State private var password = ""
    @State private var outcome: VaultSession.SyncOutcome?
    @State private var search = ""
    @State private var selectingExisting = false
    @State private var selected: (name: String, choice: PasswordSaveChoice)?
    @State private var privacy = AutoFillPrivacy()

    private var matches: [VaultItem] { vault.items.filter { request.matches($0) } }

    private var readiness: PasswordSave.Readiness {
        PasswordSave.readiness(of: vault, outcome: outcome)
    }

    private func refresh() async {
        outcome = nil
        vault.error = nil
        let result = await vault.sync()
        if !Task.isCancelled { outcome = result }
    }

    var body: some View {
        AutoFillScreen(title: "Save password", cancel: cancel, covered: privacy.covered) {
            Group {
                if vault.cache == nil {
                    AutoFillMessage("Open Vault and sign in before saving a password.", icon: .key)
                } else if !vault.isUnlocked {
                    AutoFillUnlock(biometricEnabled: vault.biometricEnabled, password: $password,
                                   unlockWithBiometrics: { Task { await vault.unlock() } },
                                   unlockWithPassword: {
                                       let submitted = password; password = ""
                                       Task { await vault.unlock(password: submitted) }
                                   })
                } else {
                    KitGroup("Password from Safari") {
                        KitFieldRow("Website", value: (try? request.website) ?? "", copyable: false)
                        KitFieldRow("Username", value: request.username, copyable: false)
                        KitFieldRow("Password", value: "••••••••", copyable: false)
                    }
                    switch readiness {
                    case .ready:
                        let revision = vault.accessRevision
                        if matches.isEmpty {
                            KitGroup(footer: "Creates a personal login in your vault.") {
                                KitActionRow("Save new login", icon: .plus) { save(.init(accessRevision: revision), false) }
                                    .disabled(vault.passwordSaveNeedsReview)
                            }
                        } else {
                            KitGroup("Update existing login", footer: "Only the password changes. The previous password stays in this item's encrypted history.") {
                                ForEach(matches) { item in
                                    AutoFillRow(title: item.name,
                                                detail: ExactPassword.equal(item.password, request.password) ? "Already saved · Done" : "Update password") {
                                        save(.init(accessRevision: revision, item: item), false)
                                    }
                                    .disabled(vault.passwordSaveNeedsReview)
                                }
                            }
                        }
                        KitGroup {
                            KitActionRow("Update another login…", icon: .edit) { selectingExisting.toggle() }
                            if selectingExisting {
                                KitSearchField(text: $search, prompt: "Search existing logins")
                                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                                    .padding(.horizontal, Kit.rowInset).padding(.vertical, 8)
                                ForEach(PasswordSave.updateTargets(in: vault.items, search: search)) { item in
                                    AutoFillRow(title: item.name, detail: item.username) {
                                        selected = (item.name, .init(accessRevision: revision, item: item))
                                    }
                                    .disabled(vault.passwordSaveNeedsReview)
                                }
                            }
                        }
                    case .waiting:
                        if !vault.busy { AutoFillProgress("Syncing…") }
                    case .retry(let issue):
                        KitGroup {
                            if let issue, vault.error != issue.message {
                                KitNotice(issue.message, tone: .error)
                            } else if issue == nil && vault.error == nil {
                                KitNotice("Sync was interrupted. Sync again before saving this password.", tone: .warning)
                            }
                            KitActionRow("Retry Sync", icon: .sync) { Task { await refresh() } }
                        }
                    }
                }
                if vault.passwordSaveNeedsReview {
                    if vault.isUnlocked {
                        KitGroup { KitActionRow("Check saved password", icon: .check) { Task { await vault.recheckPasswordSave(request) } } }
                    } else {
                        AutoFillMessage("Unlock online to refresh and check whether this password was saved.", icon: .warning)
                    }
                }
                if vault.busy { AutoFillProgress("Working…") }
                if let error = vault.error { AutoFillError(error) }
            }
            .disabled(vault.busy)
        }
        .confirmationDialog("Update \(selected?.name ?? "this login")?", isPresented: Binding(
            get: { selected != nil }, set: { if !$0 { selected = nil } }), titleVisibility: .visible) {
            if let selected, readiness == .ready {
                Button("Update this login") { save(selected.choice, true); self.selected = nil }
            }
            Button("Cancel", role: .cancel) { selected = nil }
        } message: {
            Text("Replace its username and password with the values shown above and add this website. Its notes, verification code and passkeys stay unchanged.")
        }
        .task(id: vault.isUnlocked && !vault.isUnlocking) {
            if vault.isUnlocked && !vault.isUnlocking { await refresh() }
        }
        .onChange(of: vault.accessRevision) { selected = nil }
        .onChange(of: vault.isUnlocked, initial: true) { _, unlocked in
            if unlocked { privacy.didUnlock() } else { outcome = nil }
        }
        .onReceive(NotificationCenter.default.publisher(for: .NSExtensionHostWillResignActive)) { _ in privacy.willResignActive() }
        .onReceive(NotificationCenter.default.publisher(for: .NSExtensionHostDidBecomeActive)) { _ in privacy.didBecomeActive() }
        .onReceive(NotificationCenter.default.publisher(for: .NSExtensionHostDidEnterBackground)) { _ in
            privacy.didEnterBackground(); password = ""; vault.lock(); cancel()
        }
        .privacySensitive()
    }
}
