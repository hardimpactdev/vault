import SwiftUI
import DesignKit
import VaultCore

/// Settings on iPhone, in a sheet. The iPad shows the same groups as a page.
struct SettingsView: View {
    @Bindable var vault: VaultSession
    let lock: () -> Void
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        NavigationStack {
            ScrollView {
                SettingsGroups(vault: vault, lock: lock)
                    .frame(maxWidth: Kit.readableWidth, alignment: .leading)
                    .frame(maxWidth: .infinity)
                    .padding(.horizontal, Kit.columnMargin)
                    .padding(.top, Kit.columnMargin)
                    .padding(.bottom, 28)
            }
            #if DEBUG
            .defaultScrollAnchor(VaultDemo.enabled && VaultDemo.screen == "settings-bottom" ? .bottom : .top, for: .initialOffset)
            #endif
            .background(Color.kitContent)
            .disabled(vault.busy)
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
        .overlay {
            if scenePhase != .active && !VaultDemo.enabled { Rectangle().fill(.background).ignoresSafeArea() }
        }
        .vaultPrivate()
        .onChange(of: vault.cache == nil) { _, signedOut in if signedOut { dismiss() } }
    }
}

/// The settings groups: unlock, code suggestions and the account.
struct SettingsGroups: View {
    @Bindable var vault: VaultSession
    let lock: () -> Void
    @State private var confirmSignOut = false
    @State private var pendingPresented = false

    var body: some View {
        VStack(alignment: .leading, spacing: 22) { groups }
            .sheet(isPresented: $pendingPresented) { PendingChangesView(vault: vault) }
            .confirmationDialog("Sign out and remove this device's copy of your vault?", isPresented: $confirmSignOut,
                                titleVisibility: .visible) {
                Button("Sign Out", role: .destructive) { Task { await vault.signOut() } }
            } message: {
                Text("You need your server, email and master password to sign in again.")
            }
    }

    @ViewBuilder private var groups: some View {
        if let error = vault.error {
            KitGroup { KitNotice(error, tone: .error) }
        }


        if vault.isUnlocked {
            KitGroup("Unlock", footer: vault.biometricEnabled
                     ? "To fill passwords in other apps, turn on Vault in Settings › General › AutoFill & Passwords."
                     : "Unlock Vault and AutoFill with \(Biometry.label).") {
                KitRow("Unlock with \(Biometry.label)") {
                    KitSwitch("Unlock with \(Biometry.label)", isOn: Binding(
                        get: { vault.biometricEnabled },
                        set: { on in if on { Task { await vault.enableBiometrics() } } else { vault.disableBiometrics() } }))
                }
                if vault.biometricEnabled {
                    KitActionRow("Enable \(Biometry.label) again", icon: .sync) { Task { await vault.enableBiometrics() } }
                }
                KitActionRow("Lock Vault", icon: .lock, action: lock)
            }

            WebsiteIconSettings()
            KitGroup("Verification-code suggestions",
                     footer: "Only website domains and opaque item IDs are shared with iOS. Suggestions use the label Vault code.") {
                KitRow("Suggestions", detail: vault.autoFillIndexStatus) {
                    Button("Refresh") { Task { await vault.refreshCodeSuggestions() } }.buttonStyle(.kit)
                }
            }
        }

        KitGroup("Account") {
            KitRow("Server") { KitValue(vault.cache?.server ?? "Not connected") }
            KitRow("Email") { KitValue(vault.cache?.email ?? "Not signed in") }
            KitRow("Sync") { KitValue(vault.liveSyncConnected ? "Live" : vault.isUnlocked ? "Periodic" : "Paused") }
            if let synced = vault.lastSyncCheck ?? vault.cache?.syncedAt {
                KitRow("Last sync") { KitValue(Kit.ago(synced).capitalizedFirst) }
            }
            KitRow("Pending changes") {
                Button(vault.hasPendingChanges ? (vault.pendingIssue == nil ? "\(vault.pendingOperationCount)" : "Review") : "None") {
                    pendingPresented = true
                }
                .buttonStyle(.kit)
            }
            if vault.cache != nil {
                KitRow("This \(UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone")",
                       detail: "Signing out removes this copy of your vault") {
                    Button("Sign Out", role: .destructive) { confirmSignOut = true }.buttonStyle(.kit)
                }
            }
        }

        OpenSourceLicensesRow()

        Text("Vault \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "")")
            .font(.kitDetail).foregroundStyle(.tertiary)
            .frame(maxWidth: .infinity)
    }
}
