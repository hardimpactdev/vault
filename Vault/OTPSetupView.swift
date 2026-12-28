import SwiftUI
import DesignKit
import VaultCore

struct OTPSetupView: View {
    @Bindable var vault: VaultSession
    let setup: OTPSetup
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var scenePhase
    @State private var selection = OTPLoginSelection()
    @State private var confirmation: OTPSetupConfirmation?
    @State private var saved = false
    @State private var attemptedAutomaticUnlock = false

    private var candidates: [VaultItem] { selection.candidates(in: vault.items) }
    private var selected: VaultItem? { selection.selected(in: vault.items) }

    var body: some View {
        NavigationStack {
            Group {
                if vault.cache == nil {
                    page {
                        KitGroup { KitNotice("Cancel setup, sign in to Vault, then open the setup link again.", icon: .lock) }
                    }
                } else if !vault.isUnlocked {
                    PhoneUnlock(vault: vault)
                } else if saved {
                    VStack(spacing: 12) {
                        KitIconImage(.check, size: 28).foregroundStyle(.secondary)
                        Text("Code saved").font(.kitTitle)
                        Text("Return to the website and enter a code to finish its setup.")
                            .font(.kitDetail).foregroundStyle(.secondary).multilineTextAlignment(.center)
                        if let error = vault.error { Text(error).font(.kitDetail).foregroundStyle(.red) }
                        Button("Done") { dismiss() }.buttonStyle(.kitPrimary).padding(.top, 8)
                    }
                    .padding(32)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Color.kitContent)
                } else {
                    page { choose }.disabled(vault.busy)
                }
            }
            .navigationTitle("Set up code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { dismiss() }.disabled(vault.busy)
            } }
            .confirmationDialog(Text(verbatim: confirmation?.title ?? "Save this code?"), isPresented: Binding(
                get: { confirmation != nil }, set: { if !$0 { confirmation = nil } }
            ), titleVisibility: .visible, presenting: confirmation) { reviewed in
                let replacing = !(reviewed.previousSeed ?? "").isEmpty
                Button(replacing ? "Replace existing code" : "Save code", role: replacing ? .destructive : nil) {
                    Task { saved = await vault.saveCode(setup, confirmation: reviewed) }
                }
            }
        }
        .onChange(of: vault.isUnlocked) { _, unlocked in if !unlocked { confirmation = nil } }
        .onChange(of: scenePhase, initial: true) { _, phase in
            // Face ID makes the scene inactive temporarily. Mark the attempt first
            // so returning from a cancelled prompt never starts another one.
            guard phase == .active, !attemptedAutomaticUnlock,
                  vault.cache != nil, !vault.isUnlocked, !vault.busy,
                  vault.biometricEnabled else { return }
            attemptedAutomaticUnlock = true
            Task { await vault.unlock() }
        }
        .interactiveDismissDisabled(vault.busy)
        .overlay {
            if scenePhase != .active && !VaultDemo.enabled { VaultSplash() }
        }
        .vaultPrivate()
    }

    private func page<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) { content() }
                .padding(.horizontal, Kit.contentInset)
                .padding(.vertical, 12)
        }
        .background(Color.kitContent)
    }

    @ViewBuilder private var choose: some View {
        KitGroup("New verification code", footer: "Choose the existing login that belongs to this account.") {
            KitFieldRow("Account", value: setup.label, copyable: false)
            if let issuer = setup.issuer { KitFieldRow("Issuer", value: issuer, copyable: false) }
        }
        KitGroup("Save to login") {
            KitInputRow("Search", text: Binding(
                get: { selection.search }, set: { selection.filter($0, in: vault.items) }
            ), prompt: "Search logins")
            ForEach(candidates) { item in
                Button { selection.id = item.id } label: {
                    HStack(spacing: 10) {
                        ItemIcon(item: item, server: vault.cache?.server, size: ItemRow.iconSize)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(verbatim: item.name).font(.kitBody)
                            if let username = item.username { Text(verbatim: username).font(.kitDetail).foregroundStyle(.secondary) }
                        }
                        Spacer()
                        if selection.id == item.id { KitIconImage(.check, size: 14) }
                    }
                    .padding(.horizontal, Kit.rowInset)
                    .padding(.vertical, 8)
                    .contentShape(Rectangle())
                }
                .buttonStyle(KitRowButtonStyle())
            }
            if candidates.isEmpty {
                KitNotice("No matching personal logins. Cancel setup and use + in Vault to create a login first.")
            }
        }
        if let selected {
            if !(selected.totp ?? "").isEmpty {
                KitGroup { KitNotice("This login already has a code. Saving will replace it.", tone: .warning) }
            }
            Button { confirmation = OTPSetupConfirmation(selected, in: vault.sessionGeneration) } label: { Text("Save Verification Code").frame(maxWidth: .infinity) }
                .buttonStyle(.kitPrimary)
        }
        if vault.busy { ProgressView("Saving…").frame(maxWidth: .infinity) }
        if let error = vault.error { KitGroup { KitNotice(error, tone: .error) } }
    }
}
