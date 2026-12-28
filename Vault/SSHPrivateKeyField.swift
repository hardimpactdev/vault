import SwiftUI
import DesignKit
import VaultCore

/// Holds a revealed PEM only for this field's lifetime. Copy decrypts on demand
/// without opening the reveal, and always uses Vault's sensitive clipboard policy.
struct SSHPrivateKeyField: View {
    let allowed: Bool
    let authorized: () -> Bool
    let loadKey: () async throws -> String
    @State private var reveal = SSHPrivateKeyReveal()
    @Environment(\.scenePhase) private var phase

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            KitRow("Private key") {
                HStack(spacing: 12) {
                    KitIconButton(reveal.value == nil ? .eye : .eyeSlash,
                                  help: reveal.value == nil ? "Show private key" : "Hide private key") {
                        if reveal.value != nil { reveal.clear() }
                        else { Task { await useKey(copy: false) } }
                    }
                    KitIconButton(reveal.copied ? .check : .copy, help: reveal.copied ? "Copied" : "Copy private key") {
                        Task { await useKey(copy: true) }
                    }
                }
                .disabled(!allowed || reveal.loading || phase != .active)
            }
            if let revealed = reveal.value, allowed, phase == .active {
                Text(verbatim: revealed)
                    .font(.kitMono)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, Kit.rowInset)
                    .padding(.vertical, 10)
            }
            if reveal.failed { KitNotice("Could not read the private key. Sync and try again.", tone: .error) }
        }
        // The containing KitGroup supplies the opaque surface for secrets.
            .onChange(of: allowed) { _, allowed in if !allowed { reveal.clear() } }
            .onChange(of: phase) { _, phase in if phase != .active { reveal.clear() } }
            .onDisappear { reveal.clear() }
            .task(id: reveal.copied) {
                guard reveal.copied else { return }
                try? await Task.sleep(for: .seconds(1.6))
                reveal.copied = false
            }
            .vaultPrivate()
            #if DEBUG
            .task {
                if VaultDemo.enabled && VaultDemo.revealSSHKeys { await useKey(copy: false) }
            }
            #endif
    }

    private func useKey(copy: Bool) async {
        await reveal.use(copy: copy, authorized: { allowed && phase == .active && authorized() }, loadKey: loadKey,
                         copyKey: { VaultClipboard.copy($0, lifetime: 60) })
    }
}
