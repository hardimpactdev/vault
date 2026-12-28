#if os(iOS)
import VaultCore
import SwiftUI
import DesignKit

// The parts the iOS AutoFill screens share, on DesignKit: one scrolling column of groups on
// `kitContent`, Cancel in the navigation bar, and the same unlock block in every prompt.
// They only lay out; each screen keeps its own unlock, fill and save logic.
// The host root applies `.kitAppearance()` once: the extension's `show`, the app and Studio.

/// An AutoFill screen: groups in a scrolling column, the title inline, Cancel at the leading edge.
struct AutoFillScreen<Content: View>: View {
    let title: String
    let cancel: () -> Void
    var covered = false
    @ViewBuilder let content: Content

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Kit.columnMargin) { content }
                    .frame(maxWidth: Kit.readableWidth, alignment: .leading)
                    .frame(maxWidth: .infinity)
                    .padding(.horizontal, Kit.contentInset)
                    .padding(.top, 8)
                    .padding(.bottom, 24)
            }
            .scrollDismissesKeyboard(.interactively)
            .background(Color.kitContent)
            .overlay { if covered { AutoFillCover() } }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel", action: cancel) } }
        }
    }
}

/// Hides the screen while the host app is in the background.
struct AutoFillCover: View {
    var body: some View {
        Color.kitContent.ignoresSafeArea()
            .overlay { KitIconImage(.lock, size: 22).foregroundStyle(.secondary) }
            .accessibilityLabel("Vault")
    }
}

/// Biometrics first (the default), then the master password; Return submits it.
struct AutoFillUnlock: View {
    let biometricEnabled: Bool
    @Binding var password: String
    var busy = false
    var error: String?
    let unlockWithBiometrics: () -> Void
    let unlockWithPassword: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: Kit.columnMargin) {
            if biometricEnabled {
                Button(action: unlockWithBiometrics) {
                    Label("Unlock with \(Biometry.label)", systemImage: Biometry.symbol).frame(maxWidth: .infinity)
                }
                .buttonStyle(.kitPrimary)
            }
            VStack(alignment: .leading, spacing: 6) {
                Text("Master password").font(.kitLabel).foregroundStyle(.secondary).padding(.leading, 4)
                KitTextField("Master password", text: $password, secure: true)
                    .textContentType(.password)
                    .submitLabel(.go)
                    .onSubmit { if !password.isEmpty { unlockWithPassword() } }
            }
            Group {
                if biometricEnabled {
                    Button(action: unlockWithPassword) { Text("Unlock with password").frame(maxWidth: .infinity) }
                        .buttonStyle(.kitSecondary)
                } else {
                    Button(action: unlockWithPassword) { Text("Unlock").frame(maxWidth: .infinity) }
                        .buttonStyle(.kitPrimary)
                }
            }
            .disabled(password.isEmpty)
            if busy { AutoFillProgress("Unlocking…") }
            if let error { AutoFillError(error) }
        }
        .disabled(busy)
    }
}

/// Work in progress, quiet and centred.
struct AutoFillProgress: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        HStack(spacing: 8) {
            ProgressView()
            Text(text).font(.kitDetail).foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 4)
    }
}

/// An error, as a notice in its own group.
struct AutoFillError: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View { KitGroup { KitNotice(text, tone: .error) } }
}

/// A message in place of the content, with an optional explanation under it.
struct AutoFillMessage: View {
    let text: String
    var detail: String?
    var icon: KitIcon = .info

    init(_ text: String, detail: String? = nil, icon: KitIcon = .info) {
        self.text = text; self.detail = detail; self.icon = icon
    }

    var body: some View {
        KitGroup(footer: detail) { KitNotice(text, icon: icon) }
    }
}

/// A row that is itself the action: a title, up to two quiet lines, and an optional mark.
struct AutoFillRow: View {
    let title: String
    var detail: String?
    var extra: String?
    var badge: String?
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: title).font(.kitBody).lineLimit(1)
                    if let detail, !detail.isEmpty {
                        Text(verbatim: detail).font(.kitDetail).foregroundStyle(.secondary).lineLimit(1)
                    }
                    if let extra, !extra.isEmpty {
                        Text(verbatim: extra).font(.kitDetail).foregroundStyle(.tertiary).lineLimit(1)
                    }
                }
                Spacer(minLength: 8)
                if let badge { Text(badge).font(.kitDetail).foregroundStyle(.secondary) }
                KitIconImage(.chevronRight, size: 11).foregroundStyle(.tertiary)
            }
            .padding(.horizontal, Kit.rowInset)
            .padding(.vertical, 8)
            .frame(minHeight: Kit.rowHeight)
            .contentShape(Rectangle())
        }
        .buttonStyle(KitRowButtonStyle())
    }
}

/// Shown when the extension's settings open from iOS Settings.
struct AutoFillSetupView: View {
    let done: () -> Void
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Kit.columnMargin) {
                    AutoFillMessage("Sign in and sync in Vault first.",
                                    detail: "You can unlock here with \(Biometry.label) or your master password.")
                }
                .padding(.horizontal, Kit.contentInset)
                .padding(.top, 8)
            }
            .background(Color.kitContent)
            .navigationTitle("Vault AutoFill")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done", action: done) } }
        }
    }
}
#endif
