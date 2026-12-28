import SwiftUI
import DesignKit
import VaultCore

struct VaultSyncStatus: View {
    let vault: VaultSession
    var showLastSync = false
    @State private var signIn = false
    @State private var pending = false
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if vault.isUnlocked && vault.hasPendingChanges {
                Button { pending = true } label: {
                    Label {
                        if vault.pendingOverBudget {
                            Text("Pending changes paused · Offline storage full")
                                .multilineTextAlignment(.leading).fixedSize(horizontal: false, vertical: true)
                        } else if vault.pendingIssue != nil {
                            Text("Pending changes need attention")
                        } else {
                            Text("\(vault.pendingOperationCount) pending change\(vault.pendingOperationCount == 1 ? "" : "s")")
                        }
                    } icon: { KitIconImage(.pending, size: 12) }
                }.buttonStyle(.plain)
            }
            if let issue = vault.syncIssue {
                Button {
                    if issue == .signInRequired || issue == .accountChanged { signIn = true }
                    else { Task { await vault.sync() } }
                } label: {
                    Label {
                        Text(issue.message).multilineTextAlignment(.leading)
                    } icon: {
                        // KitIcon has no offline glyph yet; that one state keeps its system symbol.
                        if issue == .offline { Image(systemName: issue.symbol) } else { KitIconImage(.alert, size: 12) }
                    }
                }
                    .buttonStyle(.plain).foregroundStyle(.secondary)
                    .accessibilityHint(issue == .signInRequired || issue == .accountChanged ? "Sign in again" : "Retry sync")
                    .disabled(vault.busy || vault.isSyncing)
            } else if showLastSync {
                if vault.isSyncing { Text("Syncing…").foregroundStyle(.secondary) }
                else if let date = vault.lastSyncCheck ?? vault.cache?.syncedAt {
                    Text("Synced \(date, style: .relative) ago").foregroundStyle(.secondary)
                }
            }
        }.font(.caption)
        .sheet(isPresented: $signIn) { VaultSyncSignIn(vault: vault) }
        .sheet(isPresented: $pending) { PendingChangesView(vault: vault) }
    }
}

struct VaultSyncSignIn: View {
    let vault: VaultSession
    @State private var password = ""
    @State private var code = ""
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var phase
    private func signIn() {
        guard let cache = vault.cache, !password.isEmpty else { return }
        let submitted = password; password = ""
        let useBiometrics = vault.biometricEnabled
        Task {
            await vault.login(server: cache.server, email: cache.email, password: submitted, code: code, provider: 0)
            code = ""
            if vault.error == nil && vault.isUnlocked {
                if useBiometrics { await vault.enableBiometrics() }
                dismiss()
            }
        }
    }
    var body: some View {
        EditorSheet(title: "Sign in to sync", confirmTitle: "Sign in", canConfirm: !vault.busy && !password.isEmpty,
                    canCancel: !vault.busy, disabled: vault.busy, status: vault.busy ? "Signing in…" : nil,
                    size: CGSize(width: 460, height: 340), cancel: { dismiss() }, confirm: signIn) {
            EditorSection {
                if vault.isUnlocked {
                    KitFieldRow("Email", value: vault.cache?.email ?? "", copyable: false, labelWidth: Kit.inputLabelWidth)
                }
                EditorField("Master password", text: $password, secure: true).credentialInput().onSubmit(signIn)
                if vault.offersAuthenticatorCode {
                    EditorField("Authenticator code", text: $code, prompt: "Six-digit code").credentialInput().onSubmit(signIn)
                }
            }
            if let error = vault.error { EditorMessage(error) }
            else if vault.needsUnsupportedTwoFactor { EditorMessage(VaultSession.unsupportedTwoFactorMessage, error: false) }
        }
        .privacySensitive().interactiveDismissDisabled(vault.busy)
        .overlay { if phase != .active { Rectangle().fill(.background).ignoresSafeArea() } }
        .onChange(of: phase) { _, value in if value == .background { password = ""; code = ""; dismiss() } }
        .onDisappear { password = ""; code = "" }
    }
}

/// The captured revision belongs to the draft, not to a later SwiftUI render.
struct VaultEditConflict: View {
    let vault: VaultSession
    let itemID: String?
    let revision: String?
    let reload: (VaultItem) -> Void
    @State private var confirming = false
    var body: some View {
        if vault.syncIssue != nil {
            KitGroup {
                VaultSyncStatus(vault: vault)
                    .padding(.horizontal, Kit.rowInset).padding(.vertical, 11)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        if let itemID, vault.hasEditConflict(itemID: itemID, revision: revision) {
            conflict
                .confirmationDialog("Discard this draft and load the latest version?", isPresented: $confirming) {
                    Button("Discard draft and reload", role: .destructive) {
                        guard let item = vault.items.first(where: { $0.id == itemID }), vault.canReveal(item) else { return }
                        reload(item); vault.error = nil
                    }
                    Button("Keep draft", role: .cancel) {}
                }
        }
    }

    private var conflict: some View {
        KitGroup {
            KitNotice("This entry changed on another device. Your draft is still here and has not been saved.", tone: .warning) {
                Button("Reload…") { confirming = true }.buttonStyle(.kit).disabled(vault.busy)
            }
        }
    }
}

struct PendingChangesView: View {
    let vault: VaultSession
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var phase
    @State private var discarding: VaultPendingChanges.Change.Snapshot?
    @State private var discardingIsolated: IsolatedPendingChange?
    @State private var copying: VaultPendingChanges.Change.Snapshot?
    @State private var editing: PendingVaultItem?
    @State private var comparing: VaultConflict?
    @State private var expanded: Set<UUID> = []
    @State private var legacy: VaultSession.LegacyReview?
    @State private var confirmingLegacy = false
    private let focusedID: UUID?

    init(vault: VaultSession, focusedID: UUID? = nil, legacy: VaultSession.LegacyReview? = nil) {
        self.vault = vault
        self.focusedID = focusedID
        _legacy = State(initialValue: legacy)
    }
    var body: some View {
        content
            .onAppear {
                if let focusedID, let pending = vault.pendingItems.first(where: { $0.id == focusedID }) {
                    openDraft(pending)
                }
            }
            .sheet(item: $editing) { pending in
                if Self.canEditDraft(pending.item) {
                    if pending.item.isLogin { LoginEditor(vault: vault, item: pending.item, pending: pending) }
                    else if pending.item.type == .sshKey { SSHKeyEditor(vault: vault, item: pending.item, pending: pending) }
                    else if let kind = RecordKind(rawValue: pending.item.type.rawValue) { RecordEditor(vault: vault, kind: kind, item: pending.item, pending: pending) }
                }
            }
            .sheet(item: $comparing) { review in ConflictReviewView(vault: vault, review: review) }
            .confirmationDialog("Discard this draft from this device? The server entry will stay unchanged.", isPresented: Binding(get: { discarding != nil }, set: { if !$0 { discarding = nil } }), presenting: discarding) { reviewed in
                Button("Discard draft", role: .destructive) { Task { await vault.discardPendingChange(reviewed) } }
            }
            .confirmationDialog("Discard this change from this device?", isPresented: Binding(
                get: { discardingIsolated != nil }, set: { if !$0 { discardingIsolated = nil } }
            ), presenting: discardingIsolated) { reviewed in
                Button("Discard change", role: .destructive) { Task { await vault.discardIsolated(reviewed) } }
            } message: { reviewed in
                Text("\(reviewed.kind.rawValue) \(reviewed.identity)\nThis cannot be undone. Changes already saved on the server will stay.")
            }
            .confirmationDialog("Save this draft as a new entry?", isPresented: $confirmingLegacy, presenting: legacy) { review in
                Button("Save as New") {
                    Task {
                        if await vault.saveLegacyAsNew(review) {
                            legacy = nil
                            await vault.sync(force: true)
                        }
                    }
                }
            } message: { _ in
                Text("Vault will queue a separate entry for sync. Any existing server entry will stay unchanged.")
            }
            .confirmationDialog("Keep both versions as separate entries?", isPresented: Binding(get: { copying != nil }, set: { if !$0 { copying = nil } }), presenting: copying) { reviewed in
                Button("Save as new entry") {
                    Task { if await vault.keepPendingAsNew(reviewed) { await vault.sync(force: true) } }
                }
            }
            .privacySensitive()
            .overlay { if !vault.isUnlocked || phase != .active { Rectangle().fill(.background).ignoresSafeArea() } }
            .onChange(of: vault.isUnlocked) { _, unlocked in if !unlocked { legacy = nil; dismiss() } }
            .onChange(of: phase) { _, phase in if phase == .background { dismiss() } }
    }

    /// Database entries are secure notes, but their drafts are never queued and no editor can
    /// edit one as a draft. Never route a Database draft to the secure-note editor.
    static func canEditDraft(_ item: VaultItem) -> Bool {
        guard item.database == nil else { return false }
        return item.isLogin || item.type == .sshKey || RecordKind(rawValue: item.type.rawValue) != nil
    }

    private static let explanation = "Entry drafts are shown in Vault and saved encrypted on this device. Folder changes wait for server confirmation. Changes sync when the server is available. Other devices, AutoFill and the SSH agent use the last synced version until then."

    @State private var versions: Set<String> = []

    private var content: some View {
        VaultSheet(title: "Pending changes", status: vault.isSyncing ? "Syncing…" : nil,
                   secondary: SheetAction(title: "Sync now", enabled: !vault.busy && !vault.isSyncing) { Task { await vault.sync(force: true) } },
                   primary: SheetAction(title: "Done", cancels: true) { dismiss() }, size: CGSize(width: 580, height: 600)) {
            if let issue = vault.pendingIssue, vault.pendingOverBudget || !vault.isolatedPending.contains(where: { $0.reason == .legacy }) {
                KitGroup { KitNotice(issue, tone: .error) }
            }
            ForEach(vault.isolatedPending, id: \.self) { change in
                KitGroup {
                    KitNotice(change.reason.localizedDescription, tone: .warning)
                    if change.reason == .legacy {
                        legacyRows(change)
                    } else {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(verbatim: change.kind.rawValue + (change.state.map { " · \($0.rawValue)" } ?? ""))
                                .font(.kitBody)
                            Text(verbatim: change.identity)
                            if let version = change.editVersion { Text("Version \(version.uuidString)") }
                            if let id = change.itemID {
                                Text(change.kind == .folder ? "Folder \(id)" : "Item \(id)")
                            }
                        }
                        .font(.kitDetail).fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(Kit.rowInset)
                    }
                    KitActionRow("Discard this change…", icon: .trash, role: .destructive) { discardingIsolated = change }
                }
            }
            if let error = vault.error { KitGroup { KitNotice(error, tone: .error) } }
            if vault.hasPendingChanges {
                ForEach(vault.pendingFolders) { PendingFolderDeletionRows(vault: vault, pending: $0) }
                ForEach(vault.pendingItems) { pending in KitGroup { pendingRows(pending) } }
                if vault.pendingOperationCount > 0, !vault.pendingOverBudget {
                    Text(Self.explanation).font(.kitDetail).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true).padding(.horizontal, Kit.rowInset)
                }
            } else {
                KitGroup(footer: Self.explanation) { KitNotice("All changes are synced.", icon: .check) }
            }
        }
        .disabled(vault.busy)
    }

    @ViewBuilder private func legacyRows(_ record: IsolatedPendingChange) -> some View {
        if let legacy, legacy.record == record, vault.canDisplayLegacy(legacy) {
            PendingFieldRows(item: legacy.item) { vault.canRevealLegacy(legacy) }
            KitRow("Favorite") { KitValue(legacy.item.favorite ? "Yes" : "No") }
            if let id = legacy.item.folderID {
                KitRow("Folder") { KitValue(vault.folders.first { $0.id == id }?.name ?? "Unavailable · saved without a folder") }
            }
            KitActionRow("Save as New", icon: .check) { confirmingLegacy = true }
        } else {
            KitActionRow("Review draft", icon: .eye) {
                Task { legacy = await vault.reviewLegacy(record) }
            }
            Text(verbatim: record.identity).font(.kitDetail).foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading).padding(Kit.rowInset)
        }
    }

    private func openDraft(_ pending: PendingVaultItem) {
        if !vault.canDisplayPending(pending) || vault.canReviewPending(pending) {
            expanded.insert(pending.id)
        } else {
            Task { await vault.refreshPendingChanges() }
        }
    }

    /// One pending change: its name and state, and when opened its values and what can be done.
    @ViewBuilder private func pendingRows(_ pending: PendingVaultItem) -> some View {
        let open = expanded.contains(pending.id)
        disclosure(pending.item.name, detail: pending.status, open: open) {
            if open { expanded.remove(pending.id) } else { openDraft(pending) }
        }
        if open {
            let reviewable = vault.canDisplayPending(pending)
            if !reviewable { KitNotice("Unlock the original entry to review these values.") }
            else if pending.state != .conflict { PendingFieldRows(item: pending.item, authorized: { vault.canReviewPending(pending) }) }
            if pending.state == .queued && reviewable && !vault.pendingOverBudget && Self.canEditDraft(pending.item) {
                KitActionRow("Edit draft", icon: .edit) {
                    if vault.canReviewPending(pending) { editing = pending }
                    else { Task { await vault.refreshPendingChanges() } }
                }
            }
            if pending.state == .conflict {
                if reviewable, !vault.pendingOverBudget, vault.items.contains(where: {
                    $0.id == pending.existingID && $0.type == pending.item.type && $0.database == nil
                }) {
                    KitActionRow("Compare changes", icon: .compare) {
                        do { comparing = try vault.conflictReview(for: pending) }
                        catch { vault.error = "Refresh pending changes before comparing this draft." }
                    }
                }
                if reviewable { version("Local draft", key: "\(pending.id)-local", item: pending.item) }
                if let current = vault.items.first(where: { $0.id == pending.existingID }), vault.hasItemAccess(current) {
                    version("Current server version", key: "\(pending.id)-server", item: current)
                } else {
                    KitNotice("The original entry is no longer available.")
                }
                if !vault.pendingOverBudget {
                    KitNotice("Keep the server entry and save this draft as a new entry. Passkeys and attachments stay with the original entry.") {
                        Button("Save as New") { copying = pending.snapshot }.buttonStyle(.kit).disabled(!reviewable)
                    }
                }
            }
            if pending.state == .uncertain {
                KitNotice("Check the latest server entry before discarding this draft. Vault will remove it automatically if a sync confirms the exact saved version; it will never resend an uncertain save.", tone: .warning)
            }
            KitActionRow("Discard local draft", icon: .trash, role: .destructive) { discarding = pending.snapshot }
        }
    }

    @ViewBuilder private func version(_ title: String, key: String, item: VaultItem) -> some View {
        let open = versions.contains(key)
        disclosure(title, open: open) {
            if open { versions.remove(key) }
            else if let pending = vault.pendingChange(for: item.id), pending.item.presentationID == item.presentationID {
                if vault.canReviewPending(pending) { versions.insert(key) }
            } else if vault.canReveal(item) { versions.insert(key) }
        }
        if open {
            PendingFieldRows(item: item) {
                if let pending = vault.pendingChange(for: item.id), pending.item.presentationID == item.presentationID {
                    return vault.canReviewPending(pending)
                }
                return vault.canReveal(item)
            }
        }
    }

    private func disclosure(_ title: String, detail: String? = nil, open: Bool, toggle: @escaping () -> Void) -> some View {
        Button(action: toggle) {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 1) {
                    Text(verbatim: title).font(.kitBody)
                    if let detail { Text(detail).font(.kitDetail).foregroundStyle(.secondary) }
                }
                Spacer()
                KitIconImage(.chevronRight, size: 10, weight: .semibold).foregroundStyle(.tertiary)
                    .rotationEffect(.degrees(open ? 90 : 0))
            }
            .padding(.horizontal, Kit.rowInset)
            .padding(.vertical, 9)
            .frame(minHeight: Kit.fieldRowHeight)
            .contentShape(Rectangle())
        }
        .buttonStyle(KitRowButtonStyle())
    }
}

/// The values of a pending draft or of the server's version, as rows for review. Nothing copies here.
private struct PendingFieldRows: View {
    let item: VaultItem

    let authorized: () -> Bool

    @ViewBuilder private func row(_ label: String, _ value: String?, secret: Bool = false, mono: Bool = false, lines: Int = 1) -> some View {
        if secret {
            VaultSecretRow(label: label, value: value ?? "", authorized: authorized, labelWidth: Kit.inputLabelWidth)
        } else {
            KitFieldRow(label, value: value ?? "", mono: mono, lines: lines, copyable: false, labelWidth: Kit.inputLabelWidth)
        }
    }

    var body: some View {
        row("Name", item.name)
        if item.isLogin {
            if let username = item.username, !username.isEmpty { row("Username", username) }
            if let password = item.password, !password.isEmpty { row("Password", password, secret: true) }
            ForEach(Array(item.uris.enumerated()), id: \.offset) { index, uri in row(index == 0 ? "Websites" : "", uri.uri) }
            if item.totp?.isEmpty == false { row("Verification code", "Setup key included") }
        }
        if item.type == .card || item.type == .identity, let kind = RecordKind(rawValue: item.type.rawValue) {
            let draft = RecordDraft(kind: kind, item: item)
            ForEach(draft.fields) { field in
                if let value = draft.values[field.id], !value.isEmpty { row(field.label, value, secret: field.sensitive) }
            }
        }
        if item.type == .sshKey {
            row("Public key", item.sshPublicKey, mono: true, lines: 3)
            row("Fingerprint", item.sshFingerprint, mono: true)
        }
        if let notes = item.notes, !notes.isEmpty { row("Notes", notes, lines: 6) }
        if !item.tags.isEmpty { row("Tags", item.tags.joined(separator: ", "), lines: 3) }
        ForEach(Array(item.fieldsWithoutTags.enumerated()), id: \.offset) { _, field in
            row(field.name ?? "Field", field.type == .linked ? "Linked field" : field.value, secret: field.type == .hidden)
        }
    }
}

struct ConflictReviewView: View {
    let vault: VaultSession
    @State var review: VaultConflict
    @State private var choices: [VaultConflict.Field: VaultConflict.Side] = [:]
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var phase

    private struct ComparisonID: Hashable {
        let local: UUID
        let server: UUID
        let revision: String?
        let stale: Bool
    }
    private enum ComparisonState { case current, stale, unavailable }

    private func comparisonState() -> ComparisonState {
        guard let current = try? vault.conflictReview(for: review.pending) else { return .unavailable }
        return (try? VaultConflict.requireSameServer(current.serverPayload, review.serverPayload)) == nil ? .stale : .current
    }
    private var complete: Bool { review.differences.allSatisfy { choices[$0] != nil } }
    private func refresh() async {
        await vault.sync(force: true)
        guard vault.syncIssue == nil, let pending = vault.pendingItems.first(where: { $0.id == review.id }),
              let updated = try? vault.conflictReview(for: pending) else { return }
        review = updated; choices = [:]; vault.error = nil
    }
    private func apply() {
        Task {
            if await vault.resolveConflict(review, choices: choices) {
                dismiss(); await vault.sync(force: true)
            }
        }
    }
    private func chooseAll(_ side: VaultConflict.Side) {
        choices = Dictionary(uniqueKeysWithValues: review.differences.map { ($0, side) })
    }
    private func listNote(_ field: VaultConflict.Field) -> String? {
        if field == .tags { return "Keep the complete tag set from one version. Removed tags are not added back automatically." }
        return field == .fields || field == .websites
            ? "Keep the complete \(field == .fields ? "custom-field" : "website") list from one version, including its order and settings."
            : nil
    }
    var body: some View {
        // Queue changes made by another process need not trigger observation.
        // Validate once per render, and check again at the point of reveal.
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            let state = comparisonState()
            let id = ComparisonID(local: review.pending.editVersion, server: review.server.presentationID,
                                  revision: review.server.cipherRevision, stale: state != .current)
            content(state)
                .id(id)
                .onChange(of: id) { _, _ in choices = [:] }
        }
        .privacySensitive().interactiveDismissDisabled(vault.busy)
        .overlay { if !vault.isUnlocked || phase != .active { Rectangle().fill(.background).ignoresSafeArea() } }
        .onChange(of: vault.isUnlocked) { _, value in if !value { choices = [:]; dismiss() } }
        .onChange(of: phase) { _, value in if value == .background { choices = [:]; dismiss() } }
    }
    private func content(_ state: ComparisonState) -> some View {
        let stale = state != .current
        return VaultSheet(title: "Compare changes", status: vault.isSyncing ? "Syncing…" : nil,
                   secondary: SheetAction(title: "Cancel", cancels: true) { dismiss() },
                   primary: SheetAction(title: review.differences.isEmpty ? "Done" : "Apply", enabled: complete && !stale, run: apply),
                   size: CGSize(width: 720, height: 680)) {
            KitGroup(stale ? nil : review.pending.item.name) {
                KitNotice("Choose which values to keep. Only differences are shown.", icon: .compare) {
                    if !stale && !review.differences.isEmpty {
                        Menu("Keep all") {
                            Button("Use all local values") { chooseAll(.local) }
                            Button("Use all server values") { chooseAll(.server) }
                        }
                        .menuStyle(.button).buttonStyle(.kit).fixedSize()
                    }
                }
                if let error = vault.error { KitNotice(error, tone: .error) }
                if let issue = vault.syncIssue { KitNotice(issue.message) }
                if stale { KitNotice("The entry changed again. Refresh the comparison before continuing.", tone: .warning) }
                if stale || vault.error != nil || vault.syncIssue != nil {
                    KitActionRow("Refresh comparison", icon: .sync) { Task { await refresh() } }
                }
            }
            if state == .unavailable {
                KitGroup { KitNotice("This comparison is no longer available. Close it and review the latest pending change.") }
            } else if !stale && review.differences.isEmpty {
                KitGroup { KitNotice("These editable values already match. Finish review to keep the server entry and remove the local draft.") }
            } else if !stale {
                ForEach(review.differences) { field in
                    KitGroup(field.title, footer: listNote(field)) {
                        HStack(alignment: .top, spacing: 0) {
                            side(field, .local, item: review.pending.item)
                            Rectangle().fill(Color.kitSeparator).frame(width: 0.5)
                            side(field, .server, item: review.server)
                        }
                        .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
        .disabled(vault.busy || vault.isSyncing)
    }

    /// One version of a value: a choice at the top, the value below. The whole column shades when chosen.
    private func side(_ field: VaultConflict.Field, _ side: VaultConflict.Side, item: VaultItem) -> some View {
        let chosen = choices[field] == side
        return VStack(alignment: .leading, spacing: 10) {
            Button { choices[field] = side } label: {
                HStack(spacing: 7) {
                    Image(systemName: chosen ? "checkmark.circle.fill" : "circle")
                        .font(.system(size: 14)).foregroundStyle(chosen ? AnyShapeStyle(Color.kitInk) : AnyShapeStyle(.tertiary))
                    Text(side == .local ? "Keep local" : "Keep server").font(.kitLabel.weight(.semibold))
                    Spacer(minLength: 0)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("\(field.title): keep \(side == .local ? "local" : "server") value")
            .accessibilityAddTraits(chosen ? [.isSelected] : [])
            ConflictFieldValue(field: field, item: item, folders: vault.folders, authorized: { comparisonState() == .current }).font(.kitBody)
        }
        .padding(Kit.rowInset)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(chosen ? Color.kitHover : .clear)
    }
}

private struct ConflictFieldValue: View {
    let field: VaultConflict.Field
    let item: VaultItem
    let folders: [VaultFolder]
    let authorized: () -> Bool
    var body: some View {
        switch field {
        case .card, .identity:
            if field.recordField?.sensitive == true { secret(field.recordValue(item), name: field.title) }
            else { Text(verbatim: field.recordValue(item).flatMap { $0.isEmpty ? nil : $0 } ?? "Empty").textSelection(.enabled) }
        case .sshKey:
            Text(verbatim: item.sshFingerprint ?? "No fingerprint").font(.caption.monospaced()).textSelection(.enabled)
            Text("Private key, public key and fingerprint stay together.").font(.caption).foregroundStyle(.secondary)
        case .name: Text(verbatim: item.name).textSelection(.enabled)
        case .username: Text(verbatim: item.username?.isEmpty == false ? item.username! : "Empty").textSelection(.enabled)
        case .password: secret(item.password, name: "Password")
        case .totp: secret(item.totp, name: "Setup key")
        case .notes: Text(verbatim: item.notes?.isEmpty == false ? item.notes! : "Empty").textSelection(.enabled)
        case .favorite: Text(item.favorite ? "Yes" : "No")
        case .folder:
            Text(verbatim: item.folderID.map { id in folders.first(where: { $0.id == id })?.name ?? "Unavailable folder (\(id))" } ?? "No folder")
        case .websites:
            let websites = VaultConflict.Websites(item)
            if websites.incomplete {
                Text("Incomplete comparison. Some website records are blank or could not be matched. Your choice keeps the entire list.")
                    .font(.kitDetail).fixedSize(horizontal: false, vertical: true)
            } else if websites.rows.isEmpty { Text("No websites").foregroundStyle(.secondary) }
            ForEach(Array(websites.rows.enumerated()), id: \.offset) { _, row in
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: row.address).textSelection(.enabled)
                    if websites.unpairedPolicies == nil {
                        Text(verbatim: "Match: \(row.label)").font(.kitDetail).foregroundStyle(.secondary)
                    }
                }
            }
            if let raw = websites.unpairedPolicies, !raw.isEmpty {
                Text("Stored policies in order").font(.kitDetail)
                ForEach(Array(raw.enumerated()), id: \.offset) { _, policy in
                    Text(verbatim: LoginMatch.label(policy) ?? "Default").font(.kitDetail).foregroundStyle(.secondary)
                }
            }
        case .tags:
            if item.tags.isEmpty { Text("No tags").foregroundStyle(.secondary) }
            else { Text(verbatim: item.tags.joined(separator: ", ")) }
            if (try? VaultTags.read(item.fields)) == nil { Text("Invalid tag marker; preserved as stored.") }
        case .fields:
            if item.fieldsWithoutTags.isEmpty { Text("No custom fields").foregroundStyle(.secondary) }
            ForEach(Array(item.fieldsWithoutTags.enumerated()), id: \.offset) { _, field in
                VaultFieldRow(name: field.name ?? "Field", value: field.value, hidden: field.type == .hidden, linked: field.type == .linked, authorized: authorized)
                if let linked = field.linkedId { Text("Linked field \(linked)").font(.caption).foregroundStyle(.secondary) }
            }
        }
    }
    @ViewBuilder private func secret(_ value: String?, name: String) -> some View {
        if let value, !value.isEmpty { VaultFieldRow(name: name, value: value, hidden: true, linked: false, authorized: authorized) }
        else { Text("Empty").foregroundStyle(.secondary) }
    }
}
