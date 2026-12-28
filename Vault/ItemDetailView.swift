import SwiftUI
import UniformTypeIdentifiers
import DesignKit
import VaultCore
#if os(macOS)
import AppKit
#endif

/// One item: Edit and its menu at the top (the Mac's own bar, the navigation bar on iOS); a header;
/// then groups of field rows. Copying goes through `VaultClipboard` (cleared after its lifetime) and
/// only while the item may be revealed.
struct ItemDetailView: View {
    @Bindable var vault: VaultSession
    let item: VaultItem
    /// In a column (Mac, iPad) the entry has its own fixed bar; on iPhone it uses the navigation bar.
    var inColumn = Self.columnByDefault
    var duplicated: (String) -> Void = { _ in }
    #if os(macOS)
    static let columnByDefault = true
    #else
    static let columnByDefault = false
    #endif
    @State private var password = ""
    @State private var editing = false
    @State private var repromptFailed = false
    @State private var reviewingPending = false
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var scenePhase

    private var current: VaultItem { vault.displayItems.first { $0.id == item.id } ?? item }
    private var health: PasswordHealth.Finding? { vault.passwordHealth?.findings.first { $0.id == item.id } }
    private var canEdit: Bool {
        let item = current
        return (item.canEdit || item.canEditSSH || item.canEditRecord || item.canEditDatabase) && vault.canEditDisplayedItem(item)
    }

    var body: some View {
        let item = current
        ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if let pending = vault.pendingChange(for: item.id) {
                        KitGroup {
                            KitNotice(pending.state == .queued ? "Not synced yet. Your changes are saved on this device."
                                                               : "This change needs review before it can sync.", icon: .pending) {
                                Button("Review") { reviewingPending = true }.buttonStyle(.kit)
                            }
                        }
                    }
                    if item.organizationID != nil { sharedGroup(item) }
                    switch vault.detailAccess(item) {
                    case .fields:
                        ItemFields(vault: vault, item: item, health: health) { value, lifetime in
                            vault.copyCredential(value, from: item, lifetime: lifetime, copy: VaultClipboard.copy)
                        }
                        .id(item.presentationID)
                    case .transfer:
                        KitGroup("Attachments") { AttachmentTransferRow(vault: vault) }
                    case .covered:
                        ProgressView("Saving…")
                    case .reprompt:
                        reprompt
                    case .unavailable:
                        KitGroup { KitNotice("This entry is unavailable. Sync and open it again.") }
                    }
                    HStack(spacing: 6) {
                        KitIconImage(.folder, size: 11)
                        Text(verbatim: footnote(item))
                    }
                    .font(.kitDetail)
                    .foregroundStyle(.tertiary)
                    .padding(.horizontal, Kit.rowInset)
                }
                .frame(maxWidth: 600, alignment: .leading)
                .frame(maxWidth: .infinity, alignment: .leading)
                // The first group starts as far under the bar as the list's first row.
                .padding(.horizontal, Kit.columnMargin)
                .padding(.top, Kit.columnMargin)
                .padding(.bottom, 28)
        }
        .scrollIndicators(.never)
        #if os(iOS)
        .modifier(DetailChrome(inColumn: inColumn, bar: columnBar(item)) { navigationBar })
        #else
        .kitBottomFade()
        .kitTopBar { columnBar(item) }
        #endif
        .background(Color.kitContent)
        #if os(iOS)
        .task {
            while !Task.isCancelled, vault.isUnlocked {
                vault.checkForDurableChanges()
                try? await Task.sleep(for: .seconds(1))
            }
        }
        .onChange(of: vault.displayItems.map(\.id)) { _, ids in if !ids.contains(item.id) { dismiss() } }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { password = ""; vault.revokeItemAccess(item.id) }
        }
        #endif
        .sheet(isPresented: $editing) {
            if item.type == .sshKey { SSHKeyEditor(vault: vault, item: item) }
            else if item.canEditDatabase { DatabaseEditor(vault: vault, item: item) }
            else if item.canEditRecord, let kind = RecordKind(rawValue: item.type.rawValue) { RecordEditor(vault: vault, kind: kind, item: item) }
            else { LoginEditor(vault: vault, item: item) }
        }
        .sheet(isPresented: $reviewingPending) {
            PendingChangesView(vault: vault, focusedID: vault.pendingChange(for: item.id)?.id)
        }
        .onDisappear { password = ""; vault.revokeItemAccess(item.id) }
        .onChange(of: vault.isUnlocked) { _, unlocked in
            if !unlocked { password = ""; editing = false }
        }
        .vaultPrivate()
    }

    // MARK: Parts

    #if os(iOS)
    @ToolbarContentBuilder private var navigationBar: some ToolbarContent {
        ToolbarItem(placement: .principal) {
            HStack(spacing: 8) {
                ItemIcon(item: current, server: vault.cache?.server, size: 26)
                Text(verbatim: current.name).font(.kitTitle).lineLimit(1)
            }
        }
        ToolbarItemGroup(placement: .primaryAction) {
            if canEdit { Button("Edit") { vault.error = nil; editing = true }.disabled(vault.busy) }
            ItemOptions(vault: vault, item: current, duplicated: duplicated) { menu in
                if menu.hasActions {
                    Menu { menu } label: { Label("More", systemImage: "ellipsis") }.disabled(vault.busy)
                }
            }
        }
    }
    #endif

    /// The fixed header in a column: the entry's icon and name, then Edit and its menu.
    private func columnBar(_ item: VaultItem) -> some View {
        HStack(spacing: 10) {
            ItemIcon(item: item, server: vault.cache?.server, size: ItemRow.iconSize)
            Text(verbatim: item.name).font(.kitTitle).lineLimit(1)
            Spacer(minLength: 8)
            ItemOptions(vault: vault, item: item, duplicated: duplicated) { menu in
                if canEdit || menu.hasActions {
                    KitToolbarGroup {
                        if canEdit {
                            KitToolbarButton("Edit") { vault.error = nil; editing = true }
                                .keyboardShortcut("e")
                                .disabled(vault.busy)
                        }
                        if menu.hasActions {
                            KitToolbarMenu { menu }.disabled(vault.busy)
                        }
                    }
                }
            }
        }
        // The icon lines up with the left edge of the field groups below, as Edit with their right.
        .padding(.horizontal, Kit.columnMargin)
        .frame(height: Kit.containerBarHeight)
    }

    private func footnote(_ item: VaultItem) -> String {
        let owner = item.organizationID.flatMap { id in vault.organizations.first { $0.id == id }?.name } ?? "Personal vault"
        let folder = item.folderID.flatMap { id in vault.folders.first { $0.id == id }?.name }
        return [owner, folder].compactMap { $0 }.joined(separator: " · ")
    }

    private func sharedGroup(_ item: VaultItem) -> some View {
        let organization = vault.organizations.first { $0.id == item.organizationID }?.name ?? "Shared item"
        let collections = vault.collections.filter { $0.organizationID == item.organizationID && item.collectionIDs.contains($0.id) }.map(\.name)
        return KitGroup(organization) {
            if !collections.isEmpty { KitRow("Collections") { KitValue(collections.joined(separator: " · ")) } }
            KitNotice(item.sharedEditable ? (vault.syncIssue == .offline ? OrganizationEditing.offline : "Shared login or note. Changes save online for everyone with access.") : item.canViewSecrets ? "Read-only in Vault. Collection permissions or this entry type do not allow editing here."
                                          : "Your organization restricts access to this item's contents.", icon: .folder, tone: item.sharedEditable && vault.syncIssue == .offline ? .warning : .info)
        }
    }

    private var reprompt: some View {
        KitGroup("Master password required", footer: repromptFailed ? "Could not verify your master password." : "This item asks for your master password before it shows its contents.") {
            KitRow("Master password") {
                HStack(spacing: 8) {
                    KitTextField("Master password", text: $password, secure: true)
                        .frame(maxWidth: 200)
                        .onSubmit(authorize)
                    Button("View", action: authorize).buttonStyle(.kit).disabled(password.isEmpty || vault.busy)
                }
            }
        }
    }

    private func authorize() {
        guard !password.isEmpty else { return }
        let submitted = password
        password = ""
        Task { repromptFailed = !(await vault.authorizeItem(item.id, password: submitted)) }
    }
}

struct ItemOptions<Content: View>: View {
    let vault: VaultSession
    let item: VaultItem
    var duplicated: (String) -> Void = { _ in }
    @ViewBuilder let content: (ItemMenuActions) -> Content

    @State private var propertiesPresented = false
    @State private var duplicating = false
    @State private var pendingDuplicateID: String?
    @State private var confirmTrash = false
    @State private var trashFailure: String?
    @State private var noDatabaseClient = false
    @Environment(\.openURL) private var openURL

    private var current: VaultItem { vault.displayItems.first { $0.id == item.id } ?? item }

    var body: some View {
        let item = current
        content(ItemMenuActions(vault: vault, item: item,
            openDatabase: {
                vault.handOffDatabase(item, copy: VaultClipboard.copy) { url in
                    openURL(url) { noDatabaseClient = !$0 }
                }
            },
            properties: { vault.error = nil; propertiesPresented = true },
            duplicate: { vault.error = nil; duplicating = true },
            trash: { confirmTrash = true }))
        .sheet(isPresented: $propertiesPresented) { EntryPropertiesEditor(vault: vault, item: item) }
        .sheet(isPresented: $duplicating, onDismiss: {
            if let id = pendingDuplicateID { pendingDuplicateID = nil; duplicated(id) }
        }) {
            DuplicateEntryEditor(vault: vault, item: item) { pendingDuplicateID = $0 }
        }
        .confirmationDialog("Move “\(item.name)” to Trash?", isPresented: $confirmTrash, titleVisibility: .visible) {
            Button("Move to Trash", role: .destructive) {
                Task {
                    if !(await vault.setTrashed(itemID: item.id, trashed: true)) {
                        trashFailure = vault.error ?? "Could not move this item. Sync and try again."
                    }
                }
            }
        } message: {
            Text("It will stop appearing in AutoFill. You can restore it from Trash until your server removes it.")
        }
        .alert("Could not move item", isPresented: Binding(get: { trashFailure != nil }, set: { if !$0 { trashFailure = nil } })) {
            Button("OK") { trashFailure = nil }
        } message: { Text(trashFailure ?? "") }
        .alert("No database client", isPresented: $noDatabaseClient) {
            Button("OK") {}
        } message: {
            Text("Install an app that opens database links, such as TablePlus.")
        }
        .onChange(of: vault.isUnlocked) { _, unlocked in
            if !unlocked { propertiesPresented = false; duplicating = false; confirmTrash = false; trashFailure = nil }
        }
    }
}

struct ItemMenuActions: View {
    let vault: VaultSession
    let item: VaultItem
    let openDatabase: () -> Void
    let properties: () -> Void
    let duplicate: () -> Void
    let trash: () -> Void

    private var actions: (database: Bool, properties: Bool, duplicate: Bool, trash: Bool) {
        let settled = vault.pendingChange(for: item.id) == nil
        return (item.database != nil && vault.canReveal(item),
                item.canEditProperties && vault.canEditDisplayedItem(item),
                item.canDuplicate && vault.canReveal(item) && settled,
                item.canTrash && vault.canReveal(item) && settled)
    }

    var hasActions: Bool {
        let actions = actions
        return actions.database || actions.properties || actions.duplicate || actions.trash
    }

    var body: some View {
        let actions = actions
        Group {
            if actions.database {
                Button("Open in database client", action: openDatabase)
                if actions.properties || actions.duplicate { Divider() }
            }
            if actions.properties { Button("Tags, fields and folder…", action: properties) }
            if actions.duplicate { Button("Duplicate…", action: duplicate) }
            if actions.trash {
                Divider()
                Button("Move to Trash…", role: .destructive, action: trash)
            }
        }
        .disabled(vault.busy)
    }
}

/// The item's contents, in groups. Mirrors `ItemTypeDetails` and the login fields of the iOS detail.
private struct ItemFields: View {
    let vault: VaultSession
    let item: VaultItem
    let health: PasswordHealth.Finding?
    let copy: (String, TimeInterval) -> Void
    @Environment(\.openURL) private var openURL

    private func copy60(_ value: String) { copy(value, 60) }

    var body: some View {
        if let health { healthGroup(health) }
        if item.isLogin || item.username != nil || item.password != nil || !(item.totp ?? "").isEmpty {
            KitGroup {
                if let username = item.username { KitFieldRow("Username", value: username, onCopy: copy60) }
                if let password = item.password { row("Password", password, secret: true) }
                if !(item.totp ?? "").isEmpty { CodeRow(vault: vault, itemID: item.id, copy: copy) }
                if item.passkeyCount > 0 { KitFieldRow(item.passkeyCount == 1 ? "Passkey" : "Passkeys", value: passkeySummary, copyable: false, onCopy: copy60) }
            }
        }
        typeGroups
        if !item.uris.isEmpty {
            KitGroup(item.uris.count == 1 ? nil : "Websites") {
                ForEach(Array(item.uris.enumerated()), id: \.offset) { _, uri in
                    if let value = uri.uri {
                        KitFieldRow("Website", value: value, onCopy: copy60) {
                            if let url = URL(string: value), ["https", "http"].contains(url.scheme?.lowercased()) {
                                KitIconButton(.openLink, help: "Open in browser") { openURL(url) }
                            }
                        }
                    }
                }
            }
        }
        if let notes = item.notes, !notes.isEmpty {
            KitGroup("Notes") {
                Text(verbatim: notes)
                    .font(.kitBody)
                    .lineSpacing(3)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, Kit.rowInset)
                    .padding(.vertical, 11)
            }
        }
        if !item.tags.isEmpty {
            KitGroup("Tags") {
                TagLabels(tags: item.tags).padding(12).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        if !item.displayFields.filter({ $0.name != VaultTags.fieldName }).isEmpty {
            KitGroup("Custom fields") {
                ForEach(Array(item.displayFields.filter { $0.name != VaultTags.fieldName }.enumerated()), id: \.offset) { _, field in
                    let name = field.name ?? "Field"
                    if field.type == .linked && field.value == nil {
                        KitRow(name) { KitValue("Linked to another field") }
                    } else {
                        row(name, field.type == .boolean ? (field.value == "true" ? "Yes" : "No") : field.value ?? "Empty",
                            secret: field.type == .hidden, copyable: field.type != .linked && field.value != nil)
                    }
                }
            }
        }
        PasswordHistoryGroup(vault: vault, itemID: item.id, copy: copy60)
        AttachmentsGroup(vault: vault, item: item, copy: copy60)
    }

    /// The passkey itself stays private: the row only says that one is saved, and since when.
    private var passkeySummary: String {
        let saved = item.passkeyCount == 1 ? "Saved" : "\(item.passkeyCount) saved"
        guard let created = item.passkeyCreated else { return saved }
        return "\(saved) \(item.passkeyCount == 1 ? "on" : "since") \(created.formatted(date: .abbreviated, time: .omitted))"
    }

    private func healthGroup(_ finding: PasswordHealth.Finding) -> some View {
        let website = item.uris.compactMap { $0.uri.flatMap(RecentPasswordSelection.origin).flatMap(URL.init(string:)) }
            .first { $0.scheme == "https" }
        return KitGroup("Password health", footer: "Change the password on the website first, then save the new password in Vault.") {
            KitNotice(finding.summary, icon: .warning, tone: .warning) {
                if let website { Button("Open Website") { openURL(website) }.buttonStyle(.kit) }
            }
        }
    }

    /// Field values copy by default, including card and identity fields. The type's own
    /// group has no title: the header already names the entry, and the group then starts level with
    /// the list's first row.
    @ViewBuilder private var typeGroups: some View {
        if let database = item.database {
            KitGroup {
                row("Driver", database.driverTitle, copyable: true)
                row("Host", database.host, copyable: true)
                row("Port", String(database.port), copyable: true)
                row("Database", database.database, copyable: true)
                row("Username", database.username, copyable: true)
                row("Password", database.password, secret: true, copyable: true)
                row("TLS", database.tlsTitle, copyable: true)
            }
            if let sshHost = database.sshHost {
                KitGroup("SSH tunnel") {
                    row("Host", sshHost, copyable: true)
                    row("Port", database.sshPort.map(String.init) ?? "22", copyable: true)
                    row("User", database.sshUser, copyable: true)
                }
            }
        } else if item.type == .sshKey {
            KitGroup {
                if item.canViewSecrets {
                    let source = vault.sshPrivateKeySource(itemID: item.id)
                    SSHPrivateKeyField(allowed: VaultDemo.enabled || source != nil, authorized: {
                        if VaultDemo.enabled { return vault.isUnlocked }
                        guard let source else { return false }
                        return vault.sshPrivateKeySource(itemID: item.id) == source
                    }) {
                        #if DEBUG
                        if VaultDemo.enabled { return VaultDemo.savedSSHKey.privateKey }
                        #endif
                        guard let source else { throw CancellationError() }
                        return try await vault.sshPrivateKey(itemID: item.id, source: source)
                    }
                    .id(source)
                }
                row("Public key", item.sshPublicKey, mono: true, copyable: true)
                row("Fingerprint", item.sshFingerprint, mono: true, copyable: true)
            }
        } else if item.type == .card && item.canViewSecrets {
            KitGroup {
                if let card = item.card {
                    row("Cardholder", card.cardholderName)
                    row("Brand", card.brand)
                    row("Number", card.number, secret: true)
                    row("Expires", [card.expMonth, card.expYear].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " / "))
                    row("CVC", card.code, secret: true)
                } else {
                    KitNotice("No card fields saved.", icon: .card)
                }
            }
        } else if item.type == .identity && item.canViewSecrets {
            KitGroup {
                if let identity = item.identity {
                    row("Title", identity.title)
                    row("First name", identity.firstName)
                    row("Middle name", identity.middleName)
                    row("Last name", identity.lastName)
                    row("Username", identity.username)
                    row("Company", identity.company)
                    row("Email", identity.email)
                    row("Phone", identity.phone)
                    row("Address", identity.address1)
                    row("Address 2", identity.address2)
                    row("Address 3", identity.address3)
                    row("City", identity.city)
                    row("Region", identity.state)
                    row("Postal code", identity.postalCode)
                    row("Country", identity.country)
                    row("SSN", identity.ssn, secret: true)
                    row("Passport", identity.passportNumber, secret: true)
                    row("Licence", identity.licenseNumber, secret: true)
                } else {
                    KitNotice("No identity fields saved.", icon: .identity)
                }
            }
        } else if !item.isLogin && item.type != .login && item.type != .secureNote {
            KitGroup { KitNotice("This item type is not fully supported yet. Only notes and custom fields are shown.") }
        }
    }

    @ViewBuilder private func row(_ label: String, _ value: String?, secret: Bool = false, mono: Bool = false, copyable: Bool = true) -> some View {
        if let value, !value.isEmpty {
            if secret {
                VaultSecretRow(label: label, value: value, authorized: { vault.canReveal(item) },
                               onCopy: copy60, copyable: copyable)
            } else {
                KitFieldRow(label, value: value, mono: mono, copyable: copyable, onCopy: copy60)
            }
        }
    }
}

/// DesignKit's built-in reveal toggles local state. Check the current
/// encrypted snapshot at the eye button itself, even on an already-open row.
struct VaultSecretRow: View {
    let label: String
    let value: String
    let authorized: () -> Bool
    var onCopy: ((String) -> Void)?
    var copyable = true
    var labelWidth = Kit.labelWidth
    @State private var revealed = false

    var body: some View {
        KitFieldRow(label, value: revealed ? value : "••••••••••••", copyValue: value, mono: true,
                    copyable: copyable && onCopy != nil, labelWidth: labelWidth, onCopy: onCopy) {
            KitIconButton(revealed ? .eyeSlash : .eye, help: revealed ? "Hide" : "Show") {
                if revealed { revealed = false }
                else if authorized() { revealed = true }
            }
        }
        .onDisappear { revealed = false }
    }
}

/// A one-time code with the seconds left and a ring. Copying keeps it for the rest of its period.
private struct CodeRow: View {
    let vault: VaultSession
    let itemID: String
    let copy: (String, TimeInterval) -> Void

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            if let code = try? vault.displayedVerificationCode(itemID: itemID, at: context.date), code.period > 0 {
                let period = Double(code.period)
                let remaining = period - context.date.timeIntervalSince1970.truncatingRemainder(dividingBy: period)
                KitFieldRow("Code", value: grouped(code.code), copyValue: code.code, mono: true,
                            onCopy: { value in copy(value, remaining) }) {
                    HStack(spacing: 5) {
                        Text("\(Int(remaining.rounded(.up)))").font(.kitDetail).foregroundStyle(.tertiary).monospacedDigit()
                        ZStack {
                            Circle().stroke(Color.kitSeparator, lineWidth: 1.8)
                            Circle().trim(from: 0, to: remaining / period)
                                .stroke(.secondary, style: StrokeStyle(lineWidth: 1.8))
                                .rotationEffect(.degrees(-90))
                                .animation(.linear(duration: 1), value: remaining)
                        }
                        .frame(width: 12, height: 12)
                    }
                }
            }
        }
    }

    private func grouped(_ code: String) -> String {
        guard code.count == 6 else { return code }
        return "\(code.prefix(3)) \(code.suffix(3))"
    }
}

/// Previous passwords, collapsed until asked for.
struct PasswordHistoryGroup: View {
    let vault: VaultSession
    let itemID: String
    let copy: (String) -> Void
    #if DEBUG
    // VAULT_UI_HISTORY_OPEN=1 opens it, for captures.
    @State var expanded = ProcessInfo.processInfo.environment["VAULT_UI_HISTORY_OPEN"] == "1"
    #else
    @State var expanded = false
    #endif

    private var item: VaultItem? { vault.displayItems.first { $0.id == itemID } }

    var body: some View {
        if let item, vault.canReveal(item), item.canViewSecrets, !item.passwordHistory.isEmpty || item.historyUnavailable {
            KitGroup("Password history", footer: item.historyUnavailable ? "Some password history could not be read. Your current password is still available." : nil) {
                KitDisclosure(isExpanded: $expanded) {
                    Text("\(item.passwordHistory.count) previous password\(item.passwordHistory.count == 1 ? "" : "s")").font(.kitBody)
                } content: {
                    ForEach(Array(item.passwordHistory.enumerated()), id: \.offset) { _, entry in
                        VaultSecretRow(label: entry.lastUsedDate.formatted(date: .abbreviated, time: .omitted),
                                       value: entry.password, authorized: { vault.canReveal(item) }, onCopy: copy)
                            .padding(.horizontal, -Kit.rowInset)
                    }
                }
            }
            .onChange(of: vault.passwordHealthRevision) { _, _ in expanded = false }
            .vaultPrivate()
        }
    }
}

/// Safe to display while the rest of the entry is covered. No file names or other item data.
private struct AttachmentTransferRow: View {
    let vault: VaultSession
    var body: some View {
        HStack(spacing: 10) {
            if let progress = vault.attachmentProgress {
                ProgressView(value: progress).frame(maxWidth: 140)
                Text(progress, format: .percent.precision(.fractionLength(0))).font(.kitDetail).monospacedDigit()
            } else {
                ProgressView().controlSize(.small)
            }
            Text(vault.attachmentStatus ?? "Working…").font(.kitDetail).foregroundStyle(.secondary)
            Spacer()
            Button("Cancel") { vault.cancelAttachmentTransfer() }.buttonStyle(.kit)
        }
        .padding(.horizontal, Kit.rowInset)
        .frame(minHeight: Kit.rowHeight)
    }
}

enum AttachmentText {
    static func decode(_ data: Data) throws -> String {
        guard data.count <= 1_024 * 1_024, !data.contains(0),
              let text = String(data: data, encoding: .utf8) else {
            throw VaultError.message("Only UTF-8 text files up to 1 MB can be copied.")
        }
        return text
    }

    @MainActor static func copy(_ attachmentID: String, from item: VaultItem, vault: VaultSession,
                                copy: (String) -> Void) async throws {
        try Task.checkCancellation()
        let data = try await vault.readAttachment(itemID: item.id, attachmentID: attachmentID)
        let text = try decode(data)
        try Task.checkCancellation()
        guard vault.canReveal(item) else { throw CancellationError() }
        copy(text)
    }
}

/// Files on the item: preview or copy readable files, and manage personal attachments.
private struct AttachmentsGroup: View {
    let vault: VaultSession
    let item: VaultItem
    let copy: (String) -> Void
    @Environment(\.scenePhase) private var scenePhase
    @State private var copyingID: String?
    @State private var copiedID: String?
    #if os(macOS)
    @State private var filePanel: NSOpenPanel?
    #endif
    @State private var choosingFile = false
    @State private var preview: VaultAttachment?
    @State private var removing: VaultAttachment?
    @State private var message: String?

    private var current: VaultItem { vault.items.first { $0.id == item.id } ?? item }
    private var working: Bool { vault.attachmentItemID == item.id }
    private var manageable: Bool { current.canManageAttachments && vault.pendingChange(for: item.id) == nil }

    var body: some View {
        if manageable || !current.attachments.isEmpty || current.unreadableAttachmentCount > 0 {
            KitGroup("Attachments", footer: footer) {
                ForEach(current.attachments) { file in
                    HStack(spacing: 10) {
                        Button { preview = file } label: {
                            HStack(spacing: 10) {
                                KitIconImage(.attachment, size: 13).foregroundStyle(.secondary)
                                Text(verbatim: file.name).font(.kitBody).lineLimit(1).truncationMode(.middle)
                                Spacer(minLength: 8)
                                if let size = file.size { Text(verbatim: size).font(.kitDetail).foregroundStyle(.secondary) }
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(vault.busy)
                        copyButton(for: file)
                        if manageable {
                            KitIconButton(.trash, help: "Remove \(file.name)") { removing = file }.disabled(vault.busy)
                        }
                    }
                    .padding(.leading, Kit.rowInset)
                    .padding(.trailing, 8)
                    .frame(minHeight: Kit.fieldRowHeight)
                }
                if working {
                    AttachmentTransferRow(vault: vault)
                } else if manageable {
                    KitRow("Add a file", detail: "Up to 10 MB") {
                        Button("Choose…", action: chooseFile).buttonStyle(.kit).disabled(vault.busy || vault.attachmentNeedsReview)
                    }
                }
                if vault.attachmentNeedsReview {
                    KitNotice("Sync and check the attachments before adding another file. Remove any incomplete upload first.") {
                        Button("Sync") { Task { await vault.sync(); message = vault.error } }.buttonStyle(.kit).disabled(vault.busy)
                    }
                }
                if let message { KitNotice(message, tone: .error) }
            }
            .confirmationDialog("Remove attachment?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                                titleVisibility: .visible) {
                Button("Remove", role: .destructive) {
                    guard let file = removing else { return }
                    removing = nil
                    message = nil
                    Task {
                        _ = await vault.removeAttachment(itemID: item.id, attachmentID: file.id)
                        message = vault.error
                    }
                }
                Button("Cancel", role: .cancel) { removing = nil }
            } message: {
                Text("Remove “\(removing?.name ?? "this file")” from this entry on all devices?")
            }
            .sheet(item: $preview) { file in
                #if os(macOS)
                AttachmentPreview(vault: vault, item: current, attachment: file).frame(width: 760, height: 620)
                #else
                AttachmentPreview(vault: vault, item: current, attachment: file)
                #endif
            }
            .fileImporter(isPresented: $choosingFile, allowedContentTypes: [.data], allowsMultipleSelection: false) { result in
                switch result {
                case .success(let files): if let file = files.first { upload(file) }
                case .failure(let error):
                    if (error as NSError).code != NSUserCancelledError { message = "Could not open the selected file." }
                }
            }
            .task(id: copyingID) { [id = copyingID] in
                guard let id else { return }
                do {
                    try await AttachmentText.copy(id, from: current, vault: vault, copy: copy)
                    copiedID = id
                } catch {
                    if !Task.isCancelled, !(error is CancellationError), vault.canReveal(current) {
                        message = (error as? VaultError)?.localizedDescription ?? "The attachment could not be copied."
                    }
                }
                if !Task.isCancelled { copyingID = nil }
            }
            .task(id: copiedID) {
                guard copiedID != nil else { return }
                try? await Task.sleep(for: .seconds(1.6))
                if !Task.isCancelled { copiedID = nil }
            }
            .onDisappear { clearCopy() }
            .onChange(of: scenePhase) { _, phase in if phase != .active { clearCopy() } }
            .onChange(of: vault.canReveal(current)) { _, allowed in
                if !allowed {
                    clearCopy()
                    #if os(macOS)
                    filePanel?.cancel(nil); filePanel = nil
                    #endif
                    choosingFile = false; preview = nil; removing = nil; message = nil
                }
            }
        }
    }

    private func copyButton(for file: VaultAttachment) -> some View {
        let copying = copyingID == file.id
        let copied = copiedID == file.id
        let label = copying ? "Copying \(file.name)" : copied ? "Copied \(file.name)" : "Copy contents of \(file.name)"
        return KitIconButton(copying ? .sync : copied ? .check : .copy, help: label, spinning: copying) {
            guard copyingID == nil, !vault.busy else { return }
            message = nil
            copiedID = nil
            copyingID = file.id
        }
        .accessibilityLabel(label)
        .disabled(vault.busy || copyingID != nil || scenePhase != .active)
    }

    private func clearCopy() {
        copyingID = nil
        copiedID = nil
    }

    private var footer: String? {
        current.unreadableAttachmentCount > 0 ? "Some attachments could not be read. Sync, or check this entry in Bitwarden." : nil
    }

    private func upload(_ file: URL) {
        guard vault.canReveal(current) else { return }
        Task {
            _ = await vault.uploadAttachment(itemID: item.id, file: file)
            message = vault.error
        }
    }

    private func chooseFile() {
        message = nil
        #if os(iOS)
        choosingFile = true
        #else
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.data]
        panel.prompt = "Add File"
        filePanel = panel
        panel.begin { response in
            filePanel = nil
            guard response == .OK, let file = panel.url else { return }
            upload(file)
        }
        #endif
    }
}

#if os(iOS)
/// The detail's own bar in a column, or the navigation bar's items on iPhone.
private struct DetailChrome<Bar: View, Items: ToolbarContent>: ViewModifier {
    let inColumn: Bool
    let bar: Bar
    @ToolbarContentBuilder let items: () -> Items

    init(inColumn: Bool, bar: Bar, @ToolbarContentBuilder items: @escaping () -> Items) {
        self.inColumn = inColumn
        self.bar = bar
        self.items = items
    }

    func body(content: Content) -> some View {
        if inColumn {
            content.kitBottomFade().kitTopBar { bar }
        } else {
            // No bar background or bottom line, not even while the screen slides in: the bar floats
            // over the fields, which blur softly under it as on the list (2026-10-13).
            content.toolbar { items() }.navigationBarTitleDisplayMode(.inline)
                .toolbarBackgroundVisibility(.hidden, for: .navigationBar)
                .scrollEdgeEffectStyle(.soft, for: .top)
        }
    }
}
#endif
