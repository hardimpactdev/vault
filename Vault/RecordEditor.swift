import SwiftUI
import DesignKit
import VaultCore

struct RecordEditor: View {
    let vault: VaultSession
    private let itemID: String?
    @State private var collectionID = ""
    @State private var pending: PendingVaultItem?
    @State private var editToken = UUID()
    @State private var revision: String?
    @State private var properties: EntryProperties
    @State private var draft: RecordDraft
    @State private var reveal = false
    @State private var newTag = ""
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var scenePhase

    init(vault: VaultSession, kind: RecordKind, item: VaultItem? = nil, pending: PendingVaultItem? = nil, collectionID: String = "") {
        let pending = pending ?? item.flatMap { vault.pendingChange(for: $0.id) }
        let item = pending?.item ?? item
        self.vault = vault; _pending = State(initialValue: pending)
        _collectionID = State(initialValue: collectionID)
        _properties = State(initialValue: EntryProperties(item: item))
        itemID = item?.id
        _revision = State(initialValue: item.flatMap { vault.editRevision(itemID: $0.id) })
        _draft = State(initialValue: RecordDraft(kind: kind, item: item))
    }

    private func access() -> VaultSession.EditorAccess {
        vault.editorAccess(itemID: itemID, pending: pending, requires: \.canEditRecord)
    }
    private var canEdit: Bool { access() == .allowed }
    private func clear() {
        vault.endPendingEdit(editToken)
        pending = nil; draft = RecordDraft(kind: draft.kind); properties = EntryProperties(); newTag = ""; reveal = false
    }
    private func close() { clear(); dismiss() }
    private func value(_ key: String) -> Binding<String> {
        Binding(get: { draft.values[key] ?? "" }, set: { draft.values[key] = $0 })
    }

    private func save() {
        let destination = vault.sharedDestination(collectionID: collectionID)
        guard collectionID.isEmpty || destination != nil else { vault.error = "Collection access changed. Choose an available destination."; return }
        if let problem = properties.commitTypedTag(&newTag) { vault.error = problem; return }
        draft.properties = properties
        Task {
            if let pending { if await vault.savePendingRecord(draft, pending: pending) { close() } }
            else if await vault.saveRecord(draft, itemID: itemID, revision: revision, shared: destination) != nil { close() }
        }
    }

    var body: some View {
        EditorSheet(title: "\(itemID == nil && pending == nil ? "New" : "Edit") \(draft.kind.title.lowercased())",
                    canConfirm: canEdit && properties.reservedNameIssue == nil && ((!collectionID.isEmpty || vault.items.contains { $0.id == itemID && $0.organizationID != nil }) ? vault.syncIssue != .offline : true)
                        && (collectionID.isEmpty || vault.sharedDestination(collectionID: collectionID) != nil) && !vault.busy && !(pending == nil && vault.hasEditConflict(itemID: itemID, revision: revision))
                        && !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                    canCancel: !vault.busy, disabled: vault.busy, status: vault.busy ? "Saving…" : nil,
                    size: CGSize(width: 560, height: 680), borderedHeader: true, holdsReturn: !newTag.isEmpty,
                    cancel: close, confirm: save) {
            if draft.kind == .secureNote { OrganizationEditorSection(vault: vault, itemID: itemID, collectionID: $collectionID) }
            VaultEditConflict(vault: vault, itemID: pending == nil ? itemID : nil, revision: revision) { item in
                draft = RecordDraft(kind: draft.kind, item: item); properties = EntryProperties(reloading: item, clearing: &newTag)
                revision = vault.editRevision(itemID: item.id); reveal = false
            }
            EditorSection { EditorField("Name", text: $draft.name) }
            if !draft.fields.isEmpty {
                EditorSection(draft.kind.title) {
                    ForEach(draft.fields) { field in
                        EditorField(field.label, text: value(field.id), secure: field.sensitive)
                            .credentialInput()
                    }
                }
            }
            EditorSection("Notes") {
                EditorField("Notes", text: $draft.notes, lines: draft.kind == .secureNote ? 12...24 : 4...12, labelHidden: true)
            }
            EntryPropertiesSection(vault: vault, draft: $properties, newTag: $newTag)
                .id(revision)
            if let error = vault.error { EditorMessage(error) }
        }
        .interactiveDismissDisabled(vault.busy)
        .privacySensitive()
        .overlay { if scenePhase != .active { Rectangle().fill(.background).ignoresSafeArea() } }
        .onAppear { vault.beginPendingEdit(pending, token: editToken) }
        .protectDraft(access, close: close)
        .onChange(of: scenePhase) { _, phase in if phase == .background { close() } }
        .onDisappear(perform: clear)
    }
}

/// A category creates its own type directly; All items and iPhone offer a menu.
struct EntryCreationButton: View {
    let vault: VaultSession
    var section: VaultSection? = nil
    @State private var record: RecordKind?
    @State private var login = false
    @State private var ssh = false
    @State private var database = false

    private var kind: RecordKind? {
        switch section { case .notes: .secureNote; case .cards: .card; case .identities: .identity; default: nil }
    }
    var body: some View {
        Group {
            if let kind {
                Button("New \(kind.title.lowercased())", systemImage: "plus") { vault.error = nil; record = kind }
            } else if section == .sshKeys {
                Button("New SSH key", systemImage: "plus") { vault.error = nil; ssh = true }
            } else if section == .databases {
                Button("New database", systemImage: "plus") { vault.error = nil; database = true }
            } else if section == .passwords || section == .codes {
                Button("New login", systemImage: "plus") { vault.error = nil; login = true }
            } else {
                Menu("New entry", systemImage: "plus") {
                    Button("Login", systemImage: "key") { vault.error = nil; login = true }
                    Button("SSH key", systemImage: "terminal") { vault.error = nil; ssh = true }
                    Button("Database", systemImage: VaultSection.databases.symbol) { vault.error = nil; database = true }
                    ForEach(RecordKind.allCases) { kind in
                        Button(kind.title, systemImage: kind.symbol) { vault.error = nil; record = kind }
                    }
                }
            }
        }
        .disabled(vault.busy || !vault.isUnlocked)
        .sheet(isPresented: $ssh) { SSHKeyEditor(vault: vault) }
        .sheet(item: $record) { RecordEditor(vault: vault, kind: $0) }
        .sheet(isPresented: $login) { LoginEditor(vault: vault) }
        .sheet(isPresented: $database) { DatabaseEditor(vault: vault) }
        .onChange(of: vault.isUnlocked) { _, unlocked in if !unlocked { record = nil; login = false; ssh = false; database = false } }
    }
}
