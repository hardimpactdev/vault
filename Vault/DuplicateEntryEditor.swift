import SwiftUI
import DesignKit
import VaultCore

struct DuplicateEntryExplanation: View {
    static let text = "All fields and attachments are copied. The original stays unchanged."
    var body: some View {
        Text(Self.text)
            .font(.footnote).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}

struct DuplicateEntryEditor: View {
    let vault: VaultSession
    private let itemID: String
    private let typeLabel: String
    private let usesLoginEditor: Bool
    private let hadNotes: Bool
    var completed: (String) -> Void
    @State private var revision: String?
    private let allowsEditing: Bool
    @State private var name: String
    @State private var notes: String
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var scenePhase

    init(vault: VaultSession, item: VaultItem, completed: @escaping (String) -> Void) {
        self.vault = vault; itemID = item.id; typeLabel = item.typeLabel; self.completed = completed
        hadNotes = item.notes != nil
        allowsEditing = vault.duplicateAllowsEditing(item)
        usesLoginEditor = item.canEdit && allowsEditing
        _revision = State(initialValue: vault.editRevision(itemID: item.id))
        _name = State(initialValue: usesLoginEditor ? "" : item.name + (allowsEditing ? " copy" : ""))
        _notes = State(initialValue: usesLoginEditor ? "" : item.notes ?? "")
    }
    private func access() -> VaultSession.EditorAccess {
        vault.editorAccess(itemID: itemID, requires: \.canDuplicate)
    }
    private func close() { name = ""; notes = ""; dismiss() }
    private func save() {
        guard access() == .allowed else { return }
        Task {
            if let id = await vault.duplicateEntry(itemID: itemID, revision: revision,
                                                   name: name, notes: allowsEditing || hadNotes ? notes : nil) {
                close(); completed(id)
            }
        }
    }
    var body: some View {
        Group {
            if usesLoginEditor, let item = vault.items.first(where: { $0.id == itemID }) {
                LoginEditor(vault: vault, item: item, duplicating: true, duplicated: completed)
            } else {
                EditorSheet(title: "Duplicate entry",
                            canConfirm: !vault.busy && !vault.hasEditConflict(itemID: itemID, revision: revision)
                                && !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                            canCancel: !vault.busy, disabled: vault.busy,
                            status: vault.busy ? (vault.duplicateStatus ?? "Creating copy…") : nil,
                            size: CGSize(width: 560, height: 460), cancel: close, confirm: save) {
                    VaultEditConflict(vault: vault, itemID: itemID, revision: revision) { current in
                        name = current.name + (allowsEditing ? " copy" : ""); notes = current.notes ?? ""
                        revision = vault.editRevision(itemID: current.id)
                    }
                    let footer: String? = DuplicateEntryExplanation.text
                    EditorSection(typeLabel, footer: footer) {
                        EditorField("Name", text: $name)
                        EditorField("Notes", text: $notes, lines: 4...12, labelHidden: true)
                    }.disabled(!allowsEditing)
                    if !allowsEditing {
                        EditorMessage("This older entry will be copied unchanged. Update it in Bitwarden to edit its copy here.", error: false)
                    }
                    if let error = vault.error { EditorMessage(error) }
                }
            }
        }
        .interactiveDismissDisabled(vault.busy)
        .privacySensitive()
        .overlay { if scenePhase != .active { Rectangle().fill(.background).ignoresSafeArea() } }
        .protectDraft(access, close: close)
        .onChange(of: scenePhase) { _, phase in if phase == .background { close() } }
        .onDisappear { name = ""; notes = "" }
    }
}
