import SwiftUI
import BitwardenSdk
import DesignKit
import VaultCore

extension EntryProperties {
    /// Reload the whole draft together. The section uses the revision as its
    /// identity so validation errors and revealed fields also start fresh.
    init(reloading item: VaultItem, clearing newTag: inout String) {
        newTag = ""
        self.init(item: item)
    }

    enum Move { case up, down }

    private func moveIndices(_ id: UUID, _ direction: Move) -> (Int, Int)? {
        let visible = fields.indices.filter { !fields[$0].isTagMarker }
        guard let row = visible.firstIndex(where: { fields[$0].id == id }) else { return nil }
        let next = row + (direction == .up ? -1 : 1)
        guard visible.indices.contains(next) else { return nil }
        return (visible[row], visible[next])
    }

    func canMove(_ id: UUID, _ direction: Move) -> Bool { moveIndices(id, direction) != nil }

    mutating func move(_ id: UUID, _ direction: Move) {
        guard let (from, to) = moveIndices(id, direction) else { return }
        fields.swapAt(from, to)
    }

    /// Adds a tag typed in "New tag" but not added yet, so Save keeps it. Returns the problem when
    /// the tag cannot be added; the typed text then stays in the field.
    mutating func commitTypedTag(_ text: inout String) -> String? {
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, tagIssue == nil else { return nil }
        do { try setTags(tags + [text]); text = ""; return nil }
        catch { return error.localizedDescription }
    }
}

/// Organize, tags and custom fields. The editor that hosts it owns `newTag`: it commits a typed
/// tag on Save (`commitTypedTag`) and holds Return while one is typed, so Return adds it.
struct EntryPropertiesSection: View {
    let vault: VaultSession
    @Binding var draft: EntryProperties
    @Binding var newTag: String
    @State private var revealed: Set<UUID> = []
    @State private var foldersPresented = false
    @State private var tagError: String?

    private func addTag() {
        tagError = draft.commitTypedTag(&newTag)
    }
    private var folderOptions: [(value: String?, title: String)] {
        var options: [(value: String?, title: String)] = [(nil, "No folder")]
        if let id = draft.folderID, !vault.folders.contains(where: { $0.id == id }) { options.append((id, "Unavailable folder")) }
        return options + vault.folders.map { ($0.id, $0.name) }
    }

    var body: some View {
        EditorSection("Organize") {
            EditorToggle("Favorite", isOn: $draft.favorite)
            EditorPicker("Folder", selection: $draft.folderID, options: folderOptions)
            EditorAction("Manage folders", icon: .folder) { foldersPresented = true }
        }
        EditorSection("Tags", footer: "Tags can overlap. Each entry still has one folder.") {
            ForEach(draft.tags, id: \.self) { tag in
                HStack {
                    Text(verbatim: tag).font(.kitBody)
                    Spacer()
                    KitIconButton(.remove, help: "Remove tag") {
                        do { try draft.setTags(draft.tags.filter { $0 != tag }); tagError = nil }
                        catch { tagError = error.localizedDescription }
                    }
                }.padding(12)
            }
            if draft.tagIssue == nil {
                EditorField("New tag", text: $newTag, prompt: "Orbit, Laravel Cloud…")
                    .onSubmit(addTag)
                    .submitLabel(.done)
                EditorAction("Add tag", action: addTag)
                    .disabled(newTag.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        if let issue = tagError ?? draft.tagIssue { EditorMessage(issue) }
        EditorSection("Custom fields") {
            ForEach($draft.fields) { $field in
                if !field.isTagMarker {
                    CustomFieldRow(field: $field, revealed: revealed.contains(field.id)) { fieldActions(field) }
                    if field.usesReservedName, let issue = draft.reservedNameIssue { KitNotice(issue, tone: .error) }
                }
            }
            Menu { addFieldActions } label: { KitActionLabel("Add field", icon: .plus) }
                .menuStyle(.button).buttonStyle(KitRowButtonStyle()).menuIndicator(.hidden)
                .disabled(draft.fields.count >= 128)
        }
        .sheet(isPresented: $foldersPresented) { FoldersView(vault: vault) }
        .onDisappear { revealed = [] }
    }
    @ViewBuilder private func fieldActions(_ field: CustomFieldDraft) -> some View {
        if field.type == .hidden {
            Button(revealed.contains(field.id) ? "Hide value" : "Show value", systemImage: "eye") {
                if !revealed.insert(field.id).inserted { revealed.remove(field.id) }
            }
        }
        Button("Move up", systemImage: "arrow.up") { draft.move(field.id, .up) }
            .disabled(!draft.canMove(field.id, .up))
        Button("Move down", systemImage: "arrow.down") { draft.move(field.id, .down) }
            .disabled(!draft.canMove(field.id, .down))
        Button("Delete field", systemImage: "trash", role: .destructive) { draft.fields.removeAll { $0.id == field.id } }
    }
    @ViewBuilder private var addFieldActions: some View {
        Button("Text") { draft.fields.append(CustomFieldDraft()) }
        Button("Hidden") { draft.fields.append(CustomFieldDraft(type: .hidden)) }
        Button("Checkbox") { draft.fields.append(CustomFieldDraft(value: "false", type: .boolean)) }
    }

}

struct EntryPropertiesEditor: View {
    let vault: VaultSession
    let item: VaultItem
    @State private var pending: PendingVaultItem?
    @State private var editToken = UUID()
    @State private var revision: String?
    @State private var draft: EntryProperties
    @State private var newTag = ""
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var phase
    init(vault: VaultSession, item: VaultItem) {
        let pending = vault.pendingChange(for: item.id)
        let item = pending?.item ?? item
        _pending = State(initialValue: pending)
        self.vault = vault; self.item = item; _revision = State(initialValue: vault.editRevision(itemID: item.id))
        _draft = State(initialValue: EntryProperties(item: item))
    }
    private func clear() {
        vault.endPendingEdit(editToken)
        pending = nil; draft = EntryProperties(); newTag = ""
    }
    private func close() { clear(); dismiss() }
    private func save() {
        if let problem = draft.commitTypedTag(&newTag) { vault.error = problem; return }
        Task {
            if let pending { if await vault.savePendingProperties(draft, pending: pending) { close() } }
            else if await vault.saveProperties(draft, itemID: item.id, revision: revision) != nil { close() }
        }
    }
    var body: some View {
        EditorSheet(title: "Tags, fields and folder",
                    canConfirm: draft.reservedNameIssue == nil && (item.organizationID == nil || vault.syncIssue != .offline) && !vault.busy && !(pending == nil && vault.hasEditConflict(itemID: item.id, revision: revision)),
                    canCancel: !vault.busy, disabled: vault.busy, status: vault.busy ? "Saving…" : nil,
                    size: CGSize(width: 560, height: 600), holdsReturn: !newTag.isEmpty, cancel: close, confirm: save) {
            VaultEditConflict(vault: vault, itemID: pending == nil ? item.id : nil, revision: revision) { current in
                draft = EntryProperties(reloading: current, clearing: &newTag); revision = vault.editRevision(itemID: current.id)
            }
            OrganizationEditorSection(vault: vault, itemID: item.id, collectionID: .constant(""))
            EntryPropertiesSection(vault: vault, draft: $draft, newTag: $newTag)
                .id(revision)
            if let error = vault.error { EditorMessage(error) }
        }
        .interactiveDismissDisabled(vault.busy).privacySensitive()
        .overlay { if phase != .active { Rectangle().fill(.background).ignoresSafeArea() } }
        .onAppear { vault.beginPendingEdit(pending, token: editToken) }
        .protectDraft({ vault.editorAccess(itemID: item.id, pending: pending, requires: \.canEditProperties) }, close: close)
        .onChange(of: phase) { _, phase in if phase == .background { close() } }
        .onDisappear(perform: clear)
    }
}

struct FoldersView: View {
    let vault: VaultSession
    @State private var editing: VaultFolder?
    @State private var editor = false
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var phase
    var body: some View {
        VaultSheet(title: "Folders", primary: SheetAction(title: "Done", enabled: !vault.busy, cancels: true) { dismiss() },
                   size: CGSize(width: 460, height: 440)) {
            KitGroup {
                if vault.folders.isEmpty { KitNotice("No folders yet", icon: .folder) }
                ForEach(vault.folders) { folder in
                    KitActionRow(folder.name, icon: .folder) { editing = folder; editor = true }
                        .help("Manage \(folder.name)")
                }
                KitActionRow("New folder", icon: .plus) { editing = nil; editor = true }
            }
            if let error = vault.error { KitGroup { KitNotice(error, tone: .error) } }
        }
        .disabled(vault.busy)
        .sheet(isPresented: $editor) { FolderEditorView(vault: vault, folder: editing) }
        .privacySensitive().interactiveDismissDisabled(vault.busy)
        .overlay { if phase != .active { Rectangle().fill(.background).ignoresSafeArea() } }
        .onChange(of: vault.isUnlocked) { _, unlocked in if !unlocked { editor = false; editing = nil; dismiss() } }
        .onChange(of: phase) { _, value in if value == .background { editor = false; editing = nil; dismiss() } }
    }
}

struct FolderEditorView: View {
    let vault: VaultSession
    let folder: VaultFolder?
    @State private var name: String
    @State private var deletion: FolderDeletionPreview?
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var phase
    init(vault: VaultSession, folder: VaultFolder?) {
        self.vault = vault; self.folder = folder; _name = State(initialValue: folder?.name ?? "")
    }
    var body: some View {
        EditorSheet(title: folder == nil ? "New folder" : "Edit folder",
                    canConfirm: !vault.busy && !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                    canCancel: !vault.busy, disabled: vault.busy, status: vault.busy ? "Saving…" : nil,
                    size: CGSize(width: 420, height: folder == nil ? 240 : 320), cancel: { dismiss() }, confirm: {
                        Task { if await vault.saveFolder(name: name, folder: folder) != nil { dismiss() } }
                    }) {
            EditorSection { EditorField("Name", text: $name, prompt: "Folder name") }
            if let folder {
                KitGroup {
                    KitActionRow("Delete folder…", icon: .trash, role: .destructive) {
                        do { deletion = try vault.previewFolderDeletion(folder) }
                        catch { vault.error = error.localizedDescription }
                    }
                }
            }
            if let error = vault.error { EditorMessage(error) }
        }
        .interactiveDismissDisabled(vault.busy).privacySensitive()
        .sheet(item: $deletion, onDismiss: {
            if let folder, !vault.folders.contains(where: { $0.id == folder.id }) { dismiss() }
        }) { FolderDeletionView(vault: vault, preview: $0) }
        .overlay { if phase != .active { Rectangle().fill(.background).ignoresSafeArea() } }
        .onChange(of: vault.isUnlocked) { _, unlocked in if !unlocked { deletion = nil; name = ""; dismiss() } }
        .onChange(of: phase) { _, value in if value == .background { deletion = nil; name = ""; dismiss() } }
        .onDisappear { name = "" }
    }
}

/// A custom field: its name in the label column, where detail rows show it, then the
/// value and a menu of actions.
private struct CustomFieldRow<Actions: View>: View {
    @Binding var field: CustomFieldDraft
    let revealed: Bool
    @ViewBuilder let actions: Actions
    private enum Part { case name, value }
    @FocusState private var focus: Part?

    var body: some View {
        HStack(spacing: 8) {
            TextField("Field name", text: $field.name, prompt: Text("Name"))
                .textFieldStyle(.plain).font(.kitLabel)
                // A text field keeps the text colour, so the name dims like the labels above it
                // until it is edited.
                .opacity(focus == .name ? 1 : 0.55)
                .frame(width: Kit.inputLabelWidth).disabled(field.type == .linked)
                .focused($focus, equals: .name)
            Group {
                switch field.type {
                case .linked:
                    Text("Linked field, kept as it is").font(.kitBody).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                case .boolean:
                    HStack {
                        Spacer()
                        KitSwitch(field.name, isOn: Binding(get: { field.value == "true" }, set: { field.value = $0 ? "true" : "false" }))
                    }
                default:
                    if field.type == .hidden && !revealed {
                        SecureField("Value", text: $field.value, prompt: Text("Value"))
                    } else {
                        TextField("Value", text: $field.value, prompt: Text("Value"), axis: .vertical).lineLimit(1...6)
                    }
                }
            }
            .textFieldStyle(.plain).font(.kitBody).credentialInput().focused($focus, equals: .value)
            .frame(maxWidth: .infinity, alignment: .leading)
            Menu { actions } label: { KitIconImage(.more, size: 13, weight: .medium) }
                .menuStyle(.button).buttonStyle(.plain).menuIndicator(.hidden).fixedSize()
                .foregroundStyle(.secondary).help("Field actions")
                #if os(iOS)
                .frame(width: 36, height: 36)
                #else
                .frame(width: 24, height: 22)
                #endif
        }
        .padding(.leading, Kit.rowInset)
        .padding(.trailing, 8)
        .padding(.vertical, 6)
        .frame(minHeight: Kit.fieldRowHeight)
        .background(focus != nil ? Color.kitHover : .clear)
    }
}
