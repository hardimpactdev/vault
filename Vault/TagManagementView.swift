import SwiftUI
import DesignKit
import VaultCore

struct TagManagementView: View {
    let vault: VaultSession
    @State private var editing: String?
    @State private var assigning = false
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var phase
    private var tags: [String] { vault.manageableTagNames }
    var body: some View {
        VaultSheet(title: "Manage tags", primary: SheetAction(title: "Done", cancels: true) { dismiss() },
                   size: CGSize(width: 480, height: 500)) {
            KitGroup(footer: "Changes apply across active entries. Unlocked personal entries and eligible shared logins and notes can change. Shared changes need an online connection. Folders stay the main home for each entry.") {
                if tags.isEmpty { KitNotice("No tags yet. Assign a tag to one or more entries.", icon: .allItems) }
                ForEach(tags, id: \.self) { tag in
                    KitActionRow(tag, icon: .edit) { editing = tag }
                }
                KitActionRow("Assign tag to entries", icon: .plus) { assigning = true }
            }
        }
        .sheet(isPresented: Binding(get: { editing != nil }, set: { if !$0 { editing = nil } })) {
            if let editing { TagOperationEditor(vault: vault, tag: editing) }
        }
        .sheet(isPresented: $assigning) { TagAssignmentView(vault: vault) }
        .privacySensitive()
        .overlay { if phase != .active { Color.kitContent.ignoresSafeArea() } }
        .onChange(of: vault.isUnlocked) { _, value in if !value { editing = nil; assigning = false; dismiss() } }
        .onChange(of: phase) { _, value in if value == .background { editing = nil; assigning = false; dismiss() } }
    }
}

extension VaultSession {
    var manageableTagNames: [String] {
        var seen = Set<String>()
        return displayItems.filter { hasItemAccess($0) && $0.canViewSecrets }.flatMap(\.tags)
            .sorted { $0.localizedStandardCompare($1) == .orderedAscending }
            .filter { seen.insert(VaultTags.key($0)).inserted }
    }
}

struct TagOperationEditor: View {
    enum Action: String, CaseIterable { case rename = "Rename", merge = "Merge", remove = "Delete" }
    let vault: VaultSession
    let tag: String
    @State private var action: Action
    @State private var name: String
    @State private var preview: VaultTagPreview?
    @State private var issue: String?
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var phase
    init(vault: VaultSession, tag: String, action: Action = .rename) {
        self.vault = vault; self.tag = tag
        _action = State(initialValue: action); _name = State(initialValue: action == .rename ? tag : "")
    }
    private var targets: [(String, String)] { [("", "Choose tag")] + vault.manageableTagNames.filter { VaultTags.key($0) != VaultTags.key(tag) }.map { ($0, $0) } }
    private func review() {
        do {
            let operation: VaultTagOperation = switch action {
            case .rename: .rename(tag, name)
            case .merge: .merge(tag, name)
            case .remove: .remove(tag)
            }
            preview = try vault.previewTags(operation); issue = nil
        } catch { issue = error.localizedDescription }
    }
    var body: some View {
        VaultSheet(title: "Edit tag", secondary: SheetAction(title: "Cancel", cancels: true) { dismiss() },
                   primary: SheetAction(title: "Preview", enabled: !vault.busy && (action == .remove || !name.isEmpty)) { review() },
                   size: CGSize(width: 480, height: 380)) {
            KitGroup {
                KitRow("Tag") { KitValue(tag) }
                KitRow("Action") { KitPicker(selection: $action, options: Action.allCases.map { ($0, $0.rawValue) }) }
                if action == .rename { EditorField("New name", text: $name, prompt: "Tag name") }
                if action == .merge { KitRow("Merge into") { KitPicker(selection: $name, options: targets) } }
            }
            if action == .remove { KitGroup { KitNotice("Deleting a tag keeps every entry and its folder.", tone: .warning) } }
            if let issue { KitGroup { KitNotice(issue, tone: .error) } }
        }
        .onChange(of: action) { _, value in name = value == .rename ? tag : ""; issue = nil }
        .sheet(item: $preview) { TagChangePreviewView(vault: vault, preview: $0) }
        .privacySensitive()
        .overlay { if phase != .active { Color.kitContent.ignoresSafeArea() } }
        .onChange(of: phase) { _, value in if value == .background { preview = nil; dismiss() } }
        .onChange(of: vault.isUnlocked) { _, value in if !value { preview = nil; name = ""; dismiss() } }
    }
}

struct TagAssignmentView: View {
    let vault: VaultSession
    @State private var name = ""
    @State private var selected = Set<String>()
    @State private var preview: VaultTagPreview?
    @State private var issue: String?
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var phase
    private var items: [VaultItem] {
        vault.displayItems.filter { $0.canEditProperties && vault.canEditDisplayedItem($0) }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }
    var body: some View {
        VaultSheet(title: "Assign tag", secondary: SheetAction(title: "Cancel", cancels: true) { dismiss() },
                   primary: SheetAction(title: "Preview", enabled: !vault.busy && !name.isEmpty && !selected.isEmpty) {
                       do { preview = try vault.previewTags(.assign(name, selected)); issue = nil }
                       catch { issue = error.localizedDescription }
                   }, size: CGSize(width: 520, height: 560)) {
            KitGroup { EditorField("Tag", text: $name, prompt: "Existing or new tag") }
            KitGroup("Entries", footer: "Only editable, unlocked entries are listed. Shared changes need an online connection. Existing tags stay.") {
                if items.isEmpty { KitNotice("No editable entries available.", icon: .allItems) }
                ForEach(items) { item in
                    KitRow(item.name) {
                        KitSwitch(item.name, isOn: Binding(get: { selected.contains(item.id) }, set: {
                            if $0 { selected.insert(item.id) } else { selected.remove(item.id) }
                        }))
                    }
                }
            }
            if let issue { KitGroup { KitNotice(issue, tone: .error) } }
        }
        .sheet(item: $preview) { TagChangePreviewView(vault: vault, preview: $0) }
        .privacySensitive()
        .overlay { if phase != .active { Color.kitContent.ignoresSafeArea() } }
        .onChange(of: phase) { _, value in if value == .background { preview = nil; dismiss() } }
        .onChange(of: vault.isUnlocked) { _, value in if !value { name = ""; selected = []; preview = nil; dismiss() } }
    }
}

struct TagChangePreviewView: View {
    let vault: VaultSession
    let preview: VaultTagPreview
    @State private var applying = false
    @State private var task: Task<Void, Never>?
    @State private var result: VaultTagResult?
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var phase
    init(vault: VaultSession, preview: VaultTagPreview, initialResult: VaultTagResult? = nil) {
        self.vault = vault; self.preview = preview
        _result = State(initialValue: initialResult)
    }
    var body: some View {
        VaultSheet(title: result == nil ? "Preview changes" : "Tag changes", status: applying ? "Saving…" : nil,
                   secondary: result == nil ? SheetAction(title: "Cancel", enabled: !applying, cancels: true) { dismiss() } : nil,
                   primary: SheetAction(title: result == nil ? "Apply" : "Done",
                                        enabled: !applying && (result != nil || !preview.changed.isEmpty), cancels: result != nil) {
                       if result != nil { dismiss(); return }
                       applying = true
                       task = Task { result = await vault.applyTags(preview); applying = false }
                   }, size: CGSize(width: 540, height: 580)) {
            if let result {
                KitGroup {
                    KitNotice("Saved changes for \(result.completed) of \(result.total) entries. Offline changes wait in Pending changes.", icon: result.complete ? .check : .info)
                }
                if let issue = result.issue { KitGroup { KitNotice(issue, tone: .error) } }
            } else {
                KitGroup { KitNotice(preview.operation.explanation, icon: .info) }
            }
            KitGroup(result == nil ? "\(preview.changed.count) affected entries" : "Reviewed entries", footer: "Each entry is saved separately. If a save fails, completed changes stay. Review again before changing the remaining entries.") {
                if preview.changed.isEmpty { KitNotice("No entries need this change.", icon: .allItems) }
                ForEach(Array(preview.changed.enumerated()), id: \.element.id) { index, entry in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(verbatim: entry.item.name).font(.kitBody)
                        Text("Before: " + labels(entry.before.tags)).font(.kitDetail).foregroundStyle(.secondary)
                        Text((result == nil ? "After: " : "Planned: ") + labels(entry.after.tags)).font(.kitDetail).foregroundStyle(.secondary)
                        if let result { Text(index < result.completed ? "Saved" : "Not confirmed saved — review before retrying").font(.kitDetail) }
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(Kit.rowInset)
                }
            }
            if !preview.skipped.isEmpty {
                KitGroup("Unchanged") {
                    ForEach(preview.skipped) { entry in
                        KitRow(entry.item.name) { Text(entry.issue ?? "Already matches").font(.kitDetail).foregroundStyle(.secondary) }
                    }
                }
            }
        }
        .privacySensitive().interactiveDismissDisabled(applying)
        .overlay { if phase != .active || !vault.isUnlocked { Color.kitContent.ignoresSafeArea() } }
        .onChange(of: vault.isUnlocked) { _, value in if !value { dismiss() } }
        .onChange(of: phase) { _, value in if value == .background { task?.cancel(); dismiss() } }
        .onDisappear { task?.cancel() }
    }
    private func labels(_ tags: [String]) -> String { tags.isEmpty ? "No tags" : tags.joined(separator: ", ") }
}
