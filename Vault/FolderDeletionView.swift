import SwiftUI
import DesignKit
import VaultCore

struct FolderDeletionView: View {
    let vault: VaultSession
    let preview: FolderDeletionPreview
    @State private var destination: FolderEntryDestination
    @State private var result: FolderDeletionResult?
    @State private var applying = false
    @State private var task: Task<Void, Never>?
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var phase
    init(vault: VaultSession, preview: FolderDeletionPreview, destination: FolderEntryDestination = .noFolder, result: FolderDeletionResult? = nil) {
        self.vault = vault; self.preview = preview
        _destination = State(initialValue: destination); _result = State(initialValue: result)
    }
    var body: some View {
        VaultSheet(title: result == nil ? "Delete folder" : "Folder changes", status: applying ? "Saving…" : nil,
                   secondary: result == nil ? SheetAction(title: "Cancel", enabled: !applying, cancels: true) { dismiss() } : nil,
                   primary: SheetAction(title: result == nil ? "Delete folder" : "Done", enabled: !applying && (result != nil || preview.canApply),
                                        cancels: result != nil) {
                       if result != nil { dismiss(); return }
                       applying = true
                       task = Task { result = await vault.deleteFolder(preview, destination: destination); applying = false }
                   }, size: CGSize(width: 540, height: 600)) {
            KitGroup {
                KitRow("Folder") { KitValue(preview.folder.name) }
                if result == nil {
                    KitRow("Move entries to") { KitPicker(selection: $destination, options: FolderEntryDestination.allCases.map { ($0, $0.rawValue) }) }
                }
            }
            if let result {
                KitGroup {
                    KitNotice(result.deleted ? "Folder deleted. All \(result.total) entries were kept\(destination == .trash ? " in Trash" : "") without a folder."
                              : "\(result.completed) of \(result.total) entries confirmed. Folder deletion is not complete.", icon: result.deleted ? .check : .info)
                    if let issue = result.issue { KitNotice(issue, tone: result.id == nil ? .error : .warning) }
                    if result.id != nil { KitNotice("Open Pending changes to check progress or stop the remaining work. Confirmed changes stay.") }
                }
            } else {
                KitGroup {
                    KitNotice(destination == .noFolder ? "Keep every entry. Active entries move to No folder; entries already in Trash stay there. Tags stay unchanged."
                              : "Move active entries to Trash. Entries already in Trash stay there. The server may permanently delete trashed entries later.", tone: .warning)
                }
            }
            KitGroup(result == nil ? "\(preview.entries.count) \(preview.entries.count == 1 ? "entry" : "entries")" : "Reviewed entries", footer: result?.deleted == true ? "Entry contents and tags were kept." : "Changes are saved encrypted on this device and sync separately. The folder stays until entry changes are confirmed. A changed entry stops the batch for review.") {
                if preview.entries.isEmpty { KitNotice("This folder is empty. No entries will change.", icon: .folder) }
                ForEach(preview.entries) { entry in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(verbatim: entry.name).font(.kitBody)
                        Text(entry.alreadyTrashed ? "Stays in Trash · folder removed" : "\(result == nil ? "Moves to" : result?.deleted == true ? "Moved to" : "Planned destination:") \(destination.rawValue)")
                            .font(.kitDetail).foregroundStyle(.secondary)
                        if let issue = entry.issue { KitNotice(issue, tone: .warning) }
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(Kit.rowInset)
                }
            }
            if !preview.canApply { KitGroup { KitNotice("Resolve the listed entries, then open a new preview. Nothing will change from this preview.", tone: .error) } }
        }
        .disabled(applying)
        .privacySensitive().interactiveDismissDisabled(applying)
        .overlay { if phase != .active || !vault.isUnlocked { Color.kitContent.ignoresSafeArea() } }
        .onChange(of: phase) { _, value in if value == .background { task?.cancel(); dismiss() } }
        .onChange(of: vault.isUnlocked) { _, value in if !value { dismiss() } }
        .onDisappear { task?.cancel() }
    }
}

struct PendingFolderDeletionRows: View {
    let vault: VaultSession
    let pending: PendingFolderSummary
    @State private var stopping: PendingFolderDeletion?
    var body: some View {
        KitGroup(pending.name) {
            KitNotice(pending.job.status, tone: pending.job.effectiveState == .queued ? .info : .warning)
            KitRow("Destination") { KitValue(pending.job.destination.rawValue) }
            ForEach(pending.job.members, id: \.id) { member in
                let item = (vault.items + vault.trash).first { $0.id == member.id }
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: item.flatMap { ($0.canViewSecrets || $0.deletedAt != nil) && !$0.requiresMasterPassword ? $0.name : nil } ?? "Unavailable entry").font(.kitBody)
                    Text(member.alreadyTrashed ? "Stays in Trash" : member.completed ? "Moved to \(pending.job.destination.rawValue)" : member.submitted ? "Write not confirmed · sync to check" : "Not changed by this operation")
                        .font(.kitDetail).foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, alignment: .leading).padding(Kit.rowInset)
            }
            KitActionRow("Stop remaining changes", icon: .close) { stopping = pending.job }
        }
        .confirmationDialog("Stop the remaining folder changes? Confirmed changes stay. Sync, then open a new folder preview to continue.", isPresented: Binding(
            get: { stopping != nil }, set: { if !$0 { stopping = nil } }
        ), presenting: stopping) { reviewed in
            Button("Stop remaining changes", role: .destructive) { Task { await vault.stopFolderDeletion(reviewed) } }
        }
    }
}
