import SwiftUI
import DesignKit
import VaultCore
#if os(iOS)
import UIKit
#endif

// Parts of the vault window that the Mac, iPhone and iPad share. Each platform places them in its
// own navigation.

/// "this Mac", "this iPhone" or "this iPad", for text about where work happens.
enum VaultDevice {
    @MainActor static var this: String {
        #if os(macOS)
        "this Mac"
        #else
        UIDevice.current.userInterfaceIdiom == .pad ? "this iPad" : "this iPhone"
        #endif
    }
}

/// An entry in a list: icon, name and second line, then whether it waits to sync and is a favourite.
struct ItemRow: View {
    let item: VaultItem
    let server: String?
    let selected: Bool
    let pending: Bool
    @State private var hovering = false
    #if os(iOS)
    static let iconSize: CGFloat = 30, height: CGFloat = 30 + 2 * Kit.rowInset, inset: CGFloat = Kit.rowInset
    #else
    static let iconSize: CGFloat = 26, height: CGFloat = 26 + 2 * Kit.rowInset, inset: CGFloat = Kit.rowInset
    #endif

    var body: some View {
        HStack(spacing: 10) {
            ItemIcon(item: item, server: server, size: Self.iconSize)
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: item.name).font(.kitBody).lineLimit(1)
                Text(verbatim: item.listSubtitle).font(.kitDetail).foregroundStyle(.secondary).lineLimit(1)
                if !item.requiresMasterPassword, !item.tags.isEmpty { TagLabels(tags: item.tags).lineLimit(1) }
            }
            Spacer(minLength: 4)
            if pending {
                KitIconImage(.pending, size: 11).foregroundStyle(.secondary).help("Not synced yet")
                    .accessibilityLabel("Not synced yet")
            }
            if item.favorite {
                KitIconImage(.favorite, size: 9.5).foregroundStyle(.tertiary)
            }
        }
        .padding(.horizontal, Self.inset)
        .frame(minHeight: Self.height)
        .padding(.vertical, item.tags.isEmpty || item.requiresMasterPassword ? 0 : 6)
        .background(selected ? Color.kitSelection : hovering ? Color.kitHover : .clear,
                    in: RoundedRectangle(cornerRadius: Kit.Radius.row, style: .continuous))
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
    }
}

/// The vault filter: all vaults, personal, favourites, a folder, or an organization and its collections.
struct ScopeMenu: View {
    let vault: VaultSession
    @Binding var selection: VaultScope
    @State private var foldersPresented = false

    var body: some View {
        KitToolbarGroup {
            Menu {
                ScopeMenuItems(vault: vault, selection: $selection, foldersPresented: $foldersPresented)
            } label: {
                HStack(spacing: 6) {
                    Text(verbatim: selection.title(organizations: vault.organizations, collections: vault.collections, folders: vault.folders))
                        .font(.kitBody.weight(.medium))
                        .lineLimit(1)
                        .truncationMode(.tail)
                    KitIconImage(.upDown, size: 10.5, weight: .semibold).foregroundStyle(.tertiary)
                }
                .padding(.horizontal, 11)
                .frame(height: Kit.toolbarGroupHeight - 4)
                .contentShape(Capsule())
            }
            .menuStyle(.button)
            .buttonStyle(.plain)
            .menuIndicator(.hidden)
            .accessibilityLabel("Filter vaults, favorites and folders")
        }
        .modifier(ScopeChanges(vault: vault, selection: $selection, foldersPresented: $foldersPresented))
    }

}

/// The vault filter's choices, for `ScopeMenu` and for menus that hold it as a submenu (iPhone).
struct ScopeMenuItems: View {
    let vault: VaultSession
    @Binding var selection: VaultScope
    @Binding var foldersPresented: Bool

    var body: some View {
        choice("All vaults", .all)
        choice("Personal", .personal)
        choice("Favorites", .favorites)
        Section("Folders") {
            ForEach(vault.folders) { folder in
                choice(folder.name, .folder(folder.id))
            }
            Button("Manage folders…") { foldersPresented = true }
        }
        ForEach(vault.organizations) { organizationSection($0) }
    }

    /// A menu toggle, so the current choice carries a checkmark on every platform.
    private func choice(_ title: String, _ value: VaultScope) -> some View {
        Toggle(isOn: Binding(get: { selection == value }, set: { if $0 { selection = value } })) {
            Text(verbatim: title)
        }
    }

    private func organizationSection(_ organization: VaultOrganization) -> some View {
        let collections = vault.collections.filter { $0.organizationID == organization.id }
        return Section(organization.name) {
            choice("All in \(organization.name)", .organization(organization.id))
            ForEach(collections) { collection in
                choice(collection.name, .collection(organization.id, collection.id))
            }
        }
    }
}

extension VaultSession {
    func title(of scope: VaultScope) -> String {
        scope.title(organizations: organizations, collections: collections, folders: folders)
    }
}

/// A list or page title with the active vault filter under it, as the iPhone header shows it.
/// The filter line is a button that shows all vaults again. Nothing shows under the title for
/// All vaults.
struct ScopedTitle: View {
    let title: String
    let vault: VaultSession
    @Binding var scope: VaultScope

    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(title).font(.kitTitle).lineLimit(1)
            if scope != .all {
                Button { scope = .all } label: {
                    HStack(spacing: 4) {
                        Text(verbatim: vault.title(of: scope)).font(.kitDetail).foregroundStyle(.secondary).lineLimit(1)
                        KitIconImage(.clear, size: 10).foregroundStyle(.tertiary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("Clear the vault filter")
                .accessibilityLabel("Vault filter: \(vault.title(of: scope))")
                .accessibilityHint("Shows all vaults")
            }
        }
    }
}

/// Keeps the vault filter valid when folders, organizations or collections change, and shows
/// the folder manager.
struct ScopeChanges: ViewModifier {
    let vault: VaultSession
    @Binding var selection: VaultScope
    @Binding var foldersPresented: Bool

    func body(content: Content) -> some View {
        let ids: [String] = vault.collections.map(\.id) + vault.organizations.map(\.id) + vault.folders.map(\.id)
        return content
            .sheet(isPresented: $foldersPresented) { FoldersView(vault: vault) }
            .onChange(of: ids) { _, _ in
                // A lock empties the vault and keeps the vault filter for the next unlock.
                guard vault.isUnlocked else { return }
                if !selection.isAvailable(organizations: vault.organizations, collections: vault.collections, folders: vault.folders) {
                    selection = .all
                }
            }
    }
}

/// Deleted entries, with Restore. The server decides how long they are kept.
struct TrashGroups: View {
    @Bindable var vault: VaultSession
    let scope: VaultScope
    let search: String
    @State private var restored: String?

    private var items: [VaultItem] {
        vault.trash.filter { scope.includes($0) && VaultSearch.matches($0, query: search) }
            .sorted { ($0.deletedAt ?? .distantPast) > ($1.deletedAt ?? .distantPast) }
    }

    var body: some View {
        if let error = vault.error { KitGroup { KitNotice(error, tone: .error) } }
        if let restored { KitGroup { KitNotice("Restored “\(restored)”.", icon: .restore) } }
        KitGroup(footer: items.isEmpty ? nil : "Restore an entry to use it again. Your server controls how long deleted entries are kept.") {
            if items.isEmpty {
                KitNotice(emptyText, icon: .trash)
            }
            ForEach(items) { item in
                HStack(spacing: 10) {
                    ItemIcon(item: item, server: nil, size: ItemRow.iconSize)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(verbatim: item.name).font(.kitBody).lineLimit(1)
                        Text(verbatim: detail(item)).font(.kitDetail).foregroundStyle(.secondary).lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    if item.canRestore {
                        Button("Restore") {
                            Task { if await vault.setTrashed(itemID: item.id, trashed: false) { restored = item.name } }
                        }
                        .buttonStyle(.kit)
                        .disabled(vault.busy)
                    }
                }
                .padding(.horizontal, Kit.rowInset)
                .padding(.vertical, 9)
            }
        }
        .onChange(of: vault.isUnlocked) { _, unlocked in if !unlocked { restored = nil } }
    }

    private var emptyText: String {
        let filter = scope == .all ? "" : " in \(vault.title(of: scope))"
        if !search.isEmpty { return "No matching entries\(filter)." }
        return scope == .all ? "Trash is empty." : "No deleted entries\(filter). Clear the vault filter to see all of Trash."
    }

    private func detail(_ item: VaultItem) -> String {
        let deleted = item.deletedAt.map { "Deleted \($0.formatted(date: .abbreviated, time: .omitted))" }
        return [deleted, item.organizationID != nil ? "Shared · read-only" : nil].compactMap { $0 }.joined(separator: " · ")
    }
}

enum HealthFilter: String, CaseIterable, Identifiable {
    case all = "All issues", weak = "Weak", reused = "Reused"
    var id: String { rawValue }
}

/// Weak and reused passwords, checked on this device. `open` shows the chosen entry.
struct HealthGroups: View {
    @Bindable var vault: VaultSession
    let scope: VaultScope
    let filter: HealthFilter
    let open: (VaultItem) -> Void

    private var itemsByID: [String: VaultItem] {
        Dictionary(vault.items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
    }

    private var findings: [PasswordHealth.Finding] {
        let items = itemsByID
        return (vault.passwordHealth?.findings ?? []).filter { items[$0.id].map(scope.includes) == true }
    }

    private var visible: [PasswordHealth.Finding] {
        let items = itemsByID
        return findings.filter { filter == .all || (filter == .weak ? $0.weak : $0.reused) }
            .sorted { lhs, rhs in
                if (lhs.weak && lhs.reused) != (rhs.weak && rhs.reused) { return lhs.weak && lhs.reused }
                return (items[lhs.id]?.name ?? "").localizedStandardCompare(items[rhs.id]?.name ?? "") == .orderedAscending
            }
    }

    var body: some View {
        if let report = vault.passwordHealth {
            KitGroup(footer: footer(report)) {
                KitRow("Weak passwords") { KitValue("\(findings.filter(\.weak).count)") }
                KitRow("Reused passwords") { KitValue("\(findings.filter(\.reused).count)") }
            }
            KitGroup(filter == .all ? "Issues" : filter.rawValue) {
                if visible.isEmpty {
                    let base = filter == .all ? "No weak or reused passwords found" : "No \(filter.rawValue.lowercased()) passwords found"
                    KitNotice(scope == .all ? base + "." : base + " in \(vault.title(of: scope)). Clear the vault filter to check every vault.", icon: .health)
                }
                let items = itemsByID
                ForEach(visible) { finding in
                    if let item = items[finding.id] {
                        ItemOptions(vault: vault, item: item, duplicated: { id in
                            if let item = vault.displayItems.first(where: { $0.id == id }) { open(item) }
                        }) { menu in
                            Button { open(item) } label: { row(item, finding) }
                                .buttonStyle(.plain)
                                .contextMenu { menu }
                        }
                    }
                }
            }
        } else {
            KitGroup {
                HStack(spacing: 10) {
                    ProgressView().controlSize(.small)
                    Text("Checking passwords on \(VaultDevice.this)…").font(.kitBody)
                }
                .padding(.horizontal, Kit.rowInset)
                .frame(minHeight: Kit.rowHeight)
            }
        }
    }

    private func footer(_ report: PasswordHealth.Report) -> String {
        var text = "Checked \(report.checked) passwords on \(VaultDevice.this). Strength and reuse only; this is not a breach check."
        if report.excluded > 0 { text += " \(report.excluded) logins without an accessible password were not checked." }
        return text
    }

    private func row(_ item: VaultItem, _ finding: PasswordHealth.Finding) -> some View {
        HStack(spacing: 10) {
            ItemIcon(item: item, server: vault.cache?.server, size: ItemRow.iconSize)
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: item.name).font(.kitBody).lineLimit(1)
                Text(verbatim: [item.username, finding.summary].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · "))
                    .font(.kitDetail).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 8)
            KitIconImage(.chevronRight, size: 11).foregroundStyle(.tertiary)
        }
        .padding(.horizontal, Kit.rowInset)
        .padding(.vertical, 9)
        .contentShape(Rectangle())
    }
}
