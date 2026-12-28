import SwiftUI
import DesignKit
import VaultCore

struct TagLabels: View {
    let tags: [String]
    var body: some View {
        Text(verbatim: tags.joined(separator: " · "))
            .font(.kitDetail).foregroundStyle(.secondary)
            .accessibilityLabel("Tags: " + tags.joined(separator: ", "))
    }
}

struct TagFilterView: View {
    let vault: VaultSession
    @Binding var filter: VaultTagFilter
    @State private var managing = false
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    private var tags: [String] {
        var seen = Set<String>()
        return vault.displayItems.filter { vault.hasItemAccess($0) && $0.canViewSecrets }
            .flatMap(\.tags).sorted { $0.localizedStandardCompare($1) == .orderedAscending }
            .filter { seen.insert(VaultTags.key($0)).inserted }
    }
    var body: some View {
        VaultSheet(title: "Filter tags", primary: SheetAction(title: "Done", cancels: true) { dismiss() },
                   size: CGSize(width: 420, height: 460)) {
            KitGroup {
                KitRow("Matching") {
                    KitPicker(selection: $filter.match, options: VaultTagFilter.Match.allCases.map { ($0, $0.rawValue) })
                }
                KitActionRow("Clear filters", icon: .close) { filter.selected = [] }
                KitActionRow("Manage tags", icon: .edit) { managing = true }
            }
            KitGroup("Tags", footer: "Filtering stays on this device while Vault is unlocked.") {
                if tags.isEmpty { KitNotice("No tags yet. Add tags in an entry’s editor.", icon: .allItems) }
                ForEach(tags, id: \.self) { tag in
                    KitRow(tag) {
                        KitSwitch(tag, isOn: Binding(get: { filter.selected.contains(VaultTags.key(tag)) }, set: {
                            if $0 { filter.selected.insert(VaultTags.key(tag)) } else { filter.selected.remove(VaultTags.key(tag)) }
                        }))
                    }
                }
            }
            if !filter.selected.isSubset(of: Set(tags.map(VaultTags.key))) {
                KitGroup { KitNotice("Some selected tags are no longer available. Clear filters to show all entries.", tone: .warning) }
            }
        }
        .sheet(isPresented: $managing) { TagManagementView(vault: vault) }
        .privacySensitive()
        .onChange(of: vault.isUnlocked) { _, unlocked in if !unlocked { filter = VaultTagFilter(); dismiss() } }
    }
}
