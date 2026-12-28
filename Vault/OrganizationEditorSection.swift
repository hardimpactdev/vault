import SwiftUI
import DesignKit
import VaultCore

/// Ownership is chosen only for a new entry. Editing never transfers an entry or changes its collections.
struct OrganizationEditorSection: View {
    let vault: VaultSession
    let itemID: String?
    @Binding var collectionID: String
    private var item: VaultItem? { vault.items.first { $0.id == itemID } }
    private var shared: Bool { item?.organizationID != nil || !collectionID.isEmpty }
    private var destinations: [(String, String)] {
        var options = [("", "Personal vault")] + vault.sharedCreationCollections.map { collection in
            let org = vault.organizations.first { $0.id == collection.organizationID }?.name ?? "Organization"
            return (collection.id, "\(org) · \(collection.name)")
        }
        if !collectionID.isEmpty, !options.contains(where: { $0.0 == collectionID }) {
            options.append((collectionID, "Collection unavailable"))
        }
        return options
    }
    var body: some View {
        if itemID == nil, !vault.sharedCreationCollections.isEmpty || !collectionID.isEmpty {
            KitGroup("Save in") {
                KitRow("Vault") {
                    KitPicker(selection: $collectionID, options: destinations)
                }
            }
        }
        if shared {
            KitGroup {
                if let item, let organization = vault.organizations.first(where: { $0.id == item.organizationID }) {
                    KitRow("Organization") { KitValue(organization.name) }
                    KitRow("Collections") { KitValue(vault.collections.filter { item.collectionIDs.contains($0.id) && $0.organizationID == item.organizationID }.map(\.name).joined(separator: " · ")) }
                }
                KitNotice(vault.syncIssue == .offline ? OrganizationEditing.offline : "Shared changes save online for everyone with access. They are never queued offline. Folder and favorite choices apply only to you.",
                          icon: .info, tone: vault.syncIssue == .offline ? .warning : .info)
                if itemID == nil, !collectionID.isEmpty, vault.sharedDestination(collectionID: collectionID) == nil {
                    KitNotice("Collection access changed. Choose an available destination.", tone: .error)
                }
            }
        }
    }
}
