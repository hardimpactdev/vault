import SwiftUI
import DesignKit
import VaultCore

/// iPad: the Mac's window. The sidebar on the frosted shell, the list and the detail in its rounded
/// container, and Settings as a page.
struct TabletVaultView: View {
    @Bindable var vault: VaultSession
    /// The owner keeps the place across a lock, so unlocking returns to the same page and entry.
    let nav: VaultNavigation
    let lock: () -> Void

    static func navigation(selection: String? = nil) -> VaultNavigation {
        let nav = VaultNavigation()
        nav.selectedID = selection
        #if DEBUG
        if VaultDemo.enabled {
            switch VaultDemo.screen {
            case "tags-any": nav.tags = VaultTagFilter(selected: ["orbit", "design"], match: .any)
            case "tags-none": nav.tags = VaultTagFilter(selected: ["design", "production"], match: .all)
            case "tags-all": nav.tags = VaultTagFilter(selected: ["orbit", "laravel cloud"], match: .all)
            case "health": nav.open(.health)
            case "trash": nav.open(.trash)
            case "settings": nav.open(.settings)
            default: break
            }
            if let scope = VaultDemo.scope { nav.scope = scope }
            if let section = VaultDemo.section { nav.show(section) }
        }
        #endif
        return nav
    }

    var body: some View {
        VaultWindow(vault: vault, nav: nav, lock: lock) {
            VaultPage("Settings") { EmptyView() } content: {
                SettingsGroups(vault: vault, lock: lock)
            }
            .disabled(vault.busy)
        }
    }
}
