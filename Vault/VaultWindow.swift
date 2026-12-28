import SwiftUI
import DesignKit
import VaultCore

/// Unlocked, on the Mac and iPad: the sidebar on the frosted shell; the list and the detail, or a
/// page in their place, in the shell's rounded container. Each platform brings its Settings page.
struct VaultWindow<Settings: View>: View {
    let vault: VaultSession
    let nav: VaultNavigation
    let lock: () -> Void
    @ViewBuilder let settings: Settings
    #if os(macOS)
    static var sidebarWidth: CGFloat { 220 }
    #else
    static var sidebarWidth: CGFloat { 260 }
    #endif

    var body: some View {
        KitShell(sidebarWidth: Self.sidebarWidth) {
            VaultSidebar(vault: vault, nav: nav, lock: lock)
        } content: {
            switch nav.page {
            case .settings:
                settings
            case .trash:
                TrashPage(vault: vault, nav: nav)
            case .health:
                HealthPage(vault: vault, nav: nav)
            case nil:
                HStack(spacing: 0) {
                    ItemListColumn(vault: vault, nav: nav).frame(width: 300)
                    KitColumnDivider()
                    DetailColumn(vault: vault, nav: nav).frame(maxWidth: .infinity)
                }
            }
        }
    }
}

/// The sections, the vault filter, sync and lock, Review and Settings.
struct VaultSidebar: View {
    let vault: VaultSession
    @Bindable var nav: VaultNavigation
    let lock: () -> Void
    @State private var pendingPresented = false
    #if os(macOS)
    @State private var foldersPresented = false
    #endif

    private let types: [VaultSection] = [.passwords, .codes, .sshKeys, .databases, .notes, .cards, .identities]

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            #if os(macOS)
            let spacing: CGFloat = 2
            #else
            let spacing: CGFloat = 8
            #endif
            HStack(spacing: spacing) {
                #if os(macOS)
                Spacer()
                #else
                ScopeMenu(vault: vault, selection: $nav.scope)
                Spacer(minLength: 8)
                #endif
                KitToolbarGroup {
                    TimelineView(.periodic(from: .now, by: 15)) { context in
                        KitToolbarButton(icon: .sync, help: syncHelp(at: context.date)) {
                            Task { await vault.sync() }
                        }
                        // DesignKit's toolbar button has a static icon. Keep its layout and
                        // replace only the drawing while the existing sync operation is running.
                        .opacity(vault.isSyncing ? 0 : 1)
                        .overlay {
                            if vault.isSyncing {
                                KitIconImage(.sync, size: Kit.toolbarGroupHeight * 0.43,
                                             weight: .medium, spinning: true)
                                    .foregroundStyle(.secondary)
                                    .allowsHitTesting(false).accessibilityHidden(true)
                            }
                        }
                        .accessibilityLabel(syncHelp(at: context.date))
                        .keyboardShortcut("r")
                        .disabled(vault.busy || vault.isSyncing)
                    }
                    KitToolbarButton(icon: .lock, help: "Lock Vault (⇧⌘L)", action: lock)
                        .accessibilityLabel("Lock Vault (⇧⌘L)")
                        .keyboardShortcut("l", modifiers: [.command, .shift])
                }
                #if !os(macOS)
                .fixedSize()
                .layoutPriority(1)
                #endif
            }
            #if !os(macOS)
            .padding(.leading, Kit.sidebarInset)
            #endif
            .padding(.trailing, 10)
            .frame(height: Kit.barHeight)

            ScrollView {
                VStack(spacing: 1) {
                    #if os(macOS)
                    row(.all).contextMenu {
                        ScopeMenuItems(vault: vault, selection: $nav.scope, foldersPresented: $foldersPresented)
                    }
                    #else
                    row(.all)
                    #endif
                    row(.favorites)
                    KitSectionLabel("Types")
                    ForEach(types.filter { $0 != .identities || count($0) > 0 }) { row($0) }
                    KitSectionLabel("Review")
                    KitSidebarRow(VaultSection.health.rawValue, icon: .health, selected: nav.page == .health) { nav.open(.health) }
                    KitSidebarRow(VaultSection.trash.rawValue, icon: .trash, count: vault.trash.filter(nav.scope.includes).count,
                                  selected: nav.page == .trash) { nav.open(.trash) }
                }
                .padding(.horizontal, Kit.sidebarInset)
            }
            .scrollIndicators(.never)

            VStack(spacing: 1) {
                #if os(macOS)
                if let update = MacVaultCoordinator.shared.updateWatcher.availableUpdate {
                    let watcher = MacVaultCoordinator.shared.updateWatcher
                    let disabled = MacVaultCoordinator.shared.isBusyForUpdate || watcher.isRelaunching
                    KitSidebarRow(watcher.isRelaunching ? "Restarting…" : "Restart to Update", icon: .download, selected: false) {
                        MacVaultCoordinator.shared.restartForUpdate()
                    }
                    .disabled(disabled)
                    .opacity(disabled ? 0.5 : 1)
                    .help(disabled ? "Finish the current operation before restarting Vault." : update.tooltipLabel)
                    .accessibilityLabel("Update ready — Restart Vault")
                }
                #endif
                if vault.hasPendingChanges {
                    KitSidebarRow(vault.pendingIssue == nil ? "Pending changes" : "Review changes", icon: .pending,
                                  count: vault.pendingOperationCount > 0 ? vault.pendingOperationCount : nil,
                                  selected: false) { pendingPresented = true }
                }
                KitSidebarRow("Settings", icon: .settings, selected: nav.page == .settings) { nav.open(.settings) }
            }
            .padding(.horizontal, Kit.sidebarInset)
            .padding(.bottom, Kit.sidebarInset)
        }
        .sheet(isPresented: $pendingPresented) { PendingChangesView(vault: vault) }
        #if os(macOS)
        .modifier(ScopeChanges(vault: vault, selection: $nav.scope, foldersPresented: $foldersPresented))
        #endif
    }

    private func count(_ section: VaultSection) -> Int {
        vault.displayItems.filter { nav.scope.includes($0) && section.includes($0) }.count
    }

    private func row(_ section: VaultSection) -> some View {
        KitSidebarRow(section.rawValue, icon: section.icon, count: count(section),
                      selected: nav.page == nil && nav.section == section) { nav.show(section) }
    }

    private func syncHelp(at date: Date) -> String {
        if vault.isSyncing { return "Syncing…" }
        if let issue = vault.syncIssue { return issue.message }
        guard let last = vault.lastSyncCheck ?? vault.cache?.syncedAt else { return "Sync now (⌘R)" }
        return "Last synced \(Kit.ago(last, now: date)) (⌘R)"
    }
}
