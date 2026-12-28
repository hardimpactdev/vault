import SwiftUI
import DesignKit
import VaultCore

/// The list column: the section's title with search and New, notices about the vault, and one A–Z
/// list that blurs progressively under the title as it scrolls. ↑ and ↓ move the selection.
struct ItemListColumn: View {
    let vault: VaultSession
    @Bindable var nav: VaultNavigation

    @State private var searching = false
    @State private var tagsPresented = false
    @State private var searchFocusID = UUID()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    // Keep search mode open until explicitly dismissed, including an empty, focused field.
    private var searchActive: Bool { searching || !nav.search.isEmpty }

    private func openSearch() {
        searching = true
        searchFocusID = UUID()
    }

    private func closeSearch() {
        nav.search = ""
        searching = false
    }

    /// Search replaces the whole header, so its close button is the only trailing control.
    private var header: some View {
        ZStack {
            if searchActive {
                KitHeaderSearchField(text: $nav.search, prompt: "Search \(nav.section.rawValue.lowercased())", onClose: closeSearch)
                    #if os(macOS)
                    .background {
                        ListSearchFocus(prompt: "Search \(nav.section.rawValue.lowercased())")
                            .frame(width: 0, height: 0)
                    }
                    #endif
                    .id(searchFocusID)
                    .frame(maxWidth: .infinity)
                    .onKeyPress(.escape) { closeSearch(); return .handled }
                    .transition(.opacity)
            } else {
                HStack(spacing: 8) {
                    #if os(macOS)
                    ScopedTitle(title: nav.section.rawValue, vault: vault, scope: $nav.scope)
                    #else
                    Text(nav.section.rawValue).font(.kitTitle)
                    #endif
                    Spacer()
                    // One glass group: search, tags, then + (DESIGN.md, Top bars).
                    KitToolbarGroup {
                        KitToolbarButton(icon: .search, help: "Search (/ or ⌘F)", action: openSearch)
                            .keyboardShortcut("f")
                        ListTagButton(count: nav.tags.selected.count) { tagsPresented = true }
                        NewItemButton(vault: vault, section: nav.section)
                    }
                }
                .transition(.opacity)
            }
        }
        // The search capsule has equal outer margins; the title aligns with row content.
        .padding(.leading, searchActive ? Kit.columnMargin : Kit.columnContent)
        .padding(.trailing, Kit.columnMargin)
        .frame(height: Kit.containerBarHeight)
        #if os(macOS)
        .background {
            ListSearchKeys(searching: searchActive, open: openSearch, close: closeSearch)
                .frame(width: 0, height: 0)
        }
        #endif
        .animation(reduceMotion ? nil : Kit.Motion.fast, value: searchActive)
        .onChange(of: nav.section) { _, _ in searching = false }
        .onChange(of: nav.page) { _, _ in searching = false }
        #if DEBUG
        // VAULT_UI_SEARCH=<text> opens the list searching, for snapshots.
        .onAppear {
            if let text = ProcessInfo.processInfo.environment["VAULT_UI_SEARCH"] { searching = true; nav.search = text }
        }
        #endif
    }

    private var items: [VaultItem] {
        vault.displayItems
            .filter { nav.tags.includes($0, canReveal: vault.hasItemAccess($0)) && nav.scope.includes($0) && nav.section.includes($0) && VaultSearch.matches($0, query: nav.search) }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    var body: some View {
        let items = items
        ScrollViewReader { proxy in
            KitScrollView {
                notices
                LazyVStack(spacing: 2) {
                    ForEach(items) { item in
                        ItemOptions(vault: vault, item: item, duplicated: { nav.selectedID = $0 }) { menu in
                            ItemRow(item: item, server: vault.cache?.server, selected: nav.selectedID == item.id,
                                    pending: vault.pendingChange(for: item.id) != nil)
                                .onTapGesture { nav.selectedID = item.id }
                                .contextMenu { menu }
                        }
                        .id(item.id)
                    }
                }
                .padding(.horizontal, Kit.columnMargin)
                .padding(.top, Kit.columnMargin)
                .padding(.bottom, 28)
            }
            .scrollIndicators(.never)
            .kitBottomFade()
            .kitTopBar { header }
            .onChange(of: nav.selectedID) { _, id in
                if let id { proxy.scrollTo(id) }
            }
            .onAppear { if let id = nav.selectedID { proxy.scrollTo(id) } }
        }
        .overlay {
            if items.isEmpty {
                let scoped = nav.scope != .all
                let place = scoped ? " in \(vault.title(of: nav.scope))" : ""
                VStack(spacing: 4) {
                    Text(!nav.tags.selected.isEmpty ? "No matching entries\(place)" : nav.search.isEmpty ? "No \(nav.section.rawValue.lowercased())\(place)" : "No results\(place)").font(.kitLabel)
                    if !nav.tags.selected.isEmpty {
                        Text(scoped ? "Change the tag or vault filter to see more entries." : "Change or clear the tag filter to see more entries.")
                            .font(.kitDetail).foregroundStyle(.secondary)
                    } else if scoped {
                        Text("Clear the vault filter to see more entries.")
                            .font(.kitDetail).foregroundStyle(.secondary)
                    } else if nav.search.isEmpty {
                        Text(nav.section == .sshKeys ? "Create or import an SSH key, or sync your vault." : "Create an item, or sync your vault.")
                            .font(.kitDetail).foregroundStyle(.tertiary)
                    }
                }
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 24)
            }
        }
        .sheet(isPresented: $tagsPresented) { TagFilterView(vault: vault, filter: $nav.tags) }
        .background(Color.kitContent)
        .focusable(!searchActive)
        .focusEffectDisabled()
        .onKeyPress(.downArrow) { move(1, in: items); return .handled }
        .onKeyPress(.upArrow) { move(-1, in: items); return .handled }
        .onChange(of: vault.displayItems.map(\.id)) { _, ids in
            // A lock empties the vault and keeps the open entry for the next unlock.
            guard vault.isUnlocked else { return }
            if let selected = nav.selectedID, !ids.contains(selected) { nav.selectedID = nil }
        }
    }

    /// Problems with the vault as a whole sit at the top of the list they affect.
    /// Offer biometric unlock only where the device has it.
    private var offersBiometry: Bool { !vault.biometricEnabled && Biometry.name != nil }

    @ViewBuilder private var notices: some View {
        let messages: [(String, KitNotice<EmptyView>.Tone)] = [
            vault.error.map { ($0, .error) },
            vault.unavailableOrganizationCount > 0 ? ("Some shared vaults could not be unlocked. Sync to retry.", .warning) : nil,
            vault.skippedCount > 0 ? ("\(vault.skippedCount) unsupported or unreadable items are not shown.", .info) : nil
        ].compactMap { $0 }
        if !messages.isEmpty || offersBiometry {
            VStack(spacing: 8) {
                ForEach(messages.indices, id: \.self) { index in
                    KitGroup { KitNotice(messages[index].0, tone: messages[index].1) }
                }
                if offersBiometry, let name = Biometry.name {
                    KitGroup {
                        KitNotice("Unlock with \(name) instead of your master password.", icon: .touchID) {
                            Button("Turn On") { Task { await vault.enableBiometrics() } }
                                .buttonStyle(.kit)
                                .disabled(vault.busy)
                        }
                    }
                }
            }
            .padding(.horizontal, Kit.columnMargin)
            .padding(.top, Kit.columnMargin)
        }
    }

    private func move(_ delta: Int, in items: [VaultItem]) {
        guard !items.isEmpty else { return }
        let index = items.firstIndex { $0.id == nav.selectedID } ?? (delta > 0 ? -1 : items.count)
        nav.selectedID = items[max(0, min(items.count - 1, index + delta))].id
    }
}

/// What + creates. Studio opens editors through `NewItemButton.editor`, so a wrapper added here
/// (such as an outer frame) shows in its captures too.
enum NewEntryKind: Hashable {
    case login, record(RecordKind), ssh(SSHKeyEditor.Mode), database
}

/// The + in the list's top bar, after search. A type section creates its own type; All items and Favorites offer
/// a menu of every type. SSH keys and databases can also be imported.
struct NewItemButton: View {
    let vault: VaultSession
    let section: VaultSection
    @State private var login = false
    @State private var record: RecordKind?
    @State private var ssh: SSHKeyEditor.Mode?
    @State private var database = false
    @State private var tablePlus = false

    private var recordKind: RecordKind? {
        switch section {
        case .notes: .secureNote
        case .cards: .card
        case .identities: .identity
        default: nil
        }
    }

    var body: some View {
        Group {
            if let kind = recordKind {
                KitToolbarButton(icon: .plus, help: "New \(kind.title.lowercased())") { start { record = kind } }
            } else if section == .passwords || section == .codes {
                KitToolbarButton(icon: .plus, help: "New login") { start { login = true } }
            } else if section == .sshKeys {
                KitToolbarMenu(icon: .plus, help: "New SSH key") {
                    Button("Generate SSH key") { start { ssh = .generate } }
                    Button("Import SSH key…") { start { ssh = .importKey } }
                }
            } else if section == .databases {
                KitToolbarMenu(icon: .plus, help: "New database") {
                    Button("New database") { start { database = true } }
                    #if os(macOS)
                    Button("Import from TablePlus…") { start { tablePlus = true } }
                    #endif
                }
            } else {
                KitToolbarMenu(icon: .plus, help: "New item") {
                    Button("Login") { start { login = true } }
                    Button("SSH key") { start { ssh = .generate } }
                    Button("Database") { start { database = true } }
                    ForEach(RecordKind.allCases) { kind in
                        Button(kind.title) { start { record = kind } }
                    }
                }
            }
        }
        .disabled(vault.busy || !vault.isUnlocked)
        .sheet(isPresented: $login) { Self.editor(.login, vault: vault) }
        .sheet(item: $record) { Self.editor(.record($0), vault: vault) }
        .sheet(item: $ssh) { Self.editor(.ssh($0), vault: vault) }
        .sheet(isPresented: $database) { Self.editor(.database, vault: vault) }
        #if os(macOS)
        .sheet(isPresented: $tablePlus) { TablePlusImportView(vault: vault) }
        #endif
        .onChange(of: vault.isUnlocked) { _, unlocked in
            if !unlocked { login = false; record = nil; ssh = nil; database = false; tablePlus = false }
        }
    }

    private func start(_ open: () -> Void) {
        vault.error = nil
        open()
    }

    /// The sheet content for each kind, exactly as + presents it.
    @ViewBuilder static func editor(_ kind: NewEntryKind, vault: VaultSession) -> some View {
        switch kind {
        case .login: LoginEditor(vault: vault)
        case .record(let kind): RecordEditor(vault: vault, kind: kind)
        case .ssh(let mode): SSHKeyEditor(vault: vault, mode: mode)
        case .database: DatabaseEditor(vault: vault)
        }
    }
}

/// The detail column: the selected item, or a quiet empty state.
struct DetailColumn: View {
    let vault: VaultSession
    let nav: VaultNavigation

    var body: some View {
        Group {
            if let id = nav.selectedID, let item = vault.displayItems.first(where: { $0.id == id }) {
                ItemDetailView(vault: vault, item: item, inColumn: true) { nav.selectedID = $0 }.id(item.id)
            } else {
                VStack(spacing: 10) {
                    VaultMarkView(width: 34).opacity(0.12)
                    Text("No item selected").font(.kitLabel).foregroundStyle(.tertiary)
                    HStack(spacing: 4) {
                        KitKeyCap(keys: ["⌘F"]).foregroundStyle(.secondary)
                        Text("to search").font(.kitLabel).foregroundStyle(.tertiary)
                    }
                }
                .padding(.bottom, 40)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .background(Color.kitContent)
    }
}

/// A compact tag control with the same hit area as the other header buttons.
struct ListTagButton: View {
    let count: Int
    let action: () -> Void
    @Environment(\.kitToolbarHeight) private var height
    @State private var hovering = false

    var body: some View {
        Button(action: action) {
            Image(systemName: count == 0 ? "tag" : "tag.fill")
                .font(.system(size: height * 0.43, weight: .medium))
                .frame(width: height - 2, height: height - 4)
                .foregroundStyle(.primary)
                .background(hovering ? Color.kitHover : .clear, in: Capsule())
                .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
        .help(count == 0 ? "Filter tags" : "Filter tags: \(count) selected")
        .accessibilityLabel("Filter tags")
        .accessibilityValue("\(count) selected")
    }
}
