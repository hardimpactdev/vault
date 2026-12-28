import SwiftUI
import DesignKit
import VaultCore

/// A page in place of the list and the detail: the title at the left, groups in a centred column.
struct VaultPage<Trailing: View, Content: View>: View {
    let title: String
    /// On the Mac, the vault filter shows under the title (see `ScopedTitle`).
    var vault: VaultSession?
    var scope: Binding<VaultScope>?
    let trailing: Trailing
    let content: Content

    init(_ title: String, vault: VaultSession? = nil, scope: Binding<VaultScope>? = nil,
         @ViewBuilder trailing: () -> Trailing, @ViewBuilder content: () -> Content) {
        self.title = title
        self.vault = vault
        self.scope = scope
        self.trailing = trailing()
        self.content = content()
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) { content }
                .frame(maxWidth: Kit.readableWidth, alignment: .leading)
                .frame(maxWidth: .infinity)
                .padding(.horizontal, Kit.columnMargin)
                .padding(.top, Kit.columnMargin)
                .padding(.bottom, 28)
        }
        .scrollIndicators(.never)
        .kitBottomFade()
        .kitTopBar {
            HStack {
                if let vault, let scope {
                    ScopedTitle(title: title, vault: vault, scope: scope)
                } else {
                    Text(title).font(.kitTitle)
                }
                Spacer()
                trailing
            }
            .padding(.leading, Kit.columnContent)
            .padding(.trailing, Kit.columnMargin)
            .frame(height: Kit.containerBarHeight)
        }
        .background(Color.kitContent)
    }
}

/// Deleted entries, with Restore. The server decides how long they are kept.
struct TrashPage: View {
    @Bindable var vault: VaultSession
    @Bindable var nav: VaultNavigation
    /// The iPad keeps the vault filter at the top of its sidebar; the Mac keeps it in a context
    /// menu, so its pages name it under the title.
    #if os(macOS)
    static let showsScope = true
    #else
    static let showsScope = false
    #endif

    var body: some View {
        VaultPage("Trash", vault: Self.showsScope ? vault : nil, scope: $nav.scope) {
            TrashHeaderSearchField(text: $nav.search).frame(width: 240)
        } content: {
            TrashGroups(vault: vault, scope: nav.scope, search: nav.search)
        }
        .vaultPrivate()
    }
}

/// Weak and reused passwords, checked on this Mac. Choosing one opens it in All items.
struct HealthPage: View {
    @Bindable var vault: VaultSession
    @Bindable var nav: VaultNavigation
    @State private var filter = HealthFilter.all

    var body: some View {
        VaultPage("Password health", vault: TrashPage.showsScope ? vault : nil, scope: $nav.scope) {
            if vault.passwordHealth != nil {
                KitToolbarGroup {
                    KitToolbarPicker(selection: $filter, options: HealthFilter.allCases.map { ($0, $0.rawValue) })
                }
            }
        } content: {
            HealthGroups(vault: vault, scope: nav.scope, filter: filter) { item in
                nav.show(.all); nav.selectedID = item.id
            }
        }
        .task(id: vault.passwordHealthRevision) { await vault.refreshPasswordHealth() }
        .vaultPrivate()
    }
}

/// Trash always shows its search field. Unlike the expanding collection search, it must not
/// take focus (or open the iPad keyboard) on entry, and clearing must leave the field visible.
private struct TrashHeaderSearchField: View {
    @Binding var text: String
    @FocusState private var focused: Bool
    @Environment(\.kitToolbarHeight) private var height

    var body: some View {
        KitToolbarGroup {
            HStack(spacing: 8) {
                KitIconImage(.search, size: 14).foregroundStyle(.secondary)
                TextField("Search Trash", text: $text)
                    .textFieldStyle(.plain).font(.kitBody).focused($focused)
                if text.isEmpty {
                    KitKeyCap(keys: ["⌘F"]).foregroundStyle(.tertiary)
                }
            }
            .padding(.horizontal, 9)
            .frame(height: height - 4)
            if !text.isEmpty {
                KitToolbarButton(icon: .clear, help: "Clear search") { text = "" }
                    .accessibilityLabel("Clear search")
            }
        }
        #if os(macOS)
        .background {
            Button("Search") { focused = true }.keyboardShortcut("f")
                .opacity(0).frame(width: 0, height: 0)
        }
        .onExitCommand { text = ""; focused = false }
        #endif
    }
}
