import SwiftUI
import DesignKit

// The parts an entry editor is built from: DesignKit's groups and rows, as in the detail view, in a
// sheet. The Mac sheet has its title at the top and Cancel and Save at the bottom; the iOS sheet
// keeps them in its navigation bar.

/// A button at the foot of a Mac sheet, or in the navigation bar of an iOS sheet.
struct SheetAction {
    let title: String
    var enabled = true
    /// Cancel, or a lone Done that only closes: Escape triggers it on the Mac. A primary action
    /// that cancels keeps Return as well.
    var cancels = false
    let run: () -> Void
}

/// A sheet of groups: the title, the content, a primary action and an optional secondary one.
/// The Mac shows the title at the top and the actions at the bottom right; iOS puts both in the
/// navigation bar, the secondary action leading. `status` shows work in progress.
struct VaultSheet<Content: View>: View {
    let title: String
    var status: String?
    var secondary: SheetAction?
    let primary: SheetAction
    /// The Mac sheet's size; iOS sheets fill the screen.
    var size = CGSize(width: 560, height: 640)
    var borderedHeader = false
    /// While true, Return goes to the focused field (its `onSubmit`) instead of the primary action.
    var holdsReturn = false
    @ViewBuilder let content: Content
    #if DEBUG && os(iOS)
    @State private var demoScrollPosition = ScrollPosition()
    #endif

    var body: some View {
        #if os(macOS)
        KitSheet(title, status: status, borderedHeader: borderedHeader) {
            content
        } actions: {
            if let secondary {
                Button(secondary.title, action: secondary.run).buttonStyle(.kitSecondary)
                    .keyboardShortcut(secondary.cancels ? .cancelAction : nil).disabled(!secondary.enabled)
            }
            Button(primary.title, action: primary.run).buttonStyle(.kitPrimary)
                .keyboardShortcut(holdsReturn ? nil : .defaultAction).disabled(!primary.enabled)
        }
        .frame(width: size.width, height: size.height)
        .background {
            // A lone Done also closes on Escape. A Cancel button already owns Escape.
            if primary.cancels, secondary?.cancels != true {
                Button(primary.title, action: primary.run).keyboardShortcut(.cancelAction)
                    .disabled(!primary.enabled).opacity(0).frame(width: 0, height: 0).accessibilityHidden(true)
            }
        }
        .onAppear { MacVaultCoordinator.shared.activeSheetCount += 1 }
        .onDisappear { MacVaultCoordinator.shared.activeSheetCount = max(0, MacVaultCoordinator.shared.activeSheetCount - 1) }
        #else
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    content
                    if let status {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text(status).font(.kitDetail).foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity)
                    }
                }
                .padding(.horizontal, Kit.contentInset)
                .padding(.top, 8)
                .padding(.bottom, 24)
            }
            #if DEBUG
            .scrollPosition($demoScrollPosition)
            .task {
                guard VaultDemo.enabled,
                      let y = ProcessInfo.processInfo.environment["VAULT_UI_EDITOR_SCROLL"].flatMap(Double.init) else { return }
                try? await Task.sleep(for: .seconds(1))
                demoScrollPosition.scrollTo(y: y)
            }
            #endif
            .modifier(EditorNavigationHeader(bordered: borderedHeader))
            .scrollDismissesKeyboard(.interactively)
            .background(Color.kitContent)
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if let secondary {
                    ToolbarItem(placement: .cancellationAction) {
                        Button(secondary.title, action: secondary.run).disabled(!secondary.enabled)
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(primary.title, action: primary.run).disabled(!primary.enabled)
                }
            }
        }
        #endif
    }
}

#if os(iOS)
/// Entry editors replace the native top scroll edge with a stable navigation surface and hairline.
/// iOS has no footer; use its separator color and one physical pixel under the navigation bar.
private struct EditorNavigationHeader: ViewModifier {
    let bordered: Bool
    @Environment(\.displayScale) private var displayScale

    @ViewBuilder func body(content: Content) -> some View {
        if bordered {
            content
                .scrollEdgeEffectHidden(true, for: .top)
                .safeAreaInset(edge: .top, spacing: 0) {
                    Color(uiColor: .separator).frame(height: 1 / displayScale)
                }
                .toolbarBackground(Color.kitContent, for: .navigationBar)
                .toolbarBackgroundVisibility(.visible, for: .navigationBar)
        } else {
            content
        }
    }
}
#endif

/// An editor in a sheet with Cancel and a confirming action. `disabled` locks the fields while
/// `status` shows work in progress.
struct EditorSheet<Content: View>: View {
    let title: String
    var confirmTitle = "Save"
    var cancelTitle = "Cancel"
    let canConfirm: Bool
    var canCancel = true
    var disabled = false
    var status: String?
    var size = CGSize(width: 560, height: 640)
    var borderedHeader = false
    var holdsReturn = false
    let cancel: () -> Void
    let confirm: () -> Void
    @ViewBuilder let content: Content

    var body: some View {
        VaultSheet(title: title, status: status,
                   secondary: SheetAction(title: cancelTitle, enabled: canCancel, cancels: true, run: cancel),
                   primary: SheetAction(title: confirmTitle, enabled: canConfirm, run: confirm), size: size,
                   borderedHeader: borderedHeader, holdsReturn: holdsReturn) {
            content.disabled(disabled)
        }
    }
}

/// A group of rows with an optional title and footer.
struct EditorSection<Content: View>: View {
    var title: String?
    var footer: String?
    @ViewBuilder let content: Content

    init(_ title: String? = nil, footer: String? = nil, @ViewBuilder content: () -> Content) {
        self.title = title
        self.footer = footer
        self.content = content()
    }

    var body: some View {
        KitGroup(title, footer: footer) { content }
    }
}

/// A text value with its label in the label column. `secure` hides the text until `revealed`;
/// `lines` lets it grow; `labelHidden` gives it the full width under its group's title, as notes
/// are shown.
struct EditorField: View {
    let label: String
    @Binding var text: String
    var prompt: String?
    var secure = false
    var revealed: Binding<Bool>?
    var mono = false
    var lines: ClosedRange<Int>?
    var labelHidden = false

    init(_ label: String, text: Binding<String>, prompt: String? = nil, secure: Bool = false,
         revealed: Binding<Bool>? = nil, mono: Bool = false, lines: ClosedRange<Int>? = nil, labelHidden: Bool = false) {
        self.label = label
        _text = text
        self.prompt = prompt
        self.secure = secure
        self.revealed = revealed
        self.mono = mono
        self.lines = lines
        self.labelHidden = labelHidden
    }

    var body: some View {
        KitInputRow(label, text: $text, prompt: prompt ?? "", secure: secure, mono: mono, lines: lines, revealed: revealed,
                    showsLabel: !labelHidden)
    }
}

struct EditorToggle: View {
    let label: String
    @Binding var isOn: Bool

    init(_ label: String, isOn: Binding<Bool>) {
        self.label = label
        _isOn = isOn
    }

    var body: some View {
        KitLabeledRow(label) {
            Spacer()
            KitSwitch(label, isOn: $isOn)
        }
    }
}

struct EditorPicker<Value: Hashable>: View {
    let label: String
    @Binding var selection: Value
    let options: [(value: Value, title: String)]

    init(_ label: String, selection: Binding<Value>, options: [(value: Value, title: String)]) {
        self.label = label
        _selection = selection
        self.options = options
    }

    var body: some View {
        KitLabeledRow(label) { KitPicker(selection: $selection, options: options, bordered: false) }
    }
}

/// An action in a group that adds or opens something.
struct EditorAction: View {
    enum Icon {
        case add, folder, generate, file, reload, replace
        var kit: KitIcon {
            switch self {
            case .add: .plus
            case .folder: .folder
            case .generate: .generate
            case .file: .file
            case .reload: .restore
            case .replace: .sync
            }
        }
    }

    let title: String
    var icon: Icon?
    var role: ButtonRole?
    let action: () -> Void

    init(_ title: String, icon: Icon? = nil, role: ButtonRole? = nil, action: @escaping () -> Void) {
        self.title = title
        self.icon = icon
        self.role = role
        self.action = action
    }

    var body: some View {
        KitActionRow(title, icon: icon?.kit ?? .arrowRight, role: role, action: action)
    }
}

/// An error or notice inside an editor.
struct EditorMessage: View {
    let text: String
    var error = true

    init(_ text: String, error: Bool = true) {
        self.text = text
        self.error = error
    }

    var body: some View {
        KitGroup { KitNotice(text, icon: .warning, tone: error ? .error : .info) }
    }
}
