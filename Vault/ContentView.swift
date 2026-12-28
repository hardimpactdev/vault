import SwiftUI
import DesignKit
import VaultCore

struct ContentView: View {
    @State private var vault: VaultSession
    private let automaticSyncEnabled: Bool
    @State private var setup: OTPSetup?
    @State private var setupError: String?
    @State private var settingsPresented = false
    @State private var search = ""
    @State private var searching = false
    @FocusState private var searchFocused: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var scheme
    @State private var scope: VaultScope = .all
    @State private var section: VaultSection = .all
    @State private var path: [String] = []
    /// The entries that were open when the vault locked. Unlocking opens them again.
    @State private var resumePath: [String] = []
    /// The iPad's place. It lives here because the iPad's window leaves the screen while locked.
    @State private var tabletNav: VaultNavigation
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @State private var attemptedAutomaticUnlock = false
    @State private var automaticUnlocking = false
    @Environment(\.scenePhase) private var scenePhase
    #if DEBUG
    @State private var demoSheet: DemoSheet?
    private var demoSheetName: String?
    #endif

    init(vault: VaultSession? = nil, selection: String? = nil, tabletNav: VaultNavigation? = nil) {
        automaticSyncEnabled = vault == nil
        _vault = State(initialValue: vault ?? VaultSession(updatesAutoFillIndex: true))
        var selection = selection
        #if DEBUG
        // Demo screens: detail:<id>, settings, health, trash, sheet:<name>.
        if VaultDemo.enabled, let screen = VaultDemo.screen, screen.hasPrefix("detail:") { selection = String(screen.dropFirst(7)) }
        #endif
        _path = State(initialValue: selection.map { [$0] } ?? [])
        _tabletNav = State(initialValue: tabletNav ?? TabletVaultView.navigation(selection: selection))
        #if DEBUG
        if VaultDemo.enabled, let screen = VaultDemo.screen {
            if ["settings", "settings-bottom"].contains(screen), UIDevice.current.userInterfaceIdiom != .pad { _settingsPresented = State(initialValue: true) }
            if screen == "health" { _section = State(initialValue: .health) }
            if screen == "trash" { _section = State(initialValue: .trash) }
            #if VAULT_STUDIO
            if screen == "favorites" { _section = State(initialValue: .favorites) }
            #endif
            // A sheet opens once the window is on screen, as it would after a tap.
            if screen.hasPrefix("sheet:") { demoSheetName = String(screen.dropFirst(6)) }
        }
        if let scope = VaultDemo.scope { _scope = State(initialValue: scope) }
        if let section = VaultDemo.section { _section = State(initialValue: section) }
        #endif
    }

    private func lock() {
        attemptedAutomaticUnlock = true
        settingsPresented = false; keepPlace()
        vault.lock()
    }

    /// A lock keeps the place: the section, the vault filter, the search and the open entry.
    /// The entry leaves the stack while locked, so the unlock screen is not under it.
    private func keepPlace() {
        searching = false
        if !path.isEmpty { resumePath = path; path = [] }
    }

    /// After an unlock, open the entry again, without a push: the app comes back as it was left.
    /// The vault opens before its unsynced entries and folders load. An entry that is there opens
    /// at once; the rest waits for the end of the unlock, and what is gone by then is dropped.
    private func returnToPlace() {
        guard vault.isUnlocked else { return }
        let ended = !vault.isUnlocking
        if ended {
            tabletNav.unlocked(vault)
            if !scope.isAvailable(organizations: vault.organizations, collections: vault.collections, folders: vault.folders) { scope = .all }
        }
        guard !resumePath.isEmpty else { return }
        let open = resumePath.filter { id in vault.displayItems.contains { $0.id == id } }
        guard ended || open == resumePath else { return }
        resumePath = []
        // The iPad shows the entry in its window, from `tabletNav`.
        guard !open.isEmpty, UIDevice.current.userInterfaceIdiom != .pad else { return }
        var instant = Transaction()
        instant.disablesAnimations = true
        withTransaction(instant) { path = open }
    }

    /// Sign-out or another account starts again at All items.
    private func resetPlace() {
        path = []; resumePath = []; search = ""; searching = false; scope = .all; section = .all
        tabletNav.reset()
    }

    /// The account the place belongs to. Another account never inherits it.
    private var account: [String]? { vault.cache.map { [$0.server, $0.email] } }

    private func automaticallyUnlock() {
        guard !VaultDemo.enabled else { return }
        guard scenePhase == .active, !attemptedAutomaticUnlock, setup == nil,
              vault.cache != nil, vault.biometricEnabled, !vault.isUnlocked, !vault.busy else { return }
        attemptedAutomaticUnlock = true
        automaticUnlocking = true
        Task {
            await vault.unlock()
            automaticUnlocking = false
        }
    }

    var body: some View {
        Group {
            if UIDevice.current.userInterfaceIdiom == .pad && vault.isUnlocked {
                TabletVaultView(vault: vault, nav: tabletNav, lock: lock)
            } else {
                NavigationStack(path: $path) {
                    Group {
                        if vault.cache == nil { PhoneSignIn(vault: vault) }
                        else if automaticUnlocking && !vault.isUnlocked { Color.kitContent.ignoresSafeArea() }
                        else if !vault.isUnlocked { PhoneUnlock(vault: vault) }
                        else { PhoneHome(vault: vault, section: $section, scope: $scope, search: search, lock: lock) { path.append($0) } }
                    }
                    .toolbar(.hidden, for: .navigationBar)
                    .navigationDestination(for: String.self) { id in
                        if vault.isUnlocked, let item = vault.displayItems.first(where: { $0.id == id }) {
                            ItemDetailView(vault: vault, item: item) { path.append($0) }
                                .toolbar(.visible, for: .navigationBar)
                        }
                    }
                }
            }
        }
        .safeAreaBar(edge: .bottom, spacing: 0) {
            if vault.isUnlocked && UIDevice.current.userInterfaceIdiom != .pad && path.isEmpty {
                bottomBar
                    .animation(reduceMotion ? nil : Kit.Motion.fast, value: searching)
                    #if DEBUG
                    // VAULT_UI_SEARCH=<text> opens the search sheet, for snapshots.
                    .onAppear {
                        if let text = ProcessInfo.processInfo.environment["VAULT_UI_SEARCH"] { search = text; searching = true }
                    }
                    #endif
            }
        }
        .task(id: vault.isUnlocked && scenePhase == .active && !vault.isUnlocking) {
            if automaticSyncEnabled && vault.isUnlocked && scenePhase == .active && !vault.isUnlocking {
                await vault.automaticSyncLoop()
            }
        }
        .onChange(of: scope) { _, _ in path = [] }
        .onChange(of: search) { _, _ in if !path.isEmpty { path = [] } }
        .onChange(of: vault.isUnlocked) { _, unlocked in
            if unlocked { returnToPlace() } else {
                keepPlace(); tabletNav.locked()
                settingsPresented = false
            }
        }
        .onChange(of: vault.isUnlocking) { _, _ in returnToPlace() }
        .onChange(of: account) { old, _ in if old != nil { resetPlace() } }
        .onChange(of: scenePhase, initial: true) { _, phase in
            guard !VaultDemo.enabled || VaultDemo.locks else { return }
            // Lock at app-switcher entry as well as full backgrounding. Face ID
            // itself makes the scene inactive, so do not interrupt an unlock.
            if phase == .background || (phase == .inactive && vault.isUnlocked && !vault.isUnlocking && !vault.isRequestingCameraPermission) {
                setup = nil; settingsPresented = false; keepPlace()
                vault.lock(); attemptedAutomaticUnlock = false
            } else if phase == .active {
                vault.retryPendingIndexCleanup()
                automaticallyUnlock()
            }
        }
        .onChange(of: vault.busy) { _, busy in if !busy { automaticallyUnlock() } }
        .onOpenURL { url in
            guard (!vault.busy || automaticUnlocking), setup == nil else {
                setupError = "Finish the current operation, then open the code setup link again."
                return
            }
            do { setup = try OTPSetup(url: url) }
            catch { setupError = (error as? VaultError)?.localizedDescription ?? "This code setup link is invalid." }
        }
        .sheet(isPresented: $settingsPresented) {
            SettingsView(vault: vault, lock: lock)
                #if DEBUG
                .task { await VaultDemo.signalCaptureReady() }
                #endif
        }
        .sheet(item: $setup) { request in OTPSetupView(vault: vault, setup: request) }
        #if DEBUG
        .sheet(item: $demoSheet) { $0.view(vault: vault).task { await VaultDemo.signalCaptureReady() } }
        .task {
            guard let demoSheetName else {
                if !settingsPresented { await VaultDemo.signalCaptureReady() }
                return
            }
            try? await Task.sleep(for: .seconds(0.8))
            demoSheet = DemoSheet(name: demoSheetName)
        }
        #endif
        .alert("Code setup", isPresented: Binding(get: { setupError != nil }, set: { if !$0 { setupError = nil } })) {
            Button("OK") { setupError = nil }
        } message: { Text(setupError ?? "") }
        .overlay {
            if (scenePhase != .active && (!VaultDemo.enabled || VaultDemo.locks)) || (automaticUnlocking && !vault.isUnlocked) {
                VaultSplash()
            }
        }
        .vaultPrivate()
    }

    /// Settings, search and New at the bottom, on glass.
    /// Settings, search and New. Tapping search turns the row into a field on a keyboard-coloured
    /// sheet that the keyboard sits on, as in other native iPhone apps (2026-10-13).
    @ViewBuilder private var bottomBar: some View {
        if searching { searchSheet } else { controls }
    }

    private var searchPrompt: String {
        section == .trash ? "Search Trash" : "Search \(section == .health ? "all items" : section.rawValue.lowercased())"
    }

    private var controls: some View {
        GlassEffectContainer(spacing: 8) {
            HStack(spacing: 12) {
                Button { settingsPresented = true } label: {
                    KitIconImage(.settings, size: PhoneGlass.iconSize).frame(width: PhoneGlass.height, height: PhoneGlass.height)
                        .contentShape(Circle())
                }
                .buttonStyle(.plain)
                .glassEffect(.regular.interactive(), in: .circle)
                .accessibilityLabel("Settings")

                Button { searching = true; searchFocused = true } label: {
                    HStack(spacing: 8) {
                        KitIconImage(.search, size: 15).foregroundStyle(.secondary)
                        Text(search.isEmpty ? searchPrompt : search)
                            .font(.kitBody).foregroundStyle(search.isEmpty ? .secondary : .primary).lineLimit(1)
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, 16).frame(height: PhoneGlass.height)
                    .contentShape(Capsule())
                }
                .buttonStyle(.plain)
                .glassEffect(.regular.interactive(), in: .capsule)
                .accessibilityLabel(search.isEmpty ? searchPrompt : "Search: \(search)")

                EntryCreationButton(vault: vault, section: section)
                    .labelStyle(PhoneGlassPlus())
                    .buttonStyle(.plain).menuStyle(.button).menuIndicator(.hidden)
                    .glassEffect(.regular.interactive(), in: .circle)
            }
        }
        .frame(maxWidth: horizontalSizeClass == .regular ? 600 : .infinity)
        .padding(.horizontal, 16).padding(.top, 8).padding(.bottom, 4)
    }

    /// The field on a sheet in the keyboard's colour, with the keyboard's 30 pt top corners. The
    /// sheet runs under the keyboard to the screen edge, so both read as one surface.
    private var searchSheet: some View {
        let sheet = scheme == .dark
            ? Color(red: 24 / 255, green: 24 / 255, blue: 26 / 255)
            : Color(red: 212 / 255, green: 214 / 255, blue: 220 / 255)
        return HStack(spacing: 8) {
            KitIconImage(.search, size: 15).foregroundStyle(.tertiary)
            TextField(searchPrompt, text: $search)
                .focused($searchFocused)
                .font(.system(size: 16))
                .textFieldStyle(.plain)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
                .submitLabel(.search)
                .accessibilityLabel("Search entries")
            Button {
                closeSearch()
            } label: {
                KitIconImage(.close, size: 11, weight: .bold)
                    .foregroundStyle(Color.kitOnInk)
                    .frame(width: 22, height: 22)
                    .background(Circle().fill(Color.kitInk))
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Cancel search")
        }
        .padding(.leading, 14)
        .padding(.trailing, 8)
        .frame(maxWidth: .infinity)
        .frame(height: 40)
        .background(Color.kitContent, in: Capsule())
        .padding(.horizontal, 10)
        .padding(.top, 12)
        .padding(.bottom, 8)
        .background {
            UnevenRoundedRectangle(topLeadingRadius: 30, bottomLeadingRadius: 0, bottomTrailingRadius: 0, topTrailingRadius: 30, style: .continuous)
                .fill(sheet)
                .ignoresSafeArea(edges: [.horizontal, .bottom])
        }
        .onAppear { searchFocused = true }
        .onKeyPress(.escape) { closeSearch(); return .handled }
    }

    private func closeSearch() {
        search = ""; searching = false; searchFocused = false
    }
}

/// The iPhone's fixed glass controls, top and bottom, share one height (2026-10-13).
enum PhoneGlass {
    static let height: CGFloat = 48
    static let iconSize: CGFloat = height * 0.43
}

/// The New entry button on the iPhone's bottom bar: a Heroicons plus in a glass circle.
private struct PhoneGlassPlus: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        KitIconImage(.plus, size: PhoneGlass.iconSize, weight: .medium)
            .frame(width: PhoneGlass.height, height: PhoneGlass.height)
            .contentShape(Circle())
    }
}

#if DEBUG
/// A sheet the demo opens at launch, so its screens can be captured.
private struct DemoSheet: Identifiable {
    let name: String
    var id: String { name }

    @MainActor @ViewBuilder func view(vault: VaultSession) -> some View {
        let item = { (id: String) in vault.items.first { $0.id == id } }
        switch name {
        case "login": if let item = item("login-GitHub") { LoginEditor(vault: vault, item: item) }
        case "login-new": LoginEditor(vault: vault)
        case "database-new": DatabaseEditor(vault: vault)
        case "passkey":
            NavigationStack {
                ScrollView {
                    KitGroup {
                        PasskeySaveView(vault: vault, request: VaultDemo.passkeyRequest, save: { _ in })
                    }.padding(Kit.contentInset)
                }.background(Color.kitContent).navigationTitle("Create passkey")
            }
        case "database": if let item = item("db-Production") { DatabaseEditor(vault: vault, item: item) }
        case "card": if let item = item("card-Amex Business") { RecordEditor(vault: vault, kind: .card, item: item) }
        case "ssh": if let item = item("ssh-Deploy key") { SSHKeyEditor(vault: vault, item: item) }
        case "ssh-new": SSHKeyEditor(vault: vault)
        case "password-save-recovery":
            PasswordSaveView(vault: vault, request: PasswordSaveRequest(service: "https://example.com",
                username: "public@example.com", password: "public-password"), save: { _, _ in }, cancel: {})
                .onAppear { vault.preparePasswordSaveRecoveryDemo() }
        case "properties": if let item = item("login-GitHub") { EntryPropertiesEditor(vault: vault, item: item) }
        case "tags": TagFilterView(vault: vault, filter: .constant(VaultTagFilter(selected: ["orbit", "laravel cloud"], match: .all)))
        case "folders": FoldersView(vault: vault)
        case "pending": PendingChangesView(vault: vault)
        case "licenses": OpenSourceLicenses()
        default: EmptyView()
        }
    }
}
#endif

// MARK: Locked

/// The mark, a title and the fields, centred; a scroll view keeps every field reachable with the
/// keyboard, Split View or large text.
private struct PhoneAuthLayout<Content: View>: View {
    let title: String
    let subtitle: String?
    @ViewBuilder let content: Content

    var body: some View {
        GeometryReader { geometry in
            ScrollView {
                VStack(spacing: 0) {
                    Image("VaultMark").renderingMode(.template).resizable().scaledToFit()
                        .frame(width: 54).foregroundStyle(.primary).accessibilityHidden(true)
                        .padding(.bottom, 18)
                    Text(title).font(.kitTitle)
                    if let subtitle {
                        Text(verbatim: subtitle).font(.kitDetail).foregroundStyle(.secondary).padding(.top, 3)
                    }
                    VStack(spacing: 14) { content }.padding(.top, 26)
                }
                .frame(maxWidth: 360)
                .padding(.horizontal, 24)
                .padding(.vertical, 32)
                .frame(maxWidth: .infinity)
                .frame(minHeight: geometry.size.height)
            }
            .scrollDismissesKeyboard(.interactively)
            .defaultScrollAnchor(.center, for: .alignment)
        }
        .background(Color.kitContent)
    }
}

/// An error under the fields of a locked screen.
private struct PhoneAuthError: View {
    let vault: VaultSession
    var body: some View {
        if vault.busy { ProgressView() }
        if let error = vault.error {
            KitGroup { KitNotice(error, tone: .error) }
        }
    }
}

/// First sign-in: server, email, master password, and the authenticator code when the server asks.
private struct PhoneSignIn: View {
    @Bindable var vault: VaultSession
    @State private var server = ""
    @State private var email = ""
    @State private var password = ""
    @State private var code = ""
    @FocusState private var focused: Field?
    private enum Field { case server, email, password, code }
    @Environment(\.scenePhase) private var scenePhase

    private func signIn() {
        guard !vault.busy, !password.isEmpty, !email.isEmpty, !server.isEmpty else { return }
        focused = nil
        let submittedPassword = password
        password = ""
        Task {
            await vault.login(server: server, email: email, password: submittedPassword, code: code, provider: 0)
            code = ""
        }
    }

    var body: some View {
        PhoneAuthLayout(title: "Sign in to Vault", subtitle: "Use your Vaultwarden account.") {
            field("Server") {
                KitTextField("https://vault.example.com", text: $server)
                    .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    .textContentType(.URL).focused($focused, equals: .server)
                    .submitLabel(.next).onSubmit { focused = .email }
            }
            field("Email") {
                KitTextField("Email address", text: $email)
                    .keyboardType(.emailAddress).textContentType(.username)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                    .focused($focused, equals: .email).submitLabel(.next).onSubmit { focused = .password }
            }
            field("Master password") {
                KitTextField("Master password", text: $password, secure: true).textContentType(.password)
                    .focused($focused, equals: .password)
                    .submitLabel(vault.twoFactorProviders.contains(0) ? .next : .go)
                    .onSubmit { if vault.twoFactorProviders.contains(0) { focused = .code } else { signIn() } }
            }
            if vault.twoFactorProviders.contains(0) {
                field("Authenticator code") {
                    KitTextField("Six-digit code", text: $code)
                        .keyboardType(.numberPad).textContentType(.oneTimeCode)
                        .focused($focused, equals: .code).submitLabel(.go).onSubmit(signIn)
                }
            }
            Button(action: signIn) { Text("Sign In").frame(maxWidth: .infinity) }
                .buttonStyle(.kitPrimary)
                .disabled(password.isEmpty || email.isEmpty || server.isEmpty)
                .padding(.top, 8)
            PhoneAuthError(vault: vault)
        }
        .disabled(vault.busy)
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { password = ""; code = "" }
        }
    }

    private func field<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.kitLabel).foregroundStyle(.secondary).padding(.leading, 4)
            content()
        }
    }
}

/// A returning user unlocks with Face ID or the master password.
struct PhoneUnlock: View {
    @Bindable var vault: VaultSession
    @State private var usePassword = false
    @State private var password = ""
    @FocusState private var passwordFocused: Bool
    @Environment(\.scenePhase) private var scenePhase

    private var showsPassword: Bool { usePassword || !vault.biometricEnabled }

    private func unlock() {
        guard !password.isEmpty, !vault.busy else { return }
        passwordFocused = false
        let value = password
        password = ""
        if VaultDemo.enabled { VaultDemo.unlock(vault); return }
        Task { await vault.unlock(password: value) }
    }

    private func faceID() {
        if VaultDemo.enabled { VaultDemo.unlock(vault); return }
        Task { await vault.unlock() }
    }

    var body: some View {
        PhoneAuthLayout(title: "Vault is locked", subtitle: vault.cache?.email) {
            if showsPassword {
                KitTextField("Master password", text: $password, secure: true)
                    .textContentType(.password).focused($passwordFocused)
                    .submitLabel(.go).onSubmit(unlock)
                Button(action: unlock) { Text("Unlock").frame(maxWidth: .infinity) }
                    .buttonStyle(.kitPrimary)
                    .disabled(password.isEmpty)
            } else {
                Button(action: faceID) {
                    HStack(spacing: 8) {
                        Image(systemName: Biometry.name == "Touch ID" ? "touchid" : "faceid")
                        Text("Unlock with \(Biometry.label)")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.kitPrimary)
            }
            if vault.biometricEnabled {
                Button(showsPassword ? "Use \(Biometry.label)" : "Use master password") {
                    withAnimation(Kit.Motion.base) { usePassword.toggle() }
                    passwordFocused = usePassword
                }
                .buttonStyle(.plain).font(.kitDetail).foregroundStyle(.secondary)
                .padding(.top, 2)
            }
            PhoneAuthError(vault: vault)
        }
        .disabled(vault.busy)
        .safeAreaInset(edge: .top) {
            if vault.syncIssue != nil {
                KitGroup {
                    VaultSyncStatus(vault: vault)
                        .padding(.horizontal, Kit.rowInset).padding(.vertical, 11)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(.horizontal, Kit.contentInset)
            }
        }
        .onChange(of: scenePhase) { _, phase in if phase == .background { password = "" } }
        .onChange(of: vault.isUnlocked) { _, _ in password = ""; usePassword = false }
    }
}

// MARK: Unlocked

/// The iPhone's first screen: the section and vault filter at the top, notices, then the entries,
/// Password health or Trash in their place, as the Mac's sidebar switches them.
private struct PhoneHome: View {
    @Bindable var vault: VaultSession
    @Binding var section: VaultSection
    @Binding var scope: VaultScope
    let search: String
    let lock: () -> Void
    let open: (String) -> Void
    @State private var tagFilter = VaultTagFilter()
    @State private var tagsPresented = false
    @State private var healthFilter = HealthFilter.all
    @State private var foldersPresented = false
    #if DEBUG
    @State private var demoScrollPosition = ScrollPosition()
    #endif

    private let types: [VaultSection] = [.passwords, .codes, .sshKeys, .databases, .notes, .cards, .identities]

    var body: some View {
        KitScrollView {
            VStack(alignment: .leading, spacing: Kit.columnMargin) {
                VaultNotices(vault: vault)
                switch section {
                case .health:
                    if vault.passwordHealth != nil {
                        KitSegmented(selection: $healthFilter, options: HealthFilter.allCases.map { ($0, $0.rawValue) })
                            .accessibilityLabel("Show")
                            .accessibilityValue(healthFilter.rawValue)
                    }
                    HealthGroups(vault: vault, scope: scope, filter: healthFilter) { open($0.id) }
                        .task(id: vault.passwordHealthRevision) { await vault.refreshPasswordHealth() }
                case .trash:
                    TrashGroups(vault: vault, scope: scope, search: search)
                default:
                    ItemList(vault: vault, section: section, scope: scope, search: search, tags: tagFilter, open: open)
                }
            }
            .padding(.horizontal, Kit.columnMargin)
            .padding(.top, Kit.columnMargin)
            .padding(.bottom, 24)
        }
        .scrollDismissesKeyboard(.interactively)
        .kitGlassScroll { header }
        .background(Color.kitContent)
        .refreshable { await vault.sync() }
        #if DEBUG
        .scrollPosition($demoScrollPosition)
        .task {
            guard VaultDemo.enabled,
                  let y = ProcessInfo.processInfo.environment["VAULT_UI_SCROLL"].flatMap(Double.init) else { return }
            try? await Task.sleep(for: .seconds(1))
            demoScrollPosition.scrollTo(y: y)
        }
        .onAppear {
            if VaultDemo.enabled, VaultDemo.screen == "tags-any" { tagFilter = VaultTagFilter(selected: ["orbit", "design"], match: .any) }
            if VaultDemo.enabled, VaultDemo.screen == "tags-none" { tagFilter = VaultTagFilter(selected: ["design", "production"], match: .all) }
            if VaultDemo.enabled, VaultDemo.screen == "tags-all" { tagFilter = VaultTagFilter(selected: ["orbit", "laravel cloud"], match: .all) }
        }
        #endif
        .sheet(isPresented: $tagsPresented) { TagFilterView(vault: vault, filter: $tagFilter) }
        .modifier(ScopeChanges(vault: vault, selection: $scope, foldersPresented: $foldersPresented))
    }

    /// The fixed bar: one menu for the section and the vault on the left, sync and lock on the right.
    /// The vault shows under the section only when it narrows the list.
    private var header: some View {
        HStack(spacing: 8) {
            Menu {
                sectionButton(.all)
                sectionButton(.favorites)
                Section("Types") { ForEach(types) { sectionButton($0) } }
                Section("Review") {
                    sectionButton(.health)
                    sectionButton(.trash)
                }
                Section {
                    Menu {
                        ScopeMenuItems(vault: vault, selection: $scope, foldersPresented: $foldersPresented)
                    } label: {
                        Label("Vault: \(scopeTitle)", systemImage: "tray.2")
                    }
                }
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(section.rawValue).font(.kitTitle).foregroundStyle(.primary)
                        KitIconImage(.upDown, size: 11, weight: .semibold).foregroundStyle(.tertiary)
                    }
                    if scope != .all {
                        Text(verbatim: scopeTitle).font(.kitDetail).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
                .padding(.horizontal, 16)
                .frame(height: PhoneGlass.height)
                .contentShape(Capsule())
            }
            .menuIndicator(.hidden)
            .glassEffect(.regular.interactive(), in: .capsule)
            .accessibilityLabel("Section: \(section.rawValue), \(scopeTitle)")
            Spacer()
            HStack(spacing: 8) {
                KitToolbarGroup {
                    ListTagButton(count: tagFilter.selected.count) { tagsPresented = true }
                }
                KitToolbarGroup {
                    KitToolbarButton(icon: .sync, help: syncHelp) { Task { await vault.sync() } }
                        .disabled(vault.busy || vault.isSyncing)
                }
                KitToolbarGroup {
                    KitToolbarButton(icon: .lock, help: "Lock Vault", action: lock)
                }
            }
            .environment(\.kitToolbarHeight, PhoneGlass.height)
        }
        // The same edges as the bottom bar: 16 at the sides, 8 from the content.
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
    }

    private var scopeTitle: String {
        scope.title(organizations: vault.organizations, collections: vault.collections, folders: vault.folders)
    }

    private var syncHelp: String {
        guard let synced = vault.lastSyncCheck ?? vault.cache?.syncedAt else { return "Sync" }
        return "Last synced \(Kit.ago(synced))"
    }

    private func sectionButton(_ value: VaultSection) -> some View {
        let count = value == .trash ? vault.trash.filter(scope.includes).count
            : value == .health ? nil : vault.displayItems.filter { scope.includes($0) && value.includes($0) }.count
        return Button { section = value } label: {
            Label(count.map { "\(value.rawValue)  \($0)" } ?? value.rawValue, systemImage: value.symbol)
        }
    }
}

/// Problems with the vault as a whole, above the entries they affect.
struct VaultNotices: View {
    @Bindable var vault: VaultSession

    var body: some View {
        if vault.syncIssue != nil || vault.hasPendingChanges {
            KitGroup {
                VaultSyncStatus(vault: vault)
                    .padding(.horizontal, Kit.rowInset).padding(.vertical, 11)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        if let error = vault.error { KitGroup { KitNotice(error, tone: .error) } }
        if vault.unavailableOrganizationCount > 0 {
            KitGroup { KitNotice("Some shared vaults could not be unlocked. Sync to retry.", tone: .warning) }
        }
        if vault.skippedCount > 0 {
            KitGroup { KitNotice("\(vault.skippedCount) unsupported or unreadable items are not shown.") }
        }
        if !vault.biometricEnabled, let name = Biometry.name {
            KitGroup {
                KitNotice("Unlock with \(name) instead of your master password.", icon: .touchID) {
                    Button("Turn On") { Task { await vault.enableBiometrics() } }
                        .buttonStyle(.kit).disabled(vault.busy)
                }
            }
        }
    }
}

/// The entries of a section, A to Z, as the Mac lists them. Rows load lazily, so website icons
/// load as they scroll in. `selectedID` marks the open entry.
struct ItemList: View {
    let vault: VaultSession
    let section: VaultSection
    let scope: VaultScope
    let search: String
    var selectedID: String?
    var tags = VaultTagFilter()
    let open: (String) -> Void

    private var items: [VaultItem] {
        vault.displayItems
            .filter { tags.includes($0, canReveal: vault.hasItemAccess($0)) && scope.includes($0) && section.includes($0) && VaultSearch.matches($0, query: search) }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    /// Names the vault filter when it narrows the list, so an empty list is not a mystery.
    private var emptyText: String {
        let scoped = scope != .all
        let place = scoped ? " in \(vault.title(of: scope))" : ""
        if !tags.selected.isEmpty {
            return scoped ? "No entries\(place) match these tags. Change the tag or vault filter."
                : "No entries match these tags and filters. Change or clear the tag filter."
        }
        if !search.isEmpty { return "No results for “\(search)”\(place)." }
        if vault.displayItems.isEmpty { return "Your vault is empty." }
        return scoped ? "No \(section.rawValue.lowercased())\(place). Clear the vault filter to see more entries."
            : "No \(section.rawValue.lowercased())."
    }

    var body: some View {
        let items = items
        if items.isEmpty {
            KitGroup {
                KitNotice(emptyText, icon: section.icon)
            }
        } else {
            LazyVStack(spacing: 2) {
                ForEach(items) { item in
                    Button { open(item.id) } label: {
                        ItemRow(item: item, server: vault.cache?.server, selected: selectedID == item.id,
                                pending: vault.pendingChange(for: item.id) != nil)
                    }
                    .buttonStyle(.plain)
                }
            }
            Text("\(items.count) \(items.count == 1 ? "entry" : "entries")")
                .font(.kitDetail).foregroundStyle(.tertiary)
                .frame(maxWidth: .infinity)
        }
    }
}
