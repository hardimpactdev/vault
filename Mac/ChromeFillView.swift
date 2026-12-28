import SwiftUI
import DesignKit
import VaultCore

/// The window a browser request opens: a centred header, then passkeys, a password to save, logins
/// to fill or the unlock form, and Cancel at the foot. It sizes to its content.
struct ChromeFillView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Bindable var controller: ChromeFillController
    @State private var password = ""
    @State private var pickerSearch = ""
    @State private var linkItem = false
    @FocusState private var passwordFocused: Bool
    @State private var passkeySave = PasskeySaveAction()
    #if DEBUG
    var fixtureFingerprint = false
    #endif

    static let width: CGFloat = 420

    var body: some View {
        VStack(spacing: 0) {
            if let pick = controller.pickRequest, let app = controller.connection.app {
                pickerHeader(pick, app: app)
            } else { header }
            if !savesNewPassword { content.padding(.top, 20) }
            if let error = controller.message ?? controller.vault?.error {
                KitGroup { KitNotice(error, tone: .error) }.padding(.top, 12)
            }
            footer.padding(.top, 20)
        }
        .kitAppearance()
        .padding(.horizontal, 24)
        // No traffic lights: the window has Cancel at its foot.
        .padding(.top, 24)
        .padding(.bottom, 20)
        .frame(width: Self.width)
        .fixedSize(horizontal: false, vertical: true)
        .onGeometryChange(for: CGSize.self) { $0.size } action: { controller.resizeWindow(to: $0) }
        .kitFrosted(state: .active)
        .vaultPrivate()
    }

    // MARK: Header

    private var host: String {
        controller.request?.host ?? controller.loginRequest?.url.flatMap { URLComponents(string: $0)?.host }
            ?? (controller.databaseRequest != nil ? controller.source.name : "this website")
    }

    private var header: some View {
        VStack(spacing: 0) {
            AccessRequesterIcon(requester: controller.source).padding(.bottom, 12)
            Text(verbatim: title).font(.kitHeading).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
            if let subtitle {
                Text(verbatim: subtitle).font(.kitDetail).foregroundStyle(.secondary)
                    .multilineTextAlignment(.center).lineLimit(2).padding(.top, 4)
            }
        }
        .frame(maxWidth: .infinity)
    }

    private var unlocked: Bool { controller.vault?.isUnlocked == true }

    private var title: String {
        guard let vault = controller.vault else { return "Vault" }
        if vault.cache == nil { return "Vault is not set up" }
        if !vault.isUnlocked { return vault.busy ? "Unlocking Vault" : "Unlock Vault" }
        if let confirmation = controller.confirmation { return confirmation.title }
        if let cardTitle = controller.request?.cardTitle { return cardTitle }
        if let web = controller.browserRequest { return web.creating ? "Create a passkey" : "Sign in to \(host)" }
        if controller.request?.save != nil {
            return controller.passwordSaveMatches.isEmpty ? "Save password?" : "Update password?"
        }
        return controller.databaseRequest != nil ? controller.source.name : "Sign in to \(host)"
    }

    private var subtitle: String? {
        guard let vault = controller.vault else { return nil }
        if vault.cache == nil { return nil }
        if let cardTitle = controller.request?.cardTitle { return vault.isUnlocked ? "Choose a card" : cardTitle }
        if !vault.isUnlocked {
            return controller.databaseRequest != nil ? "\(controller.source.name) asks for a database login" : "To fill \(host)"
        }
        if controller.confirmation != nil { return nil }
        if let web = controller.browserRequest {
            if controller.usingPasskey, controller.activeApproval != nil { return "Confirm it is you" }
            // Conn: the site and the account the passkey is for.
            if web.creating { return controller.ceremonyPolicy.standalone ? "\(web.username) · \(web.rpID)" : "Choose where Vault saves it" }
            if controller.loadingPasskeys { return "Looking for a matching passkey" }
            if controller.usingPasskey { return "Using your passkey" }
            if web.rpID != controller.request?.host { return "Passkey for \(web.rpID)" }
            return controller.browserPasskeys.isEmpty ? nil : "Choose a passkey"
        }
        if let save = controller.request?.save { return save.username.isEmpty ? host : "\(save.username) · \(host)" }
        return "Choose a login"
    }

    // MARK: Content

    @ViewBuilder private var content: some View {
        if let vault = controller.vault {
            let request = controller.request
            if vault.cache == nil {
                note("Sign in to the Vault Mac app and sync first, then try filling again.")
            } else if vault.isUnlocked, let pick = controller.pickRequest {
                pickerContent(pick, vault: vault)
            } else if vault.isUnlocked, let confirmation = controller.confirmation {
                VStack(spacing: 5) {
                    Text(verbatim: confirmation.destination).font(.kitLabel)
                    Text(verbatim: confirmation.name).font(.kitBody)
                    if !confirmation.account.isEmpty {
                        Text(verbatim: confirmation.account).font(.kitDetail).foregroundStyle(.secondary)
                    }
                }
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
            } else if vault.isUnlocked, let web = controller.browserRequest {
                if controller.usingPasskey, let approval = controller.activeApproval { verification(approval) }
                else if vault.busy || controller.loadingPasskeys || controller.usingPasskey { spinner }
                else if web.creating {
                    PasskeySaveView(vault: vault, request: web.registration, save: { choice in
                        controller.usePasskey(choice: choice)
                    }, action: passkeySave)
                    .font(.kitBody)
                    .background(Color.kitSurface, in: RoundedRectangle(cornerRadius: Kit.Radius.row + 4, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: Kit.Radius.row + 4, style: .continuous)
                        .strokeBorder(Color.kitSeparator, lineWidth: 0.5))
                } else if controller.passkeyLookup == .failed {
                    EmptyView() // The request error is shown below.
                } else if controller.passkeyLookup != .loaded || controller.offerRevision != vault.authorizationGeneration {
                    spinner
                } else if controller.browserPasskeys.isEmpty {
                    note("No passkey for this website.")
                } else {
                    BrowserRequestList(count: controller.browserPasskeys.count) {
                        ForEach(controller.browserPasskeys) { key in
                            BrowserRequestRow(item: vault.items.first { $0.id == key.info.cipherId }, server: vault.cache?.server,
                                          title: key.title, detail: key.info.userNameForUi ?? "") {
                                controller.usePasskey(key)
                            }
                        }
                    }
                }
            } else if vault.isUnlocked, request?.save != nil {
                let revision = vault.accessRevision
                let matches = controller.passwordSaveMatches
                if vault.busy { spinner }
                else if !matches.isEmpty {
                    BrowserRequestList(count: matches.count) {
                        ForEach(matches) { item in
                            BrowserRequestRow(item: item, server: vault.cache?.server, title: item.name,
                                          detail: item.username ?? "", trailing: "Update") {
                                controller.savePassword(.init(accessRevision: revision, item: item))
                            }
                        }
                    }
                }
            } else if vault.isUnlocked, let request {
                let groups = request.groups(in: vault.items)
                let cards = request.fillMode == "card"
                if groups.exact.isEmpty && groups.related.isEmpty {
                    note(cards ? "No card in Vault. Add a card entry, sync, and try again." : "No matching login. Add this website to the entry in Vault, sync, and try again.")
                } else {
                    VStack(alignment: .leading, spacing: 12) {
                        if !groups.exact.isEmpty { section(cards ? "Cards" : "This website", groups.exact, vault: vault, request: request) }
                        if !groups.related.isEmpty { section("Related websites", groups.related, vault: vault, request: request) }
                    }
                }
            } else if vault.isUnlocked || vault.busy {
                spinner
            } else {
                unlockForm(vault)
            }
        }
    }

    /// Touch ID or the master password, for this one passkey.
    private func verification(_ approval: SSHApproval) -> some View {
        VStack(spacing: 12) {
            Text(approval.mode == .biometric ? "Touch ID to create this passkey" : "Enter your master password to create this passkey.")
                .font(approval.mode == .biometric ? .kitBody : .kitDetail)
                .foregroundStyle(approval.mode == .biometric ? .primary : .secondary)
                .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
            authentication(approval)
            if approval.mode == .biometric {
                Button("Use master password") { controller.passkeyPassword() }
                    .buttonStyle(.plain).font(.kitDetail).foregroundStyle(.secondary)
                    .accessibilityIdentifier("conn-passkey-use-password")
            }
        }
        .frame(maxWidth: .infinity)
    }

    private func authentication(_ approval: SSHApproval) -> some View {
        var view = ApprovalAuthenticationView(approval: approval, focusRevision: controller.passkeyPasswordRevision,
            clearPassword: { controller.clearPasskeyPassword() },
            isCurrent: { controller.activeApproval === approval }, accessibilityPrefix: "conn-passkey")
        #if DEBUG
        view.fixtureFingerprint = fixtureFingerprint || ProcessInfo.processInfo.environment["VAULT_UI_DEMO"] == "1"
        #endif
        return view
    }

    private var spinner: some View {
        ProgressView().controlSize(.small)
            .colorMultiply(colorScheme == .dark ? .white : .black)
            .frame(height: Kit.prominentHeight)
    }

    private func note(_ text: String) -> some View {
        Text(verbatim: text).font(.kitLabel).foregroundStyle(.secondary).multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true).frame(maxWidth: 300)
    }

    private func section(_ title: String, _ items: [VaultItem], vault: VaultSession, request: ChromeFillRequest) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.kitSection).foregroundStyle(.secondary).padding(.leading, Kit.rowInset)
            BrowserRequestList(count: items.count) {
                ForEach(items) { item in
                    BrowserRequestRow(item: item, server: vault.cache?.server, title: item.name,
                                  detail: request.fillMode == "card" ? CardFill.summary(item.card) : item.username ?? "",
                                  trailing: request.fillMode == "card" ? request.recipient : item.id == request.recentItemID ? "Last used" : nil) {
                        controller.fill(item)
                    }
                }
            }
        }
    }

    // MARK: Unlock

    private func unlockForm(_ vault: VaultSession) -> some View {
        VStack(spacing: 10) {
            MasterPasswordField(password: $password, focus: $passwordFocused, onSubmit: unlock)
            if vault.biometricEnabled {
                Button { Task { await controller.unlock() } } label: {
                    HStack(spacing: 5) {
                        KitIconImage(.touchID, size: 12)
                        Text("Unlock with Touch ID")
                    }
                }
                .buttonStyle(.plain).font(.kitDetail).foregroundStyle(.secondary)
            }
        }
        .onAppear { passwordFocused = true }
    }

    private func unlock() {
        guard !password.isEmpty else { return }
        let value = password; password = ""
        Task { await controller.unlock(password: value) }
    }

    // MARK: Footer

    private var createsPasskey: Bool {
        controller.vault?.isUnlocked == true && controller.vault?.busy == false && controller.browserRequest?.creating == true &&
            !controller.usingPasskey
    }

    /// A new password has no entry to pick, so Save sits next to Cancel.
    private var savesNewPassword: Bool {
        guard let vault = controller.vault, vault.isUnlocked, !vault.busy, controller.browserRequest == nil,
              controller.request?.save != nil else { return false }
        return controller.passwordSaveMatches.isEmpty
    }

    /// Passkey requests can go back to the browser's own providers: a quiet link at the leading edge,
    /// with Cancel and the primary action at the trailing edge. Other footers centre their buttons.
    private var offersOtherProvider: Bool { controller.request?.mode.hasPrefix("passkey-") == true && controller.ceremonyPolicy.requiresDocumentConfirmation }

    private var footer: some View {
        HStack(spacing: 8) {
            if offersOtherProvider {
                Button("Use another provider") { controller.useBrowser() }
                    .disabled(controller.submittingPasskey)
                    .buttonStyle(.plain).font(.kitButton).foregroundStyle(.secondary)
                    .lineLimit(1).fixedSize()
                    .padding(.leading, Kit.rowInset)
                Spacer(minLength: 0)
            }
            Button("Cancel") { controller.finish() }.disabled(controller.submittingPasskey).buttonStyle(.kitSecondary).keyboardShortcut(.cancelAction)
            if unlocked, controller.pickRequest != nil {
                Button("Deny") { controller.finish(outcome: .denied) }.buttonStyle(.kitSecondary)
                if controller.selection != nil {
                    Button("Share once") { controller.shareSelection(link: linkItem) }
                        .buttonStyle(.kitPrimary).disabled(controller.vault?.busy != false)
                }
            }
            if unlocked, controller.confirmation != nil {
                Button("Share once") { controller.confirmRelease() }
                    .buttonStyle(.kitPrimary)
                    .accessibilityIdentifier("conn-share-once")
            }
            if createsPasskey {
                Button(passkeySave.title) { passkeySave.perform() }
                    .buttonStyle(.kitPrimary).keyboardShortcut(.defaultAction).disabled(!passkeySave.enabled)
            }
            if savesNewPassword, let revision = controller.vault?.accessRevision {
                Button("Save password") { controller.savePassword(.init(accessRevision: revision)) }
                    .buttonStyle(.kitPrimary).keyboardShortcut(.defaultAction)
            }
        }
        .frame(maxWidth: .infinity)
    }
}

extension ChromeFillView {
    private func pickerHeader(_ request: ConnectedPickRequest, app: ConnectedApp) -> some View {
        let kind = app.clientKind == .server ? "Server" : "App"
        let item = request.database ? "a database" : "a login"
        let action = !unlocked ? "Unlock to choose" : controller.selection == nil ? "Choose" : "Share"
        return VStack(spacing: 6) {
            KitIconImage(app.clientKind == .server ? .server : .desktop, size: 24)
            Text("\(action) \(item)").font(.kitHeading)
            Text(verbatim: "\(kind) · \(app.displayName)").font(.kitLabel)
            Text(verbatim: "\(app.signingIdentifier) · Team \(app.teamIdentifier)").font(.kitDetail)
            if let context = request.context {
                Text(verbatim: "Unverified context · \(context)").font(.kitDetail).foregroundStyle(.secondary)
            }
        }
        .multilineTextAlignment(.center)
        .fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder private func pickerContent(_ request: ConnectedPickRequest, vault: VaultSession) -> some View {
        if let item = controller.selectedItem(in: vault) {
            VStack(spacing: 12) {
                KitGroup {
                    KitRow(item.name, detail: item.database?.username ?? item.username ?? "No username") { EmptyView() }
                        .fixedSize(horizontal: false, vertical: true)
                    if let db = item.database {
                        KitRow("Database", detail: "\(db.host):\(db.port)/\(db.database)") { EmptyView() }
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    KitRow("Fields to share", detail: request.summary) { EmptyView() }
                    if controller.connection.app?.clientKind == .server, request.clientItemRef == nil {
                        KitRow("Link this item", detail: "The server can request it again until Vault quits. You still approve each share.") {
                            KitSwitch("Link this item", isOn: $linkItem)
                        }
                    }
                }
                Button("Choose again") { linkItem = false; controller.selection = nil }.buttonStyle(.kit)
            }
        } else {
            let items = controller.pickerItems(vault, search: pickerSearch)
            VStack(spacing: 10) {
                Text(verbatim: "Requested · " + request.summary).font(.kitDetail)
                    .foregroundStyle(.secondary).multilineTextAlignment(.center)
                KitSearchField(text: $pickerSearch, prompt: request.database ? "Search databases" : "Search logins")
                if items.isEmpty { note("No eligible items match.") }
                else {
                    BrowserRequestList(count: items.count) {
                        ForEach(items) { item in
                            BrowserRequestRow(item: nil, server: nil, title: item.name,
                                detail: item.database.map { "\($0.username) · \($0.host)" } ?? item.username ?? "") {
                                controller.choose(item.id)
                            }
                        }
                    }
                }
            }
        }
    }
}
