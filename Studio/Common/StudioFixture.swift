import SwiftUI
import BitwardenSdk
import Observation
import VaultCore

/// One disposable session for one catalog state. The app never creates a production coordinator.
@MainActor @Observable final class StudioFixture {
    let surface: StudioSurface
    let state: String
    let vault: VaultSession
    let nav = VaultNavigation()
    var conflict: VaultConflict?
    var tagFilter = VaultTagFilter(selected: ["orbit"], match: .all)
    var completed: String?
    var closed = false

    func finish(_ message: String) { completed = message }
    #if os(macOS)
    let coordinator: MacVaultCoordinator
    var chrome: ChromeFillController?
    var chromePipe: Pipe?
    var access: AccessRequestPanel?
    #endif

    init(surface: StudioSurface, state: String) {
        self.surface = surface
        self.state = state
        let screen: String
        switch surface.id {
        case "signin": screen = "signin"
        case "unlock": screen = "locked"
        case "detail": screen = "detail:" + Self.itemID(state)
        case "settings", "health", "trash": screen = surface.id
        case "library" where state == "favorites": screen = "favorites"
        case "chrome-create", "phone-create", "passkey-destination": screen = "provider-create"
        default: screen = "studio"
        }
        setenv("VAULT_UI_SCREEN", screen, 1)
        vault = VaultDemo.session(unlocked: !["signin", "unlock"].contains(surface.id), offlineOnly: true)
        vault.readUnlockKey = { _, _, _ in nil }
        var identity = VaultItem(id: "identity-Public identity", name: "Public identity", username: nil, password: nil,
            notes: nil, uris: [], requiresMasterPassword: false)
        identity.type = .identity
        var identityDraft = RecordDraft(kind: .identity)
        identityDraft.values = ["firstName": "Demo", "lastName": "Person", "email": "demo@example.com", "country": "Netherlands"]
        identity.identity = identityDraft.identity
        vault.items.append(identity)
        vault.items.append(VaultItem(id: "login-Private account", name: "Private account", username: "demo@example.com",
            password: "public-fixture", notes: nil, uris: [], requiresMasterPassword: true, isLogin: true))
        if state == "locked" { vault.isUnlocked = false }
        if surface.id == "unlock" { vault.biometricEnabled = state.hasPrefix("touch-id") }
        if state == "error" || state == "password-error" {
            vault.error = "The public fixture could not complete this request. Try again."
        }
        if surface.id == "signin" {
            if state == "two-factor" { vault.twoFactorProviders = [0] }
        }
        if state == "empty", ["library", "health", "folders", "tag-filter"].contains(surface.id) { vault.items = []; vault.folders = [] }
        if surface.id == "detail" { nav.selectedID = Self.itemID(state) }
        if surface.id == "phone-passkey", state == "choice" {
            vault.passkeys = vault.items.filter { $0.id == "login-GitHub" }.map(VaultDemo.passkey)
        }
        if surface.id == "library", state == "no-results" {
            setenv("VAULT_UI_SEARCH", "No matching public fixture", 1)
        } else { unsetenv("VAULT_UI_SEARCH") }
        if surface.id == "library" {
            if state == "no-results" { nav.search = "No matching public fixture" }
            if state == "favorites" { nav.show(.favorites) }
        }
        if surface.id == "settings" { nav.open(.settings) }
        if surface.id == "health" { nav.open(.health) }
        if surface.id == "trash" { nav.open(.trash) }
        if surface.id == "trash", state == "populated" { vault.prepareStudio(trash: Array(vault.items.prefix(3))) }
        if surface.id == "pending", state != "empty", let item = vault.items.first(where: { $0.id == Self.itemID("login") }) {
            vault.prepareStudio(pending: [.init(id: UUID(), item: item,
                state: state == "conflict" ? .conflict : state == "uncertain" ? .uncertain : .queued,
                existingID: item.id, editVersion: UUID())])
        }
        if surface.id == "sync-status" {
            vault.prepareStudio(issue: state == "offline" ? .offline : state == "sign-in-required" ? .signInRequired : .failed)
        }
        if surface.id == "sync-signin", state == "two-factor" { vault.twoFactorProviders = [0] }
        if surface.id == "conflict", state == "differences" {
            let id = "00000000-0000-0000-0000-000000000091"
            let local = VaultItem(id: id, name: "GitHub work", username: "work@example.com", password: "public-local",
                notes: "Changed on this device", uris: [], requiresMasterPassword: false, isLogin: true)
            let server = VaultItem(id: id, name: "GitHub", username: "demo@example.com", password: "public-server",
                notes: "Changed on another device", uris: [], requiresMasterPassword: false, isLogin: true)
            let pending = PendingVaultItem(id: UUID(), item: local, state: .conflict, existingID: id, editVersion: UUID())
            let payload = try! JSONSerialization.data(withJSONObject: ["id": id, "type": 1, "name": "public-layout-value",
                "key": "public-layout-key", "revisionDate": "2026-11-04T12:00:00Z", "login": [:]])
            let review = VaultConflict(pending: pending, server: server, serverPayload: payload)
            vault.items.append(server)
            vault.prepareStudio(pending: [pending], conflict: review)
            conflict = review
        }
        #if os(macOS)
        coordinator = MacVaultCoordinator(vault: vault, defaults: nil, browserLaunch: false,
            automaticSyncEnabled: false, desktopActivationEnabled: false)
        coordinator.desktopUnlock.canAuthenticate = { _ in false }
        coordinator.desktopUnlock.authorize = { vault, password, request in await vault.unlock(password: password, request: request) }
        coordinator.desktopUnlock.record = { _ in }
        coordinator.desktopUnlock.demoFingerprint = true
        if surface.id == "unlock" {
            // Mac renders the request-owned password error. Keep the shared
            // session error fixture for the unchanged mobile lock screen.
            vault.error = nil
            // Touch ID stays enabled in every state, so the password states offer it again.
            vault.biometricEnabled = true
            if !state.hasPrefix("touch-id") { coordinator.showPassword = true }
            coordinator.desktopUnlock.prepareStudio(password: !state.hasPrefix("touch-id"),
                passwordError: state == "error" || state == "password-error", unlocking: state == "unlocking",
                sensor: state != "biometrics-unavailable", waiting: state == "touch-id-waiting")
        }
        if surface.id == "signin", state == "change-account" {
            vault.cache = VaultDemo.session(offlineOnly: true).cache
            coordinator.changingAccount = true
        }
        #endif
        vault.studioAction = { [weak self] message in self?.finish(message) }
        vault.studioAccount = { VaultDemo.session(offlineOnly: true).cache }
        vault.studioSSHKey = { VaultDemo.savedSSHKey }
    }

    static func itemID(_ kind: String) -> String {
        switch kind {
        case "ssh": "ssh-Deploy key"
        case "database": "db-Production"
        case "note": "note-Domain renewals"
        case "card": "card-Amex Business"
        case "identity": "identity-Public identity"
        case "code": "login-Cloudflare"
        case "reprompt": "login-Private account"
        default: "login-GitHub"
        }
    }

    func item(_ kind: String) -> VaultItem? {
        let id = Self.itemID(kind)
        return vault.items.first { $0.id == id }
    }

    @ViewBuilder var sharedView: some View {
        switch surface.id {
        // New entries open through +'s own sheet builder, as the app presents them.
        case "edit-login":
            if state == "new" { NewItemButton.editor(.login, vault: vault) } else { LoginEditor(vault: vault, item: item("login")) }
        case "edit-database":
            if state == "new" { NewItemButton.editor(.database, vault: vault) } else { DatabaseEditor(vault: vault, item: item("database")) }
        case "edit-ssh":
            if state == "edit" { SSHKeyEditor(vault: vault, item: item("ssh")) }
            else { NewItemButton.editor(.ssh(state == "import" ? .importKey : .generate), vault: vault) }
        case "edit-note":
            if state == "new" { NewItemButton.editor(.record(.secureNote), vault: vault) } else { RecordEditor(vault: vault, kind: .secureNote, item: item("note")) }
        case "edit-card":
            if state == "new" { NewItemButton.editor(.record(.card), vault: vault) } else { RecordEditor(vault: vault, kind: .card, item: item("card")) }
        case "edit-identity":
            if state == "new" { NewItemButton.editor(.record(.identity), vault: vault) } else { RecordEditor(vault: vault, kind: .identity, item: item("identity")) }
        case "properties": if let item = item("login") { EntryPropertiesEditor(vault: vault, item: item) }
        case "duplicate": if let item = item("note") { DuplicateEntryEditor(vault: vault, item: item) { _ in } }
        case "folders": FoldersView(vault: vault)
        case "delete-folder":
            FolderDeletionView(vault: vault, preview: folderPreview,
                destination: state == "trash-entries" ? .trash : .noFolder)
        case "tag-filter": TagFilterView(vault: vault, filter: Binding(get: { self.tagFilter }, set: { self.tagFilter = $0 }))
        case "tags": TagManagementView(vault: vault)
        case "edit-tag": TagOperationEditor(vault: vault, tag: "Orbit", action: state == "merge" ? .merge : state == "delete" ? .remove : .rename)
        case "assign-tags": TagAssignmentView(vault: vault)
        case "tag-preview":
            if let preview = try? vault.previewTags(.rename("Orbit", "Work")) {
                TagChangePreviewView(vault: vault, preview: preview)
            }
        case "pending": PendingChangesView(vault: vault)
        case "passkey-destination": PasskeySaveView.studioChooser(vault: vault, request: VaultDemo.passkeyRequest)
        case "sync-status": VaultSyncStatus(vault: vault).padding(24)
        case "sync-signin": VaultSyncSignIn(vault: vault)
        case "conflict":
            if let conflict { ConflictReviewView(vault: vault, review: conflict) }
            else if let item = item("login") {
                ConflictReviewView(vault: vault, review: VaultConflict(pending: .init(id: UUID(), item: item,
                    state: .conflict, existingID: item.id, editVersion: UUID()), server: item, serverPayload: Data()))
            }
        case "otp":
            #if os(iOS)
            if let setup = try? OTPSetup(url: URL(string: "otpauth://totp/Example:demo?secret=JBSWY3DPEHPK3PXP&issuer=Example")!) {
                OTPSetupView(vault: vault, setup: setup)
            }
            #else
            EmptyView()
            #endif
        case "scanner":
            #if os(iOS)
            OTPScanner(onScan: { _ in })
            #else
            EmptyView()
            #endif
        case "attachment":
            if let item = item("login") {
                if state == "text" {
                    AttachmentPreview(vault: vault, item: item, attachment: VaultAttachment(id: "public-text", name: "Example.txt", size: "120"),
                        studioData: Data("Public layout fixture\n\nAttachments stay in memory while this preview is open.\n\nThis is sample text for reviewing typography and scrolling.".utf8))
                } else {
                AttachmentPreview(vault: vault, item: item, attachment: VaultAttachment(id: "public-unavailable", name: "Example.txt", size: "120"))
                }
            }
        default: EmptyView()
        }
    }

    private var folderPreview: FolderDeletionPreview {
        FolderDeletionPreview(session: UUID(), folder: vault.folders.first ?? VaultFolder(id: "folder-work", name: "Work", encryptedName: ""), entries:
            vault.items.prefix(3).map { .init(id: $0.id, name: $0.name, source: Data(), alreadyTrashed: false, issue: nil) })
    }
}
