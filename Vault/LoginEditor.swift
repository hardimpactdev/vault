import SwiftUI
import AVFoundation
import DesignKit
import VaultCore
#if os(iOS)
import VisionKit
#endif

struct LoginEditor: View {
    private typealias WebsiteRow = LoginDraft.WebsiteRow
    @State private var websites: [WebsiteRow]
    @FocusState private var focusedWebsite: UUID?

    let vault: VaultSession
    let itemID: String?
    @State private var collectionID = ""
    @State private var pending: PendingVaultItem?
    @State private var editToken = UUID()
    @State private var revision: String?
    let duplicating: Bool
    var duplicated: (String) -> Void
    @State private var properties: EntryProperties
    @State private var draft: LoginDraft
    @State private var length = 24
    @State private var symbols = true
    @State private var reveal = false
    @State private var generatingReplacement = false
    @State private var scanning = false
    @State private var cameraPresentation = CameraScanPresentation()
    @State private var scannedCode: String?
    @State private var localError: String?
    @State private var newTag = ""
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var scenePhase

    init(vault: VaultSession, item: VaultItem? = nil, pending: PendingVaultItem? = nil, collectionID: String = "", duplicating: Bool = false, duplicated: @escaping (String) -> Void = { _ in }) {
        let pending = duplicating ? nil : pending ?? item.flatMap { vault.pendingChange(for: $0.id) }
        let item = pending?.item ?? item
        self.vault = vault; _pending = State(initialValue: pending)
        _collectionID = State(initialValue: collectionID)
        _properties = State(initialValue: EntryProperties(item: item))
        self.duplicating = duplicating
        self.duplicated = duplicated
        _websites = State(initialValue: WebsiteRow.rows(item))
        itemID = item?.id
        _revision = State(initialValue: item.flatMap { vault.editRevision(itemID: $0.id) })
        _draft = State(initialValue: LoginDraft(name: (item?.name ?? "") + (duplicating ? " copy" : ""), username: item?.username ?? "",
            password: item?.password ?? "", notes: item?.notes ?? "", totp: item?.totp ?? ""))
    }

    private func generate() {
        do { draft.password = try vault.generatePassword(length: length, symbols: symbols) }
        catch { localError = "Could not generate a password." }
    }

    #if os(iOS)
    private func scan() {
        #if VAULT_STUDIO
        localError = "Camera scanning is unavailable in Studio. Enter the public setup key instead."; return
        #endif
        localError = nil
        guard DataScannerViewController.isSupported else {
            localError = "QR scanning is unavailable on this device. Enter the setup key instead."
            return
        }
        Task {
            // The permission alert temporarily deactivates the app; actual
            // backgrounding still locks the vault and discards this draft.
            vault.isRequestingCameraPermission = true
            defer { vault.isRequestingCameraPermission = false }
            let granted: Bool
            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized: granted = true
            case .notDetermined: granted = await AVCaptureDevice.requestAccess(for: .video)
            default: granted = false
            }
            guard access() == .allowed else { return }
            guard granted else {
                localError = "Allow camera access for Vault in iOS Settings, or enter the setup key instead."
                return
            }
            cameraPresentation.permissionGranted()
            presentScannerIfReady()
        }
    }

    private func presentScannerIfReady() {
        guard cameraPresentation.takeIfReady(
            active: scenePhase == .active && UIApplication.shared.applicationState == .active,
            unlocked: access() == .allowed) else { return }
        guard DataScannerViewController.isAvailable else {
            localError = "Camera scanning is unavailable. Enter the setup key instead."
            return
        }
        scanning = true
    }

    #endif
    private func clear() {
        vault.endPendingEdit(editToken)
        pending = nil; websites = []; cameraPresentation.cancel(); scanning = false
        scannedCode = nil; generatingReplacement = false; draft = LoginDraft()
        properties = EntryProperties(); newTag = ""; reveal = false
    }
    private func close() { clear(); dismiss() }

    private var title: String { duplicating ? "Duplicate login" : itemID == nil && pending == nil ? "New login" : "Edit login" }
    private var isShared: Bool { !collectionID.isEmpty || vault.items.contains { $0.id == itemID && $0.organizationID != nil } }
    private func access() -> VaultSession.EditorAccess {
        vault.editorAccess(itemID: itemID, pending: pending, requires: duplicating ? \.canDuplicate : \.canEdit)
    }
    private var canSave: Bool {
        properties.reservedNameIssue == nil && access() == .allowed && (!isShared || vault.syncIssue != .offline)
            && (collectionID.isEmpty || vault.sharedDestination(collectionID: collectionID) != nil)
            && !vault.busy && !(pending == nil && vault.hasEditConflict(itemID: itemID, revision: revision))
            && !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
    private let otpFooter = "Enter the setup key or link from the website. Leave empty for no code. Changes take effect when you save."

    private func save() {
        guard canSave else { return }
        localError = nil
        let destination = vault.sharedDestination(collectionID: collectionID)
        guard collectionID.isEmpty || destination != nil else { localError = "Collection access changed. Choose an available destination."; return }
        if let problem = properties.commitTypedTag(&newTag) { localError = problem; return }
        draft.properties = properties
        draft.websiteRows = websites
        Task {
            if let pending {
                if await vault.savePendingLogin(draft, pending: pending) { close() }
            } else if duplicating, let itemID {
                if let id = await vault.duplicateEntry(itemID: itemID, revision: revision,
                    name: draft.name, notes: draft.notes, login: draft) { close(); duplicated(id) }
            } else if await vault.saveLogin(draft, itemID: itemID, revision: revision, shared: destination) { close() }
        }
    }

    private func addWebsite() {
        let website = WebsiteRow(address: "")
        websites.append(website); focusedWebsite = website.id
    }

    @ViewBuilder private var fields: some View {
        EditorSection("Login", footer: duplicating ? DuplicateEntryExplanation.text : nil) {
            EditorField("Name", text: $draft.name)
            EditorField("Username", text: $draft.username).textContentType(.username)
            KitInputRow("Password", text: $draft.password, secure: true, revealed: $reveal) {
                KitIconButton(.generate, help: "Generate a password") {
                    if draft.password.isEmpty { generate() } else { generatingReplacement = true }
                }
            }
            .textContentType(.newPassword)
        }
        EditorSection("Password generator") {
            KitLabeledRow("Length") {
                Text("\(length) characters").font(.kitBody).monospacedDigit().fixedSize()
                Spacer()
                Stepper("Length", value: $length, in: 12...64).labelsHidden()
            }
            EditorToggle("Symbols", isOn: $symbols)
        }
        EditorSection("Websites") {
            ForEach($websites) { $website in
                let policy = LoginMatch.label(website.match)
                KitInputRow(policy ?? "Address", text: $website.address, prompt: "https://example.com",
                            focusOnAppear: focusedWebsite == website.id) {
                    KitIconButton(.remove, help: "Delete website") { websites.removeAll { $0.id == website.id } }
                }
                .accessibilityLabel(policy.map { "Website, " + $0 } ?? "Website")
                .websiteKeyboard()
            }
            EditorAction("Add website", icon: .add, action: addWebsite)
        }
        EditorSection("Verification code", footer: otpFooter) {
            EditorField("Setup key", text: $draft.totp, prompt: "Setup key or otpauth:// link", secure: true)
                .accessibilityLabel("Authenticator setup key or link")
            #if os(iOS)
            KitActionRow("Scan QR code", icon: .scan, action: scan)
                .disabled(vault.isRequestingCameraPermission)
            #endif
        }
    }
    #if os(macOS)
    private static let confirmVerb = "click"
    #else
    private static let confirmVerb = "tap"
    #endif

    var body: some View {
        EditorSheet(title: title, canConfirm: canSave, canCancel: !vault.busy, disabled: vault.busy,
                    status: vault.busy ? (vault.duplicateStatus ?? "Saving…") : nil,
                    size: CGSize(width: 560, height: 720), borderedHeader: true, holdsReturn: !newTag.isEmpty,
                    cancel: close, confirm: save) {
            if !duplicating { OrganizationEditorSection(vault: vault, itemID: itemID, collectionID: $collectionID) }
            VaultEditConflict(vault: vault, itemID: pending == nil ? itemID : nil, revision: revision) { item in
                draft = LoginDraft(name: item.name + (duplicating ? " copy" : ""), username: item.username ?? "", password: item.password ?? "", notes: item.notes ?? "", websites: item.uris.compactMap(\.uri).joined(separator: "\n"), totp: item.totp ?? "")
                websites = WebsiteRow.rows(item)
                properties = EntryProperties(reloading: item, clearing: &newTag); revision = vault.editRevision(itemID: item.id); reveal = false
                localError = nil; scannedCode = nil; generatingReplacement = false
            }
            fields
            EditorSection("Notes") { EditorField("Notes", text: $draft.notes, lines: 4...12, labelHidden: true) }
            EntryPropertiesSection(vault: vault, draft: $properties, newTag: $newTag)
                .id(revision)
            if let error = localError ?? vault.error { EditorMessage(error) }
        }
        .credentialInput()
        .confirmationDialog("Replace the password in this draft?", isPresented: $generatingReplacement, titleVisibility: .visible) {
            Button("Generate replacement", action: generate)
        } message: { Text("The saved login changes only when you \(Self.confirmVerb) Save.") }
        #if os(iOS)
        .sheet(isPresented: $scanning) {
            OTPScanner { code in
                guard access() == .allowed else { return }
                if draft.totp.isEmpty { draft.totp = code }
                else { scannedCode = code }
            }
        }
        #endif
        .confirmationDialog("Replace the verification code in this draft?",
            isPresented: Binding(get: { scannedCode != nil && !scanning }, set: { if !$0 { scannedCode = nil } }),
            titleVisibility: .visible) {
                Button("Replace code", role: .destructive) {
                    if let code = scannedCode { draft.totp = code }
                    scannedCode = nil
                }
                Button("Cancel", role: .cancel) { scannedCode = nil }
            } message: { Text("The saved login changes only when you \(Self.confirmVerb) Save.") }
        .interactiveDismissDisabled(vault.busy || vault.isRequestingCameraPermission)
        .privacySensitive()
        .overlay { if scenePhase != .active { Rectangle().fill(.background).ignoresSafeArea() } }
         .onChange(of: scenePhase) { _, phase in
            if phase == .background { close() }
            #if os(iOS)
            if phase == .active { presentScannerIfReady() }
            #endif
        }
        #if os(iOS)
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)) { _ in
            presentScannerIfReady()
        }
        #endif
        .onAppear { vault.beginPendingEdit(pending, token: editToken) }
        .protectDraft(access, close: close)
        .onDisappear { if !scanning { clear() } }
    }
}
