import SwiftUI
import UniformTypeIdentifiers
import BitwardenSdk
import DesignKit
import VaultCore

struct SSHKeyEditor: View {
    enum Mode: String, CaseIterable, Identifiable {
        case generate = "Generate", importKey = "Import"
        var id: String { rawValue }
    }
    let vault: VaultSession
    let itemID: String?
    @State private var pending: PendingVaultItem?
    @State private var editToken = UUID()
    @State private var revision: String?
    let originalPublicKey: String?
    let originalFingerprint: String?
    @State private var properties: EntryProperties
    @State private var draft: SSHKeyDraft
    @State private var mode: Mode
    @State private var replacing: Bool
    @State private var algorithm: KeyAlgorithm = .ed25519
    @State private var imported = ""
    @State private var passphrase = ""
    @State private var selectingFile = false
    @State private var preparing = false
    @State private var preparation = UUID()
    @State private var localError: String?
    @State private var confirmReplacement = false
    @State private var newTag = ""
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var phase

    init(vault: VaultSession, item: VaultItem? = nil, mode: Mode = .generate, pending: PendingVaultItem? = nil) {
        let pending = pending ?? item.flatMap { vault.pendingChange(for: $0.id) }
        let item = pending?.item ?? item
        self.vault = vault; itemID = item?.id; _pending = State(initialValue: pending)
        _revision = State(initialValue: item.flatMap { vault.editRevision(itemID: $0.id) })
        originalPublicKey = item?.sshPublicKey; originalFingerprint = item?.sshFingerprint
        _properties = State(initialValue: EntryProperties(item: item))
        _draft = State(initialValue: SSHKeyDraft(name: item?.name ?? "", notes: item?.notes ?? ""))
        _mode = State(initialValue: mode); _replacing = State(initialValue: item == nil)
    }

    private func access() -> VaultSession.EditorAccess {
        vault.editorAccess(itemID: itemID, pending: pending, requires: \.canEditSSH)
    }
    private var canEdit: Bool { access() == .allowed }
    private var working: Bool { preparing || vault.busy }
    private var title: String { itemID != nil ? "Edit SSH key" : mode == .generate ? "New SSH key" : "Import SSH key" }
    private func clearKey() { preparation = UUID(); preparing = false; draft.replacement = nil; imported = ""; passphrase = "" }
    private func clear() {
        vault.endPendingEdit(editToken)
        pending = nil; clearKey(); draft = SSHKeyDraft(); properties = EntryProperties(); newTag = ""
    }
    private func close() { clear(); dismiss() }

    private func generate() async {
        let token = UUID(); preparation = token; preparing = true; localError = nil
        defer { if preparation == token { preparing = false } }
        do {
            let key: SshKeyView
            #if DEBUG
            if VaultDemo.enabled { key = try VaultDemo.sshKey(algorithm: algorithm) }
            else { key = try await vault.prepareSSHKey(algorithm: algorithm) }
            #else
            key = try await vault.prepareSSHKey(algorithm: algorithm)
            #endif
            guard preparation == token, vault.isUnlocked, !Task.isCancelled else { return }
            draft.replacement = key
        } catch is CancellationError {} catch { localError = "Could not generate the SSH key. Try again." }
    }

    private func readFile(_ result: Result<[URL], Error>) {
        do {
            guard let url = try result.get().first else { return }
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            guard vault.isUnlocked, try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else {
                throw VaultError.message("Choose a private key file.")
            }
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            var bytes = try handle.read(upToCount: 65_537) ?? Data()
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            guard bytes.count <= 65_536, let text = String(data: bytes, encoding: .utf8) else {
                throw VaultError.message("Choose a UTF-8 private key file smaller than 64 KB.")
            }
            imported = text; draft.replacement = nil; localError = nil
            if draft.name.isEmpty { draft.name = url.deletingPathExtension().lastPathComponent }
        } catch { localError = (error as? VaultError)?.localizedDescription ?? "Could not read the selected file." }
    }

    private func save() async {
        guard !working else { return }
        localError = nil
        if let problem = properties.commitTypedTag(&newTag) { localError = problem; return }
        draft.properties = properties
        if replacing && mode == .importKey {
            let token = UUID(); preparation = token; preparing = true
            do {
                let key = try await vault.prepareSSHKey(imported: imported, password: passphrase)
                guard preparation == token, vault.isUnlocked else { return }
                draft.replacement = key; passphrase = ""; preparing = false
            } catch {
                if preparation == token {
                    preparing = false
                    localError = (error as? VaultError)?.localizedDescription ?? "Could not import this key."
                }
                return
            }
        }
        if let pending {
            if await vault.savePendingSSHKey(draft, pending: pending) { close() }
        } else if await vault.saveSSHKey(draft, itemID: itemID, revision: revision) { close() }
    }

    private var canSave: Bool {
        !(working || properties.reservedNameIssue != nil || (pending == nil && vault.hasEditConflict(itemID: itemID, revision: revision)) || vault.sshSaveNeedsReview
          || draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
          || (replacing && (mode == .generate ? draft.replacement == nil : imported.isEmpty)))
    }
    private let algorithms: [(value: KeyAlgorithm, title: String)] = [
        (.ed25519, "Ed25519 (recommended)"), (.rsa3072, "RSA 3072"), (.rsa4096, "RSA 4096"), (.ecdsaP256, "ECDSA P-256")
    ]
    private let replacementNote = "Replacing this key changes its public key. Update the servers that trust it separately."

    private var privateKeySection: some View {
        EditorSection("Private key", footer: itemID != nil ? replacementNote : nil) {
            KitLabeledRow("Source") {
                Spacer()
                KitSegmented(selection: $mode, options: Mode.allCases.map { ($0, $0.rawValue) })
                    .fixedSize()
                    .accessibilityLabel("Source")
                    .accessibilityValue(mode.rawValue)
            }
            if mode == .generate {
                EditorPicker("Algorithm", selection: $algorithm, options: algorithms)
                EditorAction(draft.replacement == nil ? "Generate key" : "Generate another key", icon: .generate) {
                    Task { await generate() }
                }
            } else {
                EditorAction("Choose private key file…", icon: .file) { selectingFile = true }
                HStack(alignment: .top, spacing: 8) {
                    Text("Private key").font(.kitLabel).foregroundStyle(.secondary)
                        .frame(width: Kit.inputLabelWidth, alignment: .leading).padding(.top, 1)
                    TextEditor(text: $imported)
                        .font(.system(size: 12, design: .monospaced))
                        .scrollContentBackground(.hidden)
                        .autocorrectionDisabled()
                        .frame(height: 110)
                        .padding(.leading, -5)
                        .overlay(alignment: .topLeading) {
                            if imported.isEmpty {
                                Text("Paste the private key").font(.kitBody).foregroundStyle(.tertiary).allowsHitTesting(false)
                            }
                        }
                        .accessibilityLabel("Private key")
                }
                .padding(.leading, Kit.rowInset).padding(.trailing, 8).padding(.vertical, 10)
                EditorField("Passphrase", text: $passphrase, prompt: "Only if the key is encrypted", secure: true)
            }
            if itemID != nil {
                EditorAction("Keep existing key", icon: .reload) { replacing = false; clearKey() }
            }
        }
    }

    private func publicKeySection(_ publicKey: String, fingerprint: String?) -> some View {
        EditorSection("SSH key") {
            if draft.replacement != nil {
                SSHPrivateKeyField(allowed: canEdit && !working, authorized: {
                    canEdit && !working && draft.replacement?.publicKey == publicKey
                }) {
                    guard canEdit, !working, let key = draft.replacement else { throw CancellationError() }
                    return key.privateKey
                }
                .id(publicKey)
            }
            KitFieldRow("Public key", value: publicKey, mono: true, lines: 4, labelWidth: Kit.inputLabelWidth)
            if let fingerprint { KitFieldRow("Fingerprint", value: fingerprint, mono: true, labelWidth: Kit.inputLabelWidth) }
        }
    }

    var body: some View {
        EditorSheet(title: title, canConfirm: canSave, canCancel: !vault.busy, disabled: working,
                    status: preparing ? "Preparing key…" : vault.busy ? "Saving…" : nil,
                    size: CGSize(width: 560, height: 660), borderedHeader: true, holdsReturn: !newTag.isEmpty,
                    cancel: close, confirm: {
                        if itemID != nil && replacing { confirmReplacement = true }
                        else { Task { await save() } }
                    }) {
            VaultEditConflict(vault: vault, itemID: pending == nil ? itemID : nil, revision: revision) { item in
                clearKey(); draft = SSHKeyDraft(name: item.name, notes: item.notes ?? ""); properties = EntryProperties(reloading: item, clearing: &newTag)
                revision = vault.editRevision(itemID: item.id); replacing = false
                localError = nil; confirmReplacement = false
            }
            EditorSection {
                EditorField("Name", text: $draft.name)
                EditorField("Notes", text: $draft.notes, lines: 3...6)
            }
            if replacing {
                privateKeySection
            } else {
                EditorSection { EditorAction("Replace private key…", icon: .replace) { replacing = true } }
            }
            if let publicKey = draft.replacement?.publicKey ?? (replacing ? nil : originalPublicKey) {
                publicKeySection(publicKey, fingerprint: draft.replacement?.fingerprint ?? originalFingerprint)
            }
            EntryPropertiesSection(vault: vault, draft: $properties, newTag: $newTag)
                .id(revision)
            if let error = localError ?? vault.error { EditorMessage(error) }
        }
        .fileImporter(isPresented: $selectingFile, allowedContentTypes: [.data], allowsMultipleSelection: false, onCompletion: readFile)
        .confirmationDialog("Replace this SSH key?", isPresented: $confirmReplacement, titleVisibility: .visible) {
            Button("Replace key", role: .destructive) { Task { await save() } }
        } message: { Text("After sync, this entry and the SSH agent will use the new key. Update the servers that trust the old public key separately.") }
        .task(id: "\(mode.rawValue)-\(replacing)-\(algorithm)") {
            clearKey(); localError = nil
            if replacing && mode == .generate { await generate() }
        }
        .onChange(of: vault.isUnlocked) { _, unlocked in if !unlocked { close() } }
        .onDisappear(perform: clear)
        .interactiveDismissDisabled(vault.busy)
        .overlay { if phase != .active { Rectangle().fill(.background).ignoresSafeArea() } }
        .onChange(of: phase) { _, phase in if phase == .background { close() } }
        .onAppear { vault.beginPendingEdit(pending, token: editToken) }
        .protectDraft(access, close: close)
        .privacySensitive()
    }
}
