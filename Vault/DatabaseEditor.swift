import SwiftUI
import DesignKit
import VaultCore

/// Creates or edits a personal Database entry: a secure note whose custom fields follow
/// `DatabaseConnection`, optionally reached through SSH with a key from Vault's SSH agent.
struct DatabaseEditor: View {
    let vault: VaultSession
    private let itemID: String?
    @State private var revision: String?
    @State private var input: Input
    @State private var reveal = false
    @State private var connectionURL = ""
    @State private var urlProblem: String?
    #if VAULT_STUDIO
    @StudioDismiss private var dismiss
    #else
    @Environment(\.dismiss) private var dismiss
    #endif
    @Environment(\.scenePhase) private var scenePhase

    init(vault: VaultSession, item: VaultItem? = nil) {
        self.vault = vault
        itemID = item?.id
        _revision = State(initialValue: item.flatMap { vault.editRevision(itemID: $0.id) })
        _input = State(initialValue: Input(item: item))
    }

    struct Input {
        private let originalName: String?
        private let originalDatabase: String?
        private let originalUsername: String?
        var name, notes, driver, host, port, database, username, password: String
        var sshHost, sshPort, sshUser: String
        var tlsPolicy: DatabaseTLSPolicy

        init(item: VaultItem?) {
            let current = item?.database
            originalName = item?.name
            originalDatabase = current?.database
            originalUsername = current?.username
            name = originalName ?? ""
            notes = item?.notes ?? ""
            driver = current?.driver ?? "mysql"
            host = current?.host ?? "127.0.0.1"
            port = current.map { String($0.port) } ?? ""
            database = originalDatabase ?? ""
            username = originalUsername ?? ""
            password = current?.password ?? ""
            tlsPolicy = DatabaseTLSPolicy(originalHost: current?.host, originalMode: current?.tls)
            sshHost = current?.sshHost ?? ""
            sshPort = current?.sshPort.map(String.init) ?? ""
            sshUser = current?.sshUser ?? ""
        }

        var defaultPort: String { driver == "postgresql" ? "5432" : "3306" }
        var cleanHost: String { host.trimmingCharacters(in: .whitespacesAndNewlines) }
        var tls: String { tlsPolicy.mode(host: cleanHost) }

        var draft: RecordDraft? {
            // Whitespace is valid in stored names and usernames. Normalize only
            // values the user changed. Passwords are always literal.
            func clean(_ value: String, original: String? = nil) -> String {
                ExactUTF8.equal(value, original) ? value : value.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            guard !clean(name).isEmpty,
                  let number = UInt16(clean(port).isEmpty ? defaultPort : clean(port)) else { return nil }
            var value = DatabaseConnection(driver: driver, host: cleanHost, port: number,
                database: clean(database, original: originalDatabase), username: clean(username, original: originalUsername),
                password: password, tls: tls)
            if !clean(sshHost).isEmpty {
                value.sshHost = clean(sshHost)
                if !clean(sshPort).isEmpty {
                    guard let number = UInt16(clean(sshPort)) else { return nil }
                    value.sshPort = number
                }
                value.sshUser = clean(sshUser).isEmpty ? nil : clean(sshUser)
            }
            guard let connection = DatabaseConnection.parse(type: .secureNote, fields: value.fields) else { return nil }
            var draft = RecordDraft(kind: .secureNote)
            draft.name = clean(name, original: originalName)
            draft.notes = notes
            draft.database = connection
            return draft
        }
    }

    private func access() -> VaultSession.EditorAccess {
        vault.editorAccess(itemID: itemID, requires: \.canEditDatabase)
    }
    private var canEdit: Bool { access() == .allowed }

    private func close() { input.password = ""; connectionURL = ""; reveal = false; dismiss() }

    /// Fills the form from a connection URL. A name already typed is kept.
    private func fill() {
        guard let fields = DatabaseURLFields.parse(connectionURL) else {
            urlProblem = "Use a mysql://, mariadb:// or postgresql:// URL with a host."
            return
        }
        urlProblem = nil
        if input.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { input.name = fields.name }
        input.driver = fields.driver; input.host = fields.host; input.port = fields.port
        input.database = fields.database; input.username = fields.username; input.password = fields.password
        input.tlsPolicy = DatabaseTLSPolicy(originalHost: input.host, originalMode: fields.explicitTLS ? fields.tls : nil)
        connectionURL = ""
    }

    private func save() {
        guard let draft = input.draft else { return }
        Task { if await vault.saveRecord(draft, itemID: itemID, revision: revision) != nil { close() } }
    }

    /// New entries only: fill the form from a connection URL.
    @ViewBuilder private var connectionURLSection: some View {
        let footer = "Paste a link such as Laravel Cloud's to fill the fields below. Check them before saving."
        EditorSection(footer: footer) {
            KitInputRow("URL", text: $connectionURL, prompt: "mysql://user:password@host/database", secure: true) {
                Button("Fill", action: fill).buttonStyle(.kit).disabled(connectionURL.isEmpty)
            }
            .onSubmit(fill)
            if let urlProblem { KitNotice(urlProblem, tone: .error) }
        }
    }

    private var canSave: Bool {
        !vault.busy && !vault.hasEditConflict(itemID: itemID, revision: revision) && input.draft != nil
    }

    var body: some View {
        EditorSheet(title: itemID == nil ? "New database" : "Edit database", canConfirm: canSave, canCancel: !vault.busy,
                    disabled: vault.busy, status: vault.busy ? "Saving…" : nil, size: CGSize(width: 560, height: 700),
                    borderedHeader: true, holdsReturn: !connectionURL.isEmpty, cancel: close, confirm: save) {
            VaultEditConflict(vault: vault, itemID: itemID, revision: revision) { item in
                guard item.database != nil else { return }
                input = Input(item: item)
                revision = vault.editRevision(itemID: item.id); reveal = false; connectionURL = ""
                urlProblem = nil
            }
            if itemID == nil { connectionURLSection }
            EditorSection { EditorField("Name", text: $input.name) }
            EditorSection("Database") {
                EditorPicker("Driver", selection: $input.driver, options: DatabaseConnection.driverOptions)
                EditorField("Host", text: $input.host, prompt: "127.0.0.1").autocorrectionDisabled()
                EditorField("Port", text: $input.port, prompt: input.defaultPort).autocorrectionDisabled()
                EditorField("Database", text: $input.database).autocorrectionDisabled()
                EditorField("Username", text: $input.username).autocorrectionDisabled()
                EditorField("Password", text: $input.password, secure: true, revealed: $reveal).credentialInput()
                EditorPicker("TLS", selection: Binding(get: { input.tls }, set: { input.tlsPolicy.selection = $0 }),
                             options: DatabaseConnection.tlsOptions)
                if input.tlsPolicy.warns(host: input.cleanHost, sshHost: input.sshHost) {
                    KitNotice("TLS is off. This public connection can expose your password and data. Enable TLS or use SSH.", tone: .warning)
                }
            }
            EditorSection("SSH", footer: "With an SSH host, Host and Port are the database as the server reaches it. The key comes from Vault's SSH agent.") {
                EditorField("SSH host", text: $input.sshHost, prompt: "Alias or address, empty for a direct connection").autocorrectionDisabled()
                if !input.sshHost.isEmpty {
                    EditorField("SSH user", text: $input.sshUser, prompt: "From ~/.ssh/config").autocorrectionDisabled()
                    EditorField("SSH port", text: $input.sshPort, prompt: "22").autocorrectionDisabled()
                }
            }
            EditorSection("Notes") { EditorField("Notes", text: $input.notes, lines: 3...10, labelHidden: true) }
            if let error = vault.error { EditorMessage(error) }
        }
        .interactiveDismissDisabled(vault.busy)
        .privacySensitive()
        .overlay { if scenePhase != .active { Rectangle().fill(.background).ignoresSafeArea() } }
        .protectDraft(access, close: close)
        .onChange(of: scenePhase) { _, phase in if phase == .background { close() } }
    }
}
