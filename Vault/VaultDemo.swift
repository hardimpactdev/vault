#if DEBUG
import Foundation
import BitwardenSdk

/// Debug builds only. Made-up entries for `VAULT_UI_DEMO=1`, on the Mac and on iPhone and iPad:
/// the window opens on them instead of the real vault and skips the keychain. `VAULT_UI_SCREEN`
/// picks the iOS screen to open (see `ContentView`). Nothing here reads or writes vault data.
@MainActor
enum VaultDemo {
    static var enabled: Bool { ProcessInfo.processInfo.environment["VAULT_UI_DEMO"] == "1" }
    static var screen: String? { ProcessInfo.processInfo.environment["VAULT_UI_SCREEN"] }
    static var revealSSHKeys = ProcessInfo.processInfo.environment["VAULT_UI_SSH_REVEAL"] == "1"
    /// `VAULT_UI_DEMO_LOCK=1`: the demo locks when the app leaves the screen, as the real app does.
    /// For checks of what a lock keeps.
    static var locks: Bool { enabled && ProcessInfo.processInfo.environment["VAULT_UI_DEMO_LOCK"] == "1" }
    /// The demo's unlock: a lock drops the made-up entries, so bring them back.
    static func unlock(_ vault: VaultSession) {
        let fixture = session(unlocked: true)
        vault.items = fixture.items; vault.folders = fixture.folders
        vault.isUnlocked = true
    }
    /// `VAULT_UI_SCOPE` = personal, favorites or folder:<id>: opens with that vault filter, for captures.
    static var scope: VaultScope? {
        guard enabled, let value = ProcessInfo.processInfo.environment["VAULT_UI_SCOPE"] else { return nil }
        switch value {
        case "personal": return .personal
        case "favorites": return .favorites
        default: return value.hasPrefix("folder:") ? .folder(String(value.dropFirst(7))) : nil
        }
    }
    /// `VAULT_UI_SECTION` = a section's title, such as "Identities": opens that section, for captures.
    static var section: VaultSection? {
        guard enabled, let value = ProcessInfo.processInfo.environment["VAULT_UI_SECTION"] else { return nil }
        return VaultSection(rawValue: value)
    }
    // Public, disposable SDK-generated keys for layout only. No account is loaded.
    static func sshKey(algorithm: KeyAlgorithm = .ed25519) throws -> SshKeyView {
        let client = Client(tokenProvider: NoNetworkTokens(), settings: nil, managedSettings: ManagedSettingsBindingClient())
        return try client.ssh().generateSshKey(keyAlgorithm: algorithm)
    }
    static let savedSSHKey = try! sshKey()

    // The simulator harness polls only this public fixture marker, never account storage.
    static func signalCaptureReady() async {
        guard enabled, let nonce = ProcessInfo.processInfo.environment["VAULT_UI_CAPTURE_NONCE"],
              UUID(uuidString: nonce) != nil else { return }
        do {
            try await Task.sleep(for: .seconds(2))
            try Data(nonce.utf8).write(to: FileManager.default.temporaryDirectory.appendingPathComponent("vault-demo-ready"), options: .atomic)
        } catch { print("Demo capture readiness failed: \(error)") }
    }

    static func session(unlocked: Bool = false, offlineOnly: Bool = false) -> VaultSession {
        // A made-up account on a reserved domain that never resolves, so website icons are not fetched.
        let account = EncryptedVault(version: 1, server: "https://vault.example", email: "alex@northwind.example",
                                     kdf: KDFSettings(kdf: 0, kdfIterations: 600_000, kdfMemory: nil, kdfParallelism: nil),
                                     encryptedKey: "", encryptedPrivateKey: "", sync: Data(), syncedAt: .now.addingTimeInterval(-180))
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("vault-demo-\(UUID().uuidString)")
        // The Mac simulated sensor runs the real unlock, which takes the write lock here.
        if ProcessInfo.processInfo.environment["VAULT_DEMO_SENSOR"] != nil {
            try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        }
        let vault = VaultSession(updatesAutoFillIndex: false, preferences: nil, revokeSafariSession: {}, recovery: VaultWriteRecovery(directory: directory),
                                 apiFactory: { server in
                                     if offlineOnly { throw VaultError.message("This is a public layout fixture. Network access is disabled.") }
                                     return try VaultAPI(server: server)
                                 },
                                 loadCache: { account }, persistCache: { _ in }, refreshToken: { nil })
        // Capture either switch state without touching real biometric settings.
        vault.biometricEnabled = ProcessInfo.processInfo.environment["VAULT_UI_BIOMETRICS"] != "0"
        vault.isUnlocked = unlocked
        vault.items = items.map { original in
            var item = original
            let tags = item.id == "login-GitHub" ? ["Orbit", "Laravel Cloud"] : item.id == "db-Production" ? ["Orbit", "Production"] : item.id == "login-Figma" ? ["Design"] : []
            if !tags.isEmpty { item.fields.append(FieldView(name: VaultTags.fieldName, value: try! VaultTags.encoded(tags), type: .hidden, linkedId: nil)) }
            return item
        }
        vault.folders = [VaultFolder(id: "folder-work", name: "Work", encryptedName: ""),
                         VaultFolder(id: "folder-servers", name: "Servers", encryptedName: ""),
                         VaultFolder(id: "folder-home", name: "Home", encryptedName: "")]
        // A first launch: no saved vault, so iOS opens on the sign-in form.
        if screen == "signin" { vault.cache = nil }
        if screen == "chrome-create" || screen == "provider-create" || screen == "sheet:passkey" { configurePasskeyDestinations(vault) }
        return vault
    }

    static let passkeyRequest = PasskeyRegistrationRequest(rpID: "github.com", userName: "demo-handle",
        userHandle: Data([1, 2, 3]), clientDataHash: Data(repeating: 7, count: 32), algorithms: [-7], excludedIDs: [])

    static func passkey(_ item: VaultItem) -> VaultPasskey { passkey(item, rpID: "github.com") }

    static func passkey(_ item: VaultItem, rpID: String) -> VaultPasskey {
        let now = Date()
        let cipher = CipherView(id: item.id, organizationId: nil, folderId: nil, collectionIds: [],
            key: nil, name: item.name, notes: nil, type: .login,
            login: LoginView(username: item.username, password: nil, passwordRevisionDate: nil, uris: nil,
                totp: nil, autofillOnPageLoad: nil, fido2Credentials: nil),
            identity: nil, card: nil, secureNote: nil, sshKey: nil, bankAccount: nil, driversLicense: nil,
            passport: nil, favorite: false, reprompt: .none, organizationUseTotp: false, edit: true,
            permissions: nil, viewPassword: true, localData: nil, attachments: nil,
            attachmentDecryptionFailures: nil, fields: nil, passwordHistory: nil, creationDate: now,
            deletedDate: nil, revisionDate: now, archivedDate: nil, partial: false)
        let info = Fido2CredentialAutofillView(credentialId: Data(item.id.utf8), cipherId: item.id, rpId: rpID,
                                               userNameForUi: item.username, userHandle: Data([1, 2, 3]), hasCounter: false)
        return VaultPasskey(info: info, cipher: cipher)
    }

    private static func configurePasskeyDestinations(_ vault: VaultSession) {
        // Layout metadata only, never decrypted or sent to a server. No SDK session is installed.
        vault.items = [
            VaultItem(id: "00000000-0000-0000-0000-000000000091", name: "GitHub", username: "demo@example.com",
                password: nil, notes: nil, uris: [LoginUriView(uri: "https://www.github.com/login", match: .domain, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true),
            VaultItem(id: "00000000-0000-0000-0000-000000000092", name: "GitHub work", username: "work@example.com",
                password: nil, notes: nil, uris: [LoginUriView(uri: "https://github.com/login", match: .domain, uriChecksum: nil)], requiresMasterPassword: false, isLogin: true)
        ]
        let records: [[String: Any]] = vault.items.map {
            ["id": $0.id, "name": "public-layout-only", "key": "public-layout-only", "type": 1,
             "revisionDate": "2026-10-14T00:00:00Z", "login": ["fido2Credentials": []]]
        }
        let account = vault.cache!
        vault.cache = EncryptedVault(version: account.version, server: account.server, email: account.email, kdf: account.kdf,
            encryptedKey: account.encryptedKey, encryptedPrivateKey: account.encryptedPrivateKey,
            sync: try! JSONSerialization.data(withJSONObject: ["ciphers": records]), syncedAt: .now)
    }

    // MARK: Entries

    private static func login(_ name: String, user: String, site: String, favorite: Bool = false, notes: String? = nil,
                              history: Int = 0, folder: String? = nil) -> VaultItem {
        var item = VaultItem(id: "login-\(name)", name: name, username: user, password: "c0rrect-H0rse-\(name.count)x!",
                             notes: notes, uris: [LoginUriView(uri: "https://\(site)/login", match: .host, uriChecksum: nil)],
                             requiresMasterPassword: false, isLogin: true)
        item.favorite = favorite
        item.folderID = folder
        item.passwordHistory = (0..<history).map { index in
            PasswordHistoryView(password: "old-Passw0rd-\(index)", lastUsedDate: Date.now.addingTimeInterval(Double(-86_400 * (30 + index * 40))))
        }
        return item
    }

    private static func ssh(_ name: String, fingerprint: String, favorite: Bool = false) -> VaultItem {
        var item = VaultItem(id: "ssh-\(name)", name: name, username: nil, password: nil, notes: nil, uris: [], requiresMasterPassword: false)
        item.type = .sshKey
        item.sshPublicKey = savedSSHKey.publicKey
        item.sshFingerprint = savedSSHKey.fingerprint
        item.favorite = favorite
        return item
    }

    private static func database(_ name: String, driver: String, host: String, port: UInt16, database: String, tls: String,
                                 favorite: Bool = false) -> VaultItem {
        var item = VaultItem(id: "db-\(name)", name: name, username: nil, password: nil, notes: nil, uris: [], requiresMasterPassword: false)
        item.type = .secureNote
        item.database = DatabaseConnection(driver: driver, host: host, port: port, database: database, username: database,
                                           password: "x7#Lq9vT!mR2wK", tls: tls)
        item.favorite = favorite
        return item
    }

    private static func note(_ name: String, text: String) -> VaultItem {
        var item = VaultItem(id: "note-\(name)", name: name, username: nil, password: nil, notes: text, uris: [], requiresMasterPassword: false)
        item.type = .secureNote
        return item
    }

    private static func card(_ name: String, number: String) -> VaultItem {
        var item = VaultItem(id: "card-\(name)", name: name, username: nil, password: nil, notes: nil, uris: [], requiresMasterPassword: false)
        item.type = .card
        item.card = CardView(cardholderName: "Alex Morgan", expMonth: "09", expYear: "2028", code: "4821", brand: "Amex", number: number)
        return item
    }

    private static let github: VaultItem = {
        var item = login("GitHub", user: "alex-morgan", site: "github.com", favorite: true, notes: "Recovery codes in the safe",
                         history: 2, folder: "folder-work")
        item.fields = [FieldView(name: "Recovery email", value: "alex.recovery@mail.example", type: .text, linkedId: nil),
                       FieldView(name: "Backup PIN", value: "4471", type: .hidden, linkedId: nil),
                       FieldView(name: "Hardware key", value: "true", type: .boolean, linkedId: nil)]
        item.passkeyCount = 1
        item.passkeyCreated = Date(timeIntervalSince1970: 1_791_979_200) // 14 Oct 2026, noon UTC
        return item
    }()

    private static let items: [VaultItem] = [
        github,
        login("Cloudflare", user: "alex@northwind.example", site: "dash.cloudflare.com"),
        login("Hosting", user: "alex@northwind.example", site: "hosting.example"),
        login("Linear", user: "alex@northwind.example", site: "linear.app"),
        login("Stripe", user: "finance@northwind.example", site: "dashboard.stripe.com"),
        login("Figma", user: "alex@northwind.example", site: "figma.com", favorite: true),
        login("Apple Account", user: "alex.morgan@mail.example", site: "account.apple.com"),
        ssh("Workstation", fingerprint: "9c1EwT"),
        ssh("Deploy key", fingerprint: "4fQxR8", favorite: true),
        ssh("Laptop", fingerprint: "Tz7mKe"),
        database("Production", driver: "postgresql", host: "db.northwind.example", port: 5432, database: "shop", tls: "verify-full", favorite: true),
        database("Storefront web", driver: "mysql", host: "mysql-1.northwind.example", port: 3306, database: "storefront", tls: "required"),
        note("Domain renewals", text: "northwind.example renews 14 March through Cloudflare.\nstorefront.example renews 2 June.\nKeep auto-renew on for both."),
        card("Amex Business", number: "378282246310005")
    ]
}
#else
@MainActor
enum VaultDemo {
    static let enabled = false
    static let locks = false
    static func unlock(_ vault: VaultSession) {}
}
#endif
