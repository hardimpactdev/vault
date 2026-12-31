import AppKit
import VaultCore

extension ChromeFillController {
    func startAppRequest(_ decoded: AuthenticatedConnection.Request) async {
        guard !finished else { return }
        switch decoded {
        case .pair(let window, let id): startPairing(window, id: id)
        case .pick(let pick): startPicker(pick)
        case .unauthorized(let id):
            releaseOperation = .unauthorized
            finish(response: .init(id: id, status: "unauthorized"), outcome: .denied)
        case .login(let login): await startLogin(login)
        case .database(let database): await startDatabase(database)
        case .passkey(let passkey): await startPasskey(passkey)
        case .browser: finish(outcome: .denied)
        }
    }

    func beginAppRequest(_ id: String, capability: ConnectedAppCapability) -> Bool {
        requestID = id
        self.capability = capability
        guard connection.app != nil, authorized else {
            finish(response: ChromeFillResponse(id: id, status: "error",
                message: "Check Connected apps in Vault Settings.",
                error: capability == .trustedBrowserPasskeys ? "NotAllowedError" : nil), outcome: .denied)
            return false
        }
        registry.register(self)
        // Each app call has one frame. A disconnect or a second message
        // revokes a pending confirmation, including a passkey prompt.
        guard case .socket(let input, _) = transport else { return true }
        Task {
            do {
                try await Task.detached {
                    _ = try input.read(upToCount: 1)
                }.value
            } catch { }
            finish()
        }
        return true
    }

    func startDatabase(_ value: VaultDatabaseRequest) async {
        let releasing = value.mode == "database-credential"
        if releasing { releaseOperation = .database }
        guard beginAppRequest(value.id, capability: releasing ? .databaseRelease : .databaseList) else { return }
        databaseRequest = value
        switch value.mode {
        case "ping": finish(response: ChromeFillResponse(id: value.id, status: "ready"))
        case "status": finish(response: ChromeFillResponse(id: value.id, status: vault?.checkExternalStatus() == true ? "unlocked" : "locked"))
        default:
            observeLockAndTimeout()
            await unlockIfAllowed(value.allowUnlock == true)
        }
    }

    func startPasskey(_ value: VaultPasskeyRequest) async {
        let parsed = value.web()
        if case .success(let web) = parsed { browserRequest = web }
        guard beginAppRequest(value.id, capability: .trustedBrowserPasskeys), let app = connection.app else { return }
        if case .failure(let rejection) = parsed {
            finish(response: ChromeFillResponse(id: value.id, status: "error", message: "This passkey request is not supported.",
                                                error: rejection.rawValue))
            return
        }
        passkeyRequest = value; request = value.ceremony
        passkeyPanel.standalone = true
        passkeyPanel.anchor = value.anchor
        passkeyPanel.browserBundleIdentifier = source.bundleIdentifier ?? app.signingIdentifier
        observeLockAndTimeout()
        await unlockIfAllowed(!value.isConditional)
    }

    func startLogin(_ value: VaultLoginRequest) async {
        let required: ConnectedAppCapability
        if let field = value.field {
            releaseOperation = field == "otp" ? .otp : .login
            required = field == "otp" ? .otpRelease : .loginRelease
        } else { required = .loginList }
        guard beginAppRequest(value.id, capability: required) else { return }
        loginRequest = value
        if value.mode == "status" {
            finish(response: ChromeFillResponse(id: value.id, status: vault?.checkExternalStatus() == true ? "unlocked" : "locked")); return
        }
        observeLockAndTimeout()
        await unlockIfAllowed(value.allowUnlock == true)
    }

    func respondLogin(_ request: VaultLoginRequest, vault: VaultSession) async {
        let items = request.matches(in: vault.items)
        if request.mode == "list-login" {
            let entries = Array(items.prefix(40))
            let revision = vault.authorizationGeneration, tokens = vault.itemRevisions
            // Same icons as Chrome, for the exact-site matches only. A miss waits at most a moment.
            let icons = await ConnLoginIcons.load(for: entries, server: vault.cache?.server, fetch: loginIconData)
            guard !finished, revision == vault.authorizationGeneration, authorized,
                  entries.allSatisfy({ vault.stillReviewed($0.id, in: tokens) }),
                  vault.canReleaseCredentials() else { finish(); return }
            let suggestions = entries.map { item in
                ChromeFillResponse.Suggestion(id: item.id,
                    name: String(decoding: item.name.utf8.prefix(120), as: UTF8.self),
                    username: String(decoding: (item.username ?? "").utf8.prefix(128), as: UTF8.self),
                    related: false, recent: false, icon: icons[item.id])
            }
            finish(response: ChromeFillResponse(id: request.id, status: "suggestions", suggestions: suggestions))
            return
        }
        guard items.contains(where: { $0.id.lowercased() == request.itemID?.lowercased() }) else {
            finish(response: ChromeFillResponse(id: request.id, status: "item-not-found"), outcome: .denied)
            return
        }
        offerRelease(vault)
    }

    func respondDatabase(_ request: VaultDatabaseRequest, vault: VaultSession) {
        let items = VaultDatabaseRequest.eligible(vault.items)
        let organizations = Dictionary(vault.organizations.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first })
        let organization = { (item: VaultItem) in item.organizationID.map { organizations[$0] ?? "Shared" } }
        let agent = items.contains(where: { $0.database?.sshHost != nil }) ? try? MacSSHAgent.socketPath() : nil
        if request.mode == "list-database" {
            var entries = items.prefix(200).compactMap { item in
                item.database.map { ChromeFillResponse.Database(item, connection: $0, includePassword: false, organization: organization(item)) }
            }
            // Keep the reply inside one frame; a larger vault lists its first entries.
            while !entries.isEmpty,
                  (try? JSONEncoder().encode(ChromeFillResponse(id: request.id, status: "databases", databases: entries)))
                    .map({ $0.count > ChromeFraming.limit - 1024 }) ?? true {
                entries.removeLast()
            }
            finish(response: ChromeFillResponse(id: request.id, status: "databases", databases: entries, sshAgent: agent))
        } else { offerRelease(vault) }
    }

}
