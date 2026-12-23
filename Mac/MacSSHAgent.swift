import AppKit
import Observation
import LocalAuthentication

/// Owns a serial C handle; the upstream Rust agent owns its worker threads.
@MainActor final class NativeSSHAgent {
    struct Request: Decodable {
        let id: UInt64
        let kind: String
        let cipher_id: String?
        let process: String?
        var pid: UInt32? = nil
        var audit_token: [UInt8]? = nil
        let forwarding: Bool
        var remaining_ms: UInt64? = nil
    }
    private var handle: UnsafeMutableRawPointer?
    init(path: String) throws {
        handle = path.withCString { vault_ssh_start($0) }
        guard handle != nil else { throw VaultError.message("Could not start the SSH agent. Another Vault instance may be using its socket.") }
    }
    func stop() { if let handle { vault_ssh_stop(handle); self.handle = nil } }
    func lock() { if let handle { vault_ssh_lock(handle) } }
    func replace(_ keys: [VaultSSHKeyMaterial]) throws -> Int {
        guard let handle else { throw VaultError.message("The SSH agent is stopped.") }
        struct Key: Encodable { let id: String; let name: String; let private_key: String }
        var data = try JSONEncoder().encode(keys.map { Key(id: $0.id, name: $0.name, private_key: $0.privateKey) })
        defer { data.resetBytes(in: 0..<data.count) }
        let rejected = data.withUnsafeBytes { vault_ssh_replace(handle, $0.bindMemory(to: UInt8.self).baseAddress, data.count) }
        guard rejected >= 0 else { throw VaultError.message("Could not load SSH keys.") }
        return Int(rejected)
    }
    func poll() -> Request? {
        guard let handle, let value = vault_ssh_poll(handle) else { return nil }
        defer { vault_ssh_free_string(value) }
        return try? JSONDecoder().decode(Request.self, from: Data(String(cString: value).utf8))
    }
    @discardableResult
    func respond(_ id: UInt64, allow: Bool) -> Bool {
        guard let handle else { return false }
        return vault_ssh_respond(handle, id, allow ? 1 : 0) == 1
    }
    func pending(_ id: UInt64) -> Bool {
        guard let handle else { return false }
        return vault_ssh_pending(handle, id) == 1
    }
}

@MainActor @Observable final class MacSSHAgent {
    static let shared = MacSSHAgent()
    private(set) var enabled = UserDefaults.standard.bool(forKey: "vault.mac.sshAgent")
    private(set) var status = "SSH agent is off."
    private var native: NativeSSHAgent?
    private var pollTask: Task<Void, Never>?
    private var requestTask: Task<Void, Never>?
    private var requestToken: UUID?
    private var epoch = UUID()
    private var started = false
    private var loadTask: Task<Void, Never>?
    private var vault: VaultSession { session ?? MacVaultCoordinator.shared.vault }
    /// Replaces the shared session in tests.
    @ObservationIgnored var session: VaultSession?
    /// The lock screen on this agent's vault. The app's own when the agent uses the app session.
    @ObservationIgnored var desktopUnlock: DesktopUnlock?
    private var desktop: DesktopUnlock? { desktopUnlock ?? (session == nil ? MacVaultCoordinator.shared.desktopUnlock : nil) }
    @ObservationIgnored var panel = AccessRequestPanel.shared
    @ObservationIgnored var history = AccessHistory.shared
    @ObservationIgnored var requester: @MainActor (NativeSSHAgent.Request) async -> AccessRequester = { request in
        // Security.framework may perform disk I/O or wait for trust services.
        await Task.detached(priority: .userInitiated) {
            AccessRequester.sshPeer(pid: request.pid, token: request.audit_token)
        }.value
    }
    @ObservationIgnored private var activeApproval: SSHApproval?
    @ObservationIgnored var canAuthenticate: (LAContext) -> Bool = { context in
        context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }
    @ObservationIgnored var confirm: @MainActor (LAContext, String) async -> Bool = { context, reason in
        (try? await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)) ?? false
    }
    @ObservationIgnored var deadline: Duration = .seconds(55)

    @ObservationIgnored var socketPathProvider: @MainActor () throws -> String = MacSSHAgent.socketPath
    var isRunning: Bool { native != nil }

    static func socketPath() throws -> String {
        try VaultStorage.cacheURL().deletingLastPathComponent().appendingPathComponent("ssh-agent.sock").path
    }
    var configuration: String { "Host *\n  IdentityAgent \"\((try? socketPathProvider()) ?? "")\"\n" }

    func start() {
        if !started {
            started = true
            vault.sshStateChanged = { [weak self] in self?.refresh() }
            vault.sshKeysLoaded = { [weak self] keys in self?.loadTask?.cancel(); self?.loadTask = nil; self?.load(keys) }
        }
        if enabled { launch() }
    }
    #if DEBUG
    /// Public bridge fixtures only: run this agent without touching saved settings.
    func startDemo() { enabled = true; start() }
    #endif
    func setEnabled(_ value: Bool) {
        #if VAULT_STUDIO
        enabled = value; status = value ? "Demo SSH agent is on." : "SSH agent is off."; return
        #endif
        enabled = value
        UserDefaults.standard.set(value, forKey: "vault.mac.sshAgent")
        if value { launch() } else { stop(); status = "SSH agent is off." }
    }
    private func launch() {
        guard native == nil else { return }
        do {
            native = try NativeSSHAgent(path: socketPathProvider())
            refresh()
            pollTask = Task { [weak self] in
                while !Task.isCancelled {
                    guard let self else { return }
                    if self.requestTask == nil, let request = self.native?.poll() {
                        let activity = MacActivityAssertion(reason: "Handle Vault SSH agent request")
                        let token = UUID()
                        self.requestToken = token
                        self.requestTask = Task { [weak self] in
                            defer { activity.end() }
                            guard let self else { return }
                            let allowed = await self.handle(request)
                            // handle consumes approvals at the final authorization check.
                            if !allowed { self.native?.respond(request.id, allow: false) }
                            if self.requestToken == token { self.requestTask = nil; self.requestToken = nil }
                        }
                    }
                    try? await Task.sleep(for: .milliseconds(100))
                }
            }
        } catch { status = "SSH agent could not start. Quit other Vault instances, then try again." }
    }
    func stop() {
        epoch = UUID()
        if let activeApproval {
            activeApproval.cancel()
            if panel.approval === activeApproval { panel.close() }
        }
        loadTask?.cancel(); loadTask = nil
        requestTask?.cancel(); requestTask = nil; requestToken = nil
        pollTask?.cancel(); pollTask = nil
        native?.stop(); native = nil
    }
    private func refresh() {
        if !vault.isUnlocked {
            epoch = UUID()
            loadTask?.cancel(); loadTask = nil
            if let activeApproval {
                activeApproval.cancel()
                if panel.approval === activeApproval { panel.close() }
            }
            native?.lock()
            status = "Locked. SSH will ask you to unlock Vault."
            return
        }
        guard let native else { return }
        loadTask?.cancel()
        let operation = epoch
        loadTask = Task {
            do {
                let keys = try await vault.loadSSHKeyMaterial()
                guard !Task.isCancelled, epoch == operation, vault.isUnlocked else { return }
                load(keys)
            } catch {
                guard !Task.isCancelled, epoch == operation, vault.isUnlocked else { return }
                native.lock(); status = "SSH keys could not be loaded. Lock and unlock Vault to retry."
            }
        }
    }
    private func load(_ keys: [VaultSSHKeyMaterial]) {
        guard let native, vault.isUnlocked else { return }
        do {
            let rejected = try native.replace(keys)
            let available = keys.count - rejected
            status = rejected == 0 ? "Ready · \(available) SSH \(available == 1 ? "key" : "keys")" : "Ready · \(available) keys · \(rejected) unsupported keys"
        } catch { native.lock(); status = "SSH keys could not be loaded. Lock and unlock Vault to retry." }
    }
    func handle(_ request: NativeSSHAgent.Request) async -> Bool {
        if session == nil { MacVaultCoordinator.shared.checkTimeout() }
        guard !Task.isCancelled, activeApproval == nil, panel.request == nil,
              request.kind == "unlock" || Self.permitsSigning(request, vault: vault) else { return false }
        if request.kind == "unlock", vault.isUnlocked {
            guard vault.canReleaseCredentials() else { return false }
            return native?.respond(request.id, allow: true) ?? true
        }
        let previousEpoch = epoch
        let revision = vault.authorizationGeneration
        let keyRevision = request.cipher_id.flatMap { vault.itemRevisions[$0] }
        func stillReviewed() -> Bool {
            guard let keyRevision, let id = request.cipher_id else { return false }
            return revision == vault.authorizationGeneration && keyRevision == vault.itemRevisions[id]
        }
        var requester = await requester(request)
        guard previousEpoch == epoch, !Task.isCancelled, activeApproval == nil, panel.request == nil,
              native?.pending(request.id) != false,
              request.kind == "unlock" || (stillReviewed() && Self.permitsSigning(request, vault: vault)) else { return false }
        requester.forwarding = request.forwarding
        let recordAccess = history.recorder(for: .ssh(requester.signer, sourceAppName: requester.sourceAppName))
        // The lock screen listening for Touch ID holds the vault busy. That is no
        // work to wait for: this panel takes the sensor over, as a browser panel does.
        guard !vault.busy || desktop?.listeningForTouchID == true else {
            status = "Vault is busy. Retry SSH after the current operation finishes."
            return false
        }
        guard request.remaining_ms.map({ $0 > 1_000 }) ?? true else { return false }
        // Take the sensor from a listening lock screen before this request takes its
        // epoch and observes the vault: retiring that attempt locks the half-open
        // session, which ends every request that observes the lock.
        if vault.busy, let desktop, desktop.listeningForTouchID { desktop.cancel() }
        let operation = epoch
        let unlocking = request.kind == "unlock"
        let ownership = VaultUnlockRequest()
        ownership.validate = { [weak self] in
            guard let self else { return false }
            return epoch == operation && (native?.pending(request.id) ?? true) &&
                (unlocking || (vault.isUnlocked && stillReviewed()))
        }
        let approval = SSHApproval(request: ownership,
            biometric: vault.biometricEnabled && canAuthenticate(ownership.context),
            lifetime: min(deadline, .milliseconds(Int64(min(request.remaining_ms ?? 60_000, 60_000))) - .seconds(1)),
            authorize: { [weak self] password, owner in
                guard let self, owner.isValid else { return false }
                if unlocking {
                    // A lock screen that handed the sensor over ends its attempt a
                    // moment later. A busy vault is no reason for the password.
                    while vault.busy, owner.isValid, !Task.isCancelled { try? await Task.sleep(for: .milliseconds(20)) }
                    return await vault.unlock(password: password, reason: "unlock Vault for \(requester.name)", request: owner)
                }
                if let password { return await vault.verifyMasterPassword(password, request: owner) }
                owner.setEvaluating(true)
                defer { owner.setEvaluating(false) }
                return await confirm(owner.context, request.forwarding ? "approve this forwarded SSH signature" : "approve one SSH signature for \(requester.name)")
            }, revoke: { [weak self] owner in self?.vault.cancelUnlock(owner) })
        activeApproval = approval
        if !unlocking { observeKey(approval, id: request.cipher_id, revision: keyRevision, generation: revision) }
        #if DEBUG
        approval.debugSurface = "ssh"
        #endif
        vault.observeLock(for: ownership)
        defer { vault.stopObservingLock(for: ownership); activeApproval = nil; if panel.approval === approval { panel.close() } }
        let key = unlocking ? nil : vault.sshKeys.first { $0.id == request.cipher_id }?.name
        guard panel.show(.init(requester: requester, title: Self.title(requester: requester, key: key)), approval: approval) else {
            approval.cancel(); return false
        }
        // The shown panel blocks the lock screen: it stops listening now.
        desktop?.sessionChanged()
        let answered = await approval.run()
        var allowed = answered && ownership.isValid && !Task.isCancelled && epoch == operation
            && (unlocking ? vault.canReleaseCredentials() :
                stillReviewed() && Self.permitsSigning(request, vault: vault))
        // Each answer belongs only to this pending native request.
        if allowed, let native { allowed = native.respond(request.id, allow: true) }
        if allowed {
            if unlocking, session == nil { MacVaultCoordinator.shared.activity() }
        } else { vault.cancelUnlock(ownership) }
        recordAccess(unlocking ? .sshUnlock : .sshSign, allowed ? .allowed : approval.result == false ? .cancelled : .denied)
        return allowed
    }

    private func observeKey(_ approval: SSHApproval, id: String?, revision: UUID?, generation: UUID) {
        withObservationTracking {
            _ = vault.authorizationGeneration
            _ = vault.itemRevisions
        } onChange: { [weak self, weak approval] in
            Task { @MainActor in
                guard let self, let approval, self.activeApproval === approval else { return }
                guard self.vault.authorizationGeneration == generation,
                      id.flatMap({ self.vault.itemRevisions[$0] }) == revision else { approval.cancel(); return }
                self.observeKey(approval, id: id, revision: revision, generation: generation)
            }
        }
    }

    static func title(requester: AccessRequester, key: String?) -> String {
        if requester.forwarding {
            if let key { return "Forwarded SSH wants to sign once with ‘\(key)’" }
            return "Forwarded SSH wants to unlock Vault"
        }
        if let key { return "\(requester.name) wants to sign once with ‘\(key)’" }
        return "\(requester.name) wants to list your SSH keys"
    }

    // Eligibility alone cannot authorize a signature. Recheck the key before
    // and after the single-request approval.
    static func permitsSigning(_ request: NativeSSHAgent.Request, vault: VaultSession) -> Bool {
        guard request.kind == "sign", vault.canReleaseCredentials(),
              let id = request.cipher_id else { return false }
        return vault.sshKeys.contains { $0.id == id }
    }
}
