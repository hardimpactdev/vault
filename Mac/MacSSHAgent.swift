import AppKit
import Observation
import LocalAuthentication
import VaultCore

/// The native agent's queue as `MacSSHAgent` uses it. Tests drive the same path with made-up requests.
@MainActor protocol SSHAgentBridge: AnyObject {
    func stop()
    func lock()
    func replace(_ keys: [VaultSSHKeyMaterial]) throws -> Int
    func poll() -> NativeSSHAgent.Request?
    @discardableResult func respond(_ id: UInt64, allow: Bool) -> Bool
    func pending(_ id: UInt64) -> Bool
}

/// Owns a serial C handle; the upstream Rust agent owns its worker threads.
@MainActor final class NativeSSHAgent: SSHAgentBridge {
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
    private static let enabledKey = "vault.mac.sshAgent"
    /// Where the switch in Settings is saved. Nil keeps it in memory.
    @ObservationIgnored private let defaults: UserDefaults?
    private(set) var enabled: Bool
    private(set) var status = "SSH agent is off."
    private var native: (any SSHAgentBridge)?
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
    @ObservationIgnored var makeBridge: @MainActor (String) throws -> any SSHAgentBridge = { try NativeSSHAgent(path: $0) }
    @ObservationIgnored var beginActivity: MacActivityAssertion.Begin = { MacActivityAssertion(reason: $0) }
    @ObservationIgnored var now: @MainActor () -> ContinuousClock.Instant = { .now }
    var isRunning: Bool { native != nil }

    // MARK: Grace state

    /// The one active grace. A new Touch ID approval replaces it.
    private(set) var grace: SSHGrace?
    /// Forwarded follow-ups counting down to their signature, oldest first.
    private(set) var waiting: [SSHFollowUp] = []
    /// The latest SSH requests of this unlocked session, newest first. Lock clears them.
    private(set) var recent: [SSHRecentRequest] = []
    static let recentLimit = 3
    /// The moment the countdowns show. It moves only while grace runs.
    private(set) var time = ContinuousClock.now
    @ObservationIgnored var onEvent: ((SSHGraceEvent) -> Void)?
    /// About 14 updates a second: smooth, and slower than any display.
    private static let tickInterval: Duration = .milliseconds(70)
    private struct Waiter { let record: AccessHistory.Recorder; let answer: (Bool) -> Void }
    @ObservationIgnored private var waiters: [UUID: Waiter] = [:]
    @ObservationIgnored private var ticker: Task<Void, Never>?
    @ObservationIgnored private var graceActivity: MacActivityAssertion?

    /// A request taken from the native queue that has neither joined grace nor reached Touch ID.
    private struct Arrival {
        let id = UUID()
        var request: NativeSSHAgent.Request
        let deadline: ContinuousClock.Instant?
        let activity: MacActivityAssertion
        var requester: AccessRequester?
    }
    @ObservationIgnored private var arrivals: [Arrival] = []

    /// A Touch ID panel for SSH is open or about to open.
    var isApproving: Bool { activeApproval != nil }
    /// How much grace is left, 1 to 0.
    var graceFraction: Double? { graceLeft.map { min(1, $0 / SSHGrace.lifetime) } }
    var graceLeft: Duration? { grace.map { max(.zero, $0.expiresAt - time) } }

    init(defaults: UserDefaults? = MacSSHAgent.savedSettings()) {
        self.defaults = defaults
        enabled = defaults?.bool(forKey: Self.enabledKey) ?? false
    }

    /// The app's own settings. Test hosts, Studio and the public demo never read or change them.
    static func savedSettings(testHost: Bool = MacVaultCoordinator.isTestHost, demo: Bool? = nil) -> UserDefaults? {
        #if VAULT_STUDIO
        return nil
        #else
        #if DEBUG
        let demo = demo ?? MacDemo.enabled
        #else
        let demo = demo ?? false
        #endif
        return testHost || demo ? nil : .standard
        #endif
    }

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
    /// Public layout fixtures only.
    func prepareDemoRecent(_ requests: [SSHRecentRequest]) { recent = requests }
    #endif
    func setEnabled(_ value: Bool) {
        #if VAULT_STUDIO
        enabled = value; status = value ? "Demo SSH agent is on." : "SSH agent is off."; return
        #endif
        enabled = value
        defaults?.set(value, forKey: Self.enabledKey)
        if value { launch() } else { stop(); status = "SSH agent is off." }
    }
    private func launch() {
        guard native == nil else { return }
        do {
            native = try makeBridge(socketPathProvider())
            refresh()
            pollTask = Task { [weak self] in
                while !Task.isCancelled {
                    self?.receive()
                    try? await Task.sleep(for: .milliseconds(100))
                }
            }
        } catch { status = "SSH agent could not start. Quit other Vault instances, then try again." }
    }
    func stop() {
        revokeGrants()
        loadTask?.cancel(); loadTask = nil
        requestTask?.cancel(); requestTask = nil; requestToken = nil
        pollTask?.cancel(); pollTask = nil
        native?.stop(); native = nil
    }

    /// The vault locked. Nothing approved before may sign, and nothing about it stays in memory.
    func vaultLocked() {
        recent = []
        revokeGrants()
    }

    private func revokeGrants() {
        epoch = UUID()
        endGrace(denying: .denied)
        arrivals = []
        if let activeApproval {
            activeApproval.cancel()
            if panel.approval === activeApproval { panel.close() }
        }
        emit(.locked)
    }
    private func refresh() {
        if !vault.isUnlocked {
            vaultLocked()
            loadTask?.cancel(); loadTask = nil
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

    // MARK: Requests

    /// Takes every request off the native queue, so a follow-up never waits behind a Touch ID panel.
    private func receive() {
        while let request = native?.poll() {
            let arrival = Arrival(request: request,
                deadline: request.remaining_ms.map { now() + .milliseconds(Int64(min($0, 60_000))) },
                activity: beginActivity("Handle Vault SSH agent request"))
            arrivals.append(arrival)
            Task { [weak self] in
                guard let requester = await self?.requester(request), let self,
                      let index = arrivals.firstIndex(where: { $0.id == arrival.id }) else { return }
                arrivals[index].requester = requester
                dispatch()
            }
        }
        if !arrivals.isEmpty { dispatch() }
    }

    /// Follow-ups join grace at once. Everything else takes its turn at the one Touch ID panel, which
    /// never covers a countdown: it opens once no request is waiting. A forwarded follow-up joins an open
    /// countdown, where one Cancel denies them all. It does not start a new one ahead of a request that
    /// needs Touch ID.
    private func dispatch() {
        if session == nil { MacVaultCoordinator.shared.checkTimeout() }
        arrivals.removeAll { native?.pending($0.request.id) != true }
        var touchIDIsNext = false
        for var arrival in arrivals {
            guard var requester = arrival.requester else { touchIDIsNext = true; continue }
            requester.forwarding = arrival.request.forwarding
            arrival.request.remaining_ms = arrival.deadline.map { UInt64(max(0, ($0 - now()) / .milliseconds(1))) }
            if joinsGrace(arrival.request, requester), !(requester.forwarding && touchIDIsNext && waiting.isEmpty) {
                arrivals.removeAll { $0.id == arrival.id }
                let activity = arrival.activity
                followUp(arrival.request, requester) { _ in activity.end() }
            } else {
                if !touchIDIsNext, requestTask == nil, waiting.isEmpty {
                    arrivals.removeAll { $0.id == arrival.id }
                    approveNext(arrival, requester)
                }
                touchIDIsNext = true
            }
        }
    }

    private func approveNext(_ arrival: Arrival, _ requester: AccessRequester) {
        let token = UUID()
        requestToken = token
        requestTask = Task { [weak self] in
            defer { arrival.activity.end() }
            guard let self else { return }
            let allowed = await handle(arrival.request, from: requester)
            // handle consumes approvals at the final authorization check.
            if !allowed { native?.respond(arrival.request.id, allow: false) }
            if requestToken == token { requestTask = nil; requestToken = nil; dispatch() }
        }
    }

    func handle(_ request: NativeSSHAgent.Request, from known: AccessRequester? = nil) async -> Bool {
        if session == nil { MacVaultCoordinator.shared.checkTimeout() }
        let unlocking = request.kind == "unlock"
        guard !Task.isCancelled, unlocking ? showsNoApproval : Self.permitsSigning(request, vault: vault) else { return false }
        if unlocking, vault.isUnlocked {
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
        var requester: AccessRequester
        if let known { requester = known } else { requester = await self.requester(request) }
        guard previousEpoch == epoch, !Task.isCancelled, native?.pending(request.id) != false,
              unlocking || (stillReviewed() && Self.permitsSigning(request, vault: vault)) else { return false }
        requester.forwarding = request.forwarding
        if joinsGrace(request, requester) {
            return await withCheckedContinuation { answer in
                followUp(request, requester) { answer.resume(returning: $0) }
            }
        }
        guard showsNoApproval, waiting.isEmpty else { return false }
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
        // An unverified client gets one signature. There is no identity to give a minute to.
        let graceSigner = unlocking ? nil : requester.signer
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
                return await confirm(owner.context, Self.reason(requester: requester, startsGrace: graceSigner != nil))
            }, revoke: { [weak self] owner in self?.vault.cancelUnlock(owner) })
        activeApproval = approval
        if !unlocking { observeKey(approval, id: request.cipher_id, revision: keyRevision, generation: revision) }
        #if DEBUG
        approval.debugSurface = "ssh"
        #endif
        vault.observeLock(for: ownership)
        defer {
            vault.stopObservingLock(for: ownership); activeApproval = nil
            if panel.approval === approval { panel.close() }
            emit(.changed)
        }
        // Close what is under the menu bar icon first: this panel takes the keyboard.
        emit(.changed)
        let key = unlocking ? nil : vault.sshKeys.first { $0.id == request.cipher_id }?.name
        guard panel.show(.init(requester: requester, title: Self.title(requester: requester, key: key),
                               showsGraceNote: graceSigner != nil), approval: approval) else {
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
            if let graceSigner, let cipherID = request.cipher_id, let keyRevision {
                startGrace(SSHGrace(cipherID: cipherID, signer: graceSigner, authorization: revision, keyRevision: keyRevision,
                                    epoch: operation, expiresAt: now() + SSHGrace.lifetime))
            }
        } else { vault.cancelUnlock(ownership) }
        let outcome: AccessOutcome = allowed ? .allowed : approval.result == false ? .cancelled : .denied
        recordAccess(unlocking ? .sshUnlock : .sshSign, outcome)
        if epoch == operation { remember(requester, keyName: key, outcome) }
        return allowed
    }

    private var showsNoApproval: Bool { activeApproval == nil && panel.request == nil }

    /// Only while unlocked, so an answer that arrives after a lock cannot refill a cleared list.
    private func remember(_ requester: AccessRequester, keyName: String?, _ outcome: AccessOutcome) {
        guard vault.isUnlocked else { return }
        recent.insert(SSHRecentRequest(date: .now, requester: requester, keyName: keyName, outcome: outcome), at: 0)
        recent = Array(recent.prefix(Self.recentLimit))
    }

    // MARK: Grace

    private func isCurrent(_ grace: SSHGrace) -> Bool {
        vault.isUnlocked && grace.epoch == epoch && grace.authorization == vault.authorizationGeneration
            && grace.keyRevision == vault.itemRevisions[grace.cipherID]
    }

    private func graceCovers(_ request: NativeSSHAgent.Request, _ requester: AccessRequester) -> Bool {
        guard let grace, request.kind == "sign", let signer = requester.signer else { return false }
        return request.cipher_id == grace.cipherID && signer == grace.signer && isCurrent(grace) && now() < grace.expiresAt
    }

    /// Whether this request can go on without Touch ID. A forwarded one also needs a full countdown
    /// before grace ends, and a clear view of it.
    private func joinsGrace(_ request: NativeSSHAgent.Request, _ requester: AccessRequester) -> Bool {
        guard let grace, graceCovers(request, requester) else { return false }
        return !request.forwarding || (grace.expiresAt - now() >= SSHGrace.veto && showsNoApproval && requestTask == nil)
    }

    /// The only way to a signature without Touch ID. Every condition is checked here, right before the
    /// answer. The first check can lock the vault, so the grace checks come after it.
    private func signInGrace(_ request: NativeSSHAgent.Request, _ requester: AccessRequester) -> Bool {
        guard Self.permitsSigning(request, vault: vault), graceCovers(request, requester),
              native?.pending(request.id) != false else { return false }
        return native?.respond(request.id, allow: true) ?? true
    }

    private func followUp(_ request: NativeSSHAgent.Request, _ requester: AccessRequester, answer: @escaping (Bool) -> Void) {
        var item = SSHFollowUp(request: request, requester: requester,
            keyName: vault.sshKeys.first { $0.id == request.cipher_id }?.name ?? "SSH key", state: .waiting)
        waiters[item.id] = Waiter(record: history.recorder(for: .ssh(requester.signer, sourceAppName: requester.sourceAppName)), answer: answer)
        guard request.forwarding else {
            emit(.settled(finish([item])))
            return
        }
        let native = request.remaining_ms.map { Duration.milliseconds(Int64(min($0, 60_000))) - .seconds(1) }
        let duration = min(SSHGrace.veto, native ?? SSHGrace.veto)
        guard duration > .zero else { emit(.settled([settle(item, .denied)].compactMap(\.self))); return }
        item.veto = .init(signsAt: now() + duration, duration: duration)
        waiting.append(item)
        emit(.waiting(item))
    }

    /// Answers a follow-up once: the native request, its caller and both histories. Nil when it already
    /// has its answer.
    private func settle(_ item: SSHFollowUp, _ state: SSHFollowUp.State) -> SSHFollowUp? {
        guard let waiter = waiters.removeValue(forKey: item.id) else { return nil }
        waiting.removeAll { $0.id == item.id }
        var item = item
        item.state = state
        if state != .signed { native?.respond(item.request.id, allow: false) }
        let outcome: AccessOutcome = switch state {
        case .signed: .allowed
        case .cancelled, .withdrawn: .cancelled
        case .waiting, .denied: .denied
        }
        waiter.record(.sshSign, outcome)
        remember(item.requester, keyName: item.keyName, outcome)
        waiter.answer(state == .signed)
        return item
    }

    private func finish(_ items: [SSHFollowUp]) -> [SSHFollowUp] {
        items.compactMap { item in
            guard waiters[item.id] != nil else { return nil }
            let signed = signInGrace(item.request, item.requester)
            return settle(item, signed ? .signed : native?.pending(item.request.id) == false ? .withdrawn : .denied)
        }
    }

    /// Skips the rest of the countdown for every waiting request, as Cancel denies every one.
    func signWaitingNow() {
        guard !waiting.isEmpty else { return }
        emit(.settled(finish(waiting)))
    }

    /// End grace and Cancel. The next signature needs Touch ID again.
    func endGrace() { endGrace(denying: .cancelled) }

    private func endGrace(denying state: SSHFollowUp.State) {
        guard grace != nil else { return }
        grace = nil
        ticker?.cancel(); ticker = nil
        let ended = waiting.compactMap { settle($0, state) }
        graceActivity?.end(); graceActivity = nil
        emit(.ended(ended))
    }

    private func startGrace(_ grace: SSHGrace) {
        self.grace = grace
        if graceActivity == nil { graceActivity = beginActivity("Vault SSH grace period") }
        emit(.started)
        ticker?.cancel()
        ticker = Task { [weak self] in
            while let wait = self?.nextTick {
                try? await Task.sleep(for: wait, tolerance: .zero)
                guard !Task.isCancelled else { return }
                self?.tick()
            }
        }
    }

    /// Until the next update, or sooner for a signature or an expiry that is due before it.
    private var nextTick: Duration? {
        guard let grace else { return nil }
        let next = ([grace.expiresAt] + waiting.compactMap(\.veto?.signsAt)).min() ?? grace.expiresAt
        return max(.milliseconds(1), min(Self.tickInterval, next - now()))
    }

    /// Moves the countdowns, signs what is due and ends a grace that no longer applies.
    func tick() {
        guard grace != nil else { return }
        let time = now()
        let done = waiting.filter { item in
            item.veto.map { $0.signsAt <= time } == true || native?.pending(item.request.id) == false
        }
        if !done.isEmpty { emit(.settled(finish(done))) }
        if let grace, !isCurrent(grace) || now() >= grace.expiresAt { endGrace(denying: .denied); return }
        emit(.tick)
    }

    private func emit(_ event: SSHGraceEvent) {
        time = now()
        onEvent?(event)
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
            if let key { return "Forwarded SSH wants to sign with ‘\(key)’" }
            return "Forwarded SSH wants to unlock Vault"
        }
        if let key { return "\(requester.name) wants to sign with ‘\(key)’" }
        return "\(requester.name) wants to list your SSH keys"
    }

    /// The Touch ID reason, with the same scope as the panel.
    static func reason(requester: AccessRequester, startsGrace: Bool) -> String {
        guard startsGrace else {
            return requester.forwarding ? "approve this forwarded SSH signature" : "approve one SSH signature for \(requester.name)"
        }
        return requester.forwarding ? "allow forwarded SSH with this key for 1 minute" : "allow SSH with this key for 1 minute for \(requester.name)"
    }

    // Eligibility alone cannot authorize a signature. Recheck the key before
    // and after an approval, and before each signature in grace.
    static func permitsSigning(_ request: NativeSSHAgent.Request, vault: VaultSession) -> Bool {
        guard request.kind == "sign", vault.canReleaseCredentials(),
              let id = request.cipher_id else { return false }
        return vault.sshKeys.contains { $0.id == id }
    }
}
