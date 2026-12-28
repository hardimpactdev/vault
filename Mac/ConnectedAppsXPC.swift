import AppKit
import os
import XPC
import VaultCore

/// The LaunchAgent only publishes this listener's endpoint. Each external app
/// opens one session per API call, using the existing version-1 JSON payload.
@MainActor final class ConnectedAppsXPC {
    struct Frame: Codable, Sendable {
        let payload: Data
    }

    private let coordinator: MacVaultCoordinator
    private let registry: ConnectedAppRegistry
    private let history: AccessHistory
    private let presentWindow: (@MainActor (NSWindow) -> Void)?
    private var listener: XPCListener?
    // Cancelling an XPCListener also disconnects accepted sessions. Stop
    // admitting peers immediately, then drain only the calls still authorized.
    private var accepting = OSAllocatedUnfairLock(initialState: false)
    private var draining: [UUID: XPCListener] = [:]
    private var publication: XPCSession?
    private var generation = UUID()
    private(set) var requests: [UUID: ChromeFillController] = [:]
    private(set) var startupError: String? {
        didSet { registry.serviceError = startupError }
    }
    private var startup: Task<Void, Never>?
    // Bound the handshake too. No more than eight requests across all clients.
    private nonisolated let pending = OSAllocatedUnfairLock(initialState: [UUID: Call]())

    init(coordinator: MacVaultCoordinator, registry: ConnectedAppRegistry = .shared, history: AccessHistory = .shared,
         presentWindow: (@MainActor (NSWindow) -> Void)? = nil) {
        self.coordinator = coordinator
        self.registry = registry
        self.history = history
        self.presentWindow = presentWindow
        registry.history = history
        let vault = coordinator.vault
        registry.bind(vault.cache.flatMap { try? VaultBinding($0) })
        vault.accountChanged = { [weak registry] in registry?.bind($0) }
        coordinator.connectedAppsDidLock = { [weak self] in
            self?.cancelPending()
            self?.registry.closePairing()
        }
    }

    func start() {
        registry.accessChanged = { [weak self] in self?.refresh() }
        refresh()
    }

    private func refresh() {
        // A new listener captures the new peer gate. Already authenticated
        // sessions retain only grants that the registry still recognizes.
        retire(preservingAuthorized: true)
        startupError = nil
        let enabled = registry.pairingWindow != nil || registry.apps.contains(where: \.enabled)
        let epoch = generation
        startup = Task { [weak self] in
            guard let self, epoch == generation else { return }
            do {
                try await ConnectedAppsAgent.Registration.shared.configure(enabled: enabled)
                guard epoch == generation, enabled else { return }
                let session = try await ConnectedAppsAgent.publish(listen()) { [weak self] in
                    Task { @MainActor in self?.disconnected(epoch) }
                }
                guard epoch == generation else { session.cancel(reason: "Access changed"); return }
                publication = session
            } catch {
                guard epoch == generation else { return }
                retire()
                startupError = "Connected apps service unavailable. Check Login Items in System Settings."
            }
        }
    }

    private func disconnected(_ epoch: UUID) {
        guard generation == epoch else { return }
        retire()
        startupError = "Connected apps service unavailable."
        startup = Task { [weak self] in
            try? await Task.sleep(for: .seconds(10))
            if !Task.isCancelled { self?.refresh() }
        }
    }

    func stop() {
        registry.accessChanged = nil
        coordinator.connectedAppsDidLock = nil
        coordinator.vault.accountChanged = nil
        registry.closePairing()
        retire()
    }

    private func retire(preservingAuthorized: Bool = false) {
        let retiring = generation
        generation = UUID()
        accepting.withLock { $0 = false }
        startup?.cancel()
        publication?.cancel(reason: "Vault stopped")
        publication = nil
        if let listener { draining[retiring] = listener }
        listener = nil
        if preservingAuthorized {
            let calls = pending.withLock { Array($0.values) }
            for call in calls where requests[call.id]?.authorized != true {
                requests[call.id]?.finish(outcome: .cancelled)
                call.cancel()
            }
        } else { cancelPending() }
        drainListeners()
    }

    private func drainListeners() {
        let active = pending.withLock { Set($0.values.map(\.epoch)) }
        for epoch in draining.keys where !active.contains(epoch) {
            draining.removeValue(forKey: epoch)?.cancel()
        }
    }

    private func cancelPending() {
        let calls = pending.withLock { Array($0.values) }
        for request in Array(requests.values) { request.finish(outcome: .cancelled) }
        for call in calls where call.isLive { call.cancel() }
    }

    // Public fixtures use the same listener, with no registration or named service.
    func listen(categories: AllowedValidationCategories = ConnectedApp.allowedCategories) throws -> XPCEndpoint {
        if let listener { return listener.endpoint }
        let window = registry.pairingWindow
        let apps = registry.apps
        let gate: XPCPeerRequirement
        if window != nil {
            gate = try LightweightPeerAuth.discoveryGate(categories)
        } else {
            gate = try LightweightPeerAuth.sessionRequirement(teams: apps.map(\.teamIdentifier),
                signingIDs: apps.flatMap(\.signingIDs), allowedCategories: categories)
        }
        if registry.accessChanged == nil {
            // Local endpoints used without launchd retire on catalog changes too.
            registry.accessChanged = { [weak self] in self?.retire(preservingAuthorized: true) }
        }
        let epoch = generation
        accepting = OSAllocatedUnfairLock(initialState: true)
        let listener = XPCListener { [weak self, accepting] incoming in
            guard let self, accepting.withLock({ $0 }), window != nil || apps.contains(where: \.enabled) else {
                return incoming.reject(reason: "Unavailable")
            }
            return incoming.accept { session in
                session.setPeerRequirement(gate)
                return Call(session: session, apps: apps, window: window, owner: self, epoch: epoch)
            }
        }
        self.listener = listener
        return listener.endpoint
    }

    fileprivate struct Sender: Sendable {
        let app: ConnectedApp
        let identifier: String
        var pairing: PairingWindow?
        var pairID: String?
    }

    private func begin(_ call: Call, sender: Sender, pid: pid_t, payload: Data) async {
        let app = sender.app
        guard call.epoch == generation, call.isLive, app.enabled,
              sender.pairing.map({ registry.accepts($0, in: coordinator.vault) }) ?? (registry.app(app.id) == app),
              let audit = ChromeNativeHost.processAudit(pid),
              let signer = app.verify(audit.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) },
                                      signingID: sender.identifier),
              ChromeNativeHost.processAudit(pid) == audit, call.isLive else { call.cancel(); return }

        call.peer = (pid, audit, app.executionPolicy)
        let connection = AuthenticatedConnection(verifiedIdentity: .xpc(app, signer))
        var bytes = payload
        let decoded: AuthenticatedConnection.Request
        if let window = sender.pairing, let id = sender.pairID {
            decoded = .pair(window, id)
        } else {
            guard let request = try? connection.decode(&bytes) else { call.cancel(); return }
            decoded = request
        }
        _ = coordinator.vault.checkExternalStatus()
        guard call.isLive else { return }
        let id = call.id
        let controller = ChromeFillController(connection: connection, registry: registry, history: history,
            transport: .xpc(call), vault: coordinator.vault,
            noteActivity: {},
            presentWindow: presentWindow ?? { MacPopupWindow.present($0, takingKey: !app.paired) }) { [weak self] in
                self?.requests.removeValue(forKey: id)
                self?.drainListeners()
            }
        requests[id] = controller
        await controller.startAppRequest(decoded)
    }

    /// XPC invokes these callbacks off the main actor. Invalidate synchronously
    /// so even an approval already queued on MainActor cannot use a dead call.
    final class Call: XPCPeerHandler {
        let id = UUID()
        let epoch: UUID
        private let session: XPCSession
        private let apps: [ConnectedApp]
        private let window: PairingWindow?
        private let owner: ConnectedAppsXPC
        @MainActor fileprivate var peer: (pid: pid_t, audit: Data, policy: ConnectedApp.ExecutionPolicy)?

        // Recheck the process generation and execution policy before consuming
        // a consent and again at delivery. An exec cannot inherit a grant.
        @MainActor var authorized: Bool {
            guard isLive, let peer, ChromeNativeHost.processAudit(peer.pid) == peer.audit else { return false }
            return peer.policy != .regularGUIApp || ChromeNativeHost.isApplicationProcess(peer.pid)
        }

        // A retained XPC reply right delays disconnect until after reply.
        // Use two one-way messages so cancellation can still revoke consent.
        private enum State: Sendable { case waiting, checking, pending, sent, closed }
        private let state = OSAllocatedUnfairLock(initialState: State.waiting)

        init(session: XPCSession, apps: [ConnectedApp], window: PairingWindow?, owner: ConnectedAppsXPC, epoch: UUID) {
            self.session = session
            self.apps = apps
            self.window = window
            self.owner = owner
            self.epoch = epoch
            DispatchQueue.global().asyncAfter(deadline: .now() + 125) { [weak self] in self?.cancel() }
        }

        var isLive: Bool {
            state.withLock { $0 == .checking || $0 == .pending }
        }

        private func sender(_ message: XPCReceivedMessage, payload: Data) -> Sender? {
            for app in apps where app.enabled {
                if let identifier = app.senderID(message) { return Sender(app: app, identifier: identifier) }
            }
            // Only the pairing envelope may name a new signer. Neither an
            // existing disabled registration nor a Conn alias can re-pair.
            guard let window, ContinuousClock.now < window.deadline,
                  let claim = try? JSONDecoder().decode(ConnectedPairRequest.self, from: payload), claim.valid,
                  !apps.contains(where: { $0.teamIdentifier == claim.teamIdentifier && $0.signingIDs.contains(claim.signingIdentifier) }),
                  let category = LightweightPeerAuth.pairingCategory(message, team: claim.teamIdentifier,
                      signingID: claim.signingIdentifier) else { return nil }
            let candidate = claim.registration(category: category, binding: window.binding)
            return Sender(app: candidate, identifier: claim.signingIdentifier, pairing: window, pairID: claim.id)
        }

        func handleIncomingRequest(_ message: XPCReceivedMessage) -> (any Encodable)? {
            let activity = MacActivityAssertion(reason: "Validate Vault connected app request")
            defer { activity.end() }
            guard !message.expectsReply,
                  let frame = try? message.decode(as: Frame.self),
                  !frame.payload.isEmpty, frame.payload.count <= ChromeFraming.limit,
                  let sender = sender(message, payload: frame.payload) else {
                cancel()
                return nil
            }

            // Swift's XPCReceivedMessage exposes senderSatisfies but no PID.
            // A dictionary round trip on the same gated session gives us the
            // kernel connection. The reply body is never used for identity.
            let started = state.withLock { state in
                guard state == .waiting, owner.pending.withLock({ calls in
                    guard calls.count < 8 else { return false }
                    calls[id] = self
                    return true
                }) else { return false }
                state = .checking
                session.send(message: XPCDictionary()) { [weak self] result in
                    let requestActivity = MacActivityAssertion(reason: "Handle Vault connected app request")
                    guard let self else { requestActivity.end(); return }
                    guard case .success(let reply) = result, let pid = Self.peerPID(reply),
                          self.state.withLock({ state in
                              guard state == .checking else { return false }
                              state = .pending
                              return true
                          }) else { requestActivity.end(); cancel(); return }
                    Task { @MainActor in
                        defer { requestActivity.end() }
                        await self.owner.begin(self, sender: sender, pid: pid, payload: frame.payload)
                    }
                }
                return true
            }
            if !started { cancel() }
            return nil
        }

        private static func peerPID(_ reply: XPCDictionary) -> pid_t? {
            reply.withUnsafeUnderlyingDictionary { raw in
                guard let peer = xpc_dictionary_get_remote_connection(raw),
                      xpc_connection_get_euid(peer) == geteuid() else { return nil }
                let pid = xpc_connection_get_pid(peer)
                return pid > 1 ? pid : nil
            }
        }

        @MainActor func reply(_ response: ChromeFillResponse) -> Bool {
            guard authorized, var payload = try? JSONEncoder().encode(response), payload.count <= ChromeFraming.limit else {
                cancel(); return false
            }
            defer { payload.resetBytes(in: payload.indices) }
            guard let controller = owner.requests[id] else { cancel(); return false }
            if controller.connection.app?.paired == true, response.status == "ok" || response.status == "paired" {
                guard controller.mayDeliverInteractiveResult(response.status) else { cancel(); return false }
            } else if !controller.mayDeliver(response) {
                cancel(); return false
            }
            defer { owner.pending.withLock { $0[id] = nil } }
            return state.withLock { [payload] state in
                guard state == .pending else { return false }
                state = .sent
                do { try session.send(Frame(payload: payload)); return true }
                catch { return false }
            }
        }

        func cancel() {
            if invalidate() { session.cancel(reason: "Request ended") }
        }

        func handleCancellation(error: XPCRichError) { _ = invalidate() }

        private func invalidate() -> Bool {
            let changed = state.withLock { state in
                if case .closed = state { return false }
                state = .closed
                return true
            }
            if changed {
                owner.pending.withLock { $0[id] = nil }
                Task { @MainActor [owner, id] in
                    owner.requests[id]?.finish(outcome: .cancelled)
                    owner.drainListeners()
                }
            }
            return changed
        }
    }
}
